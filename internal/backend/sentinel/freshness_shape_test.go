package sentinel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func TestFreshnessRequiresCompleteAggregateRow(t *testing.T) {
	const lastEventColumn = `{"name":"LastEvent","type":"datetime"}`
	const auxiliaryColumn = `{"name":"Count","type":"long"}`
	lastEvent := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	for _, test := range []struct {
		name, columns, rows string
		partial             bool
		wantStatus          backend.EvidenceStatus
		wantTime            time.Time
	}{
		{name: "null maximum", columns: lastEventColumn, rows: `[[null]]`, wantStatus: backend.EvidenceAssessed},
		{name: "timestamp with auxiliary column", columns: auxiliaryColumn + "," + lastEventColumn,
			rows: fmt.Sprintf(`[[3,%q]]`, lastEvent.Format(time.RFC3339)), wantStatus: backend.EvidenceAssessed, wantTime: lastEvent},
		{name: "omitted rows", columns: lastEventColumn, wantStatus: backend.EvidenceIncomplete},
		{name: "empty rows", columns: lastEventColumn, rows: `[]`, wantStatus: backend.EvidenceIncomplete},
		{name: "missing cell", columns: lastEventColumn, rows: `[[]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "null row", columns: lastEventColumn, rows: `[null]`, wantStatus: backend.EvidenceIncomplete},
		{name: "extra cell", columns: lastEventColumn, rows: `[[null,0]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "extra row", columns: lastEventColumn, rows: `[[null],[null]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "missing LastEvent", columns: auxiliaryColumn, rows: `[[null]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "missing type metadata", columns: `{"name":"LastEvent"}`, rows: `[[null]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "invalid LastEvent type", columns: `{"name":"LastEvent","type":"string"}`, rows: `[[null]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "duplicate columns", columns: lastEventColumn + "," + lastEventColumn, rows: `[[null,null]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "invalid timestamp", columns: lastEventColumn, rows: `[["unparseable"]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "zero timestamp", columns: lastEventColumn, rows: `[["0001-01-01T00:00:00Z"]]`, wantStatus: backend.EvidenceIncomplete},
		{name: "partial result", columns: lastEventColumn, rows: `[[null]]`, partial: true, wantStatus: backend.EvidenceIncomplete},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := fmt.Sprintf(`"name":"PrimaryResult","columns":[%s]`, test.columns)
			if test.rows != "" {
				result += `,"rows":` + test.rows
			}
			result = "[{" + result + "}]"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tables"):
					fmt.Fprint(w, `{"value":[{"name":"Syslog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"columns":[{"name":"Computer","type":"string"},{"name":"TimeGenerated","type":"datetime"}]}}}]}`)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query"):
					if test.partial {
						fmt.Fprintf(w, `{"error":{"code":"PartialError"},"tables":%s,"permissions":{"dataSources":[{"allowTables":["Syslog"]}]},"dataSources":[{"tables":["Syslog"]}]}`, result)
					} else {
						writeAllowedLogsResult(w, "Syslog", result)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client := fixtureClient(server.URL, &recordingCredential{})
			source := backend.Source{Name: "Syslog"}
			sourceEvidence, err := client.FreshnessEvidence(context.Background(), []backend.Source{source})
			if err != nil {
				t.Fatal(err)
			}
			predicateEvidence, err := client.RulePredicateFreshnessEvidenceFor(context.Background(), []backend.RulePredicateFreshnessRequest{{
				RuleID: "rule", Source: source, Basis: backend.FreshnessEventTime,
				Selector: mustPredicateSelector(t, `Syslog | where Computer == 'Linux-01'`),
			}})
			if err != nil || len(predicateEvidence) != 1 {
				t.Fatalf("predicate evidence: %+v, %v", predicateEvidence, err)
			}
			for kind, evidence := range map[string]backend.FreshnessEvidence{
				"source": sourceEvidence[source.Name], "predicate": predicateEvidence[0].Freshness,
			} {
				if evidence.Status != test.wantStatus || !evidence.LastEvent.Equal(test.wantTime) {
					t.Errorf("%s freshness = %+v, want %s and timestamp %v", kind, evidence, test.wantStatus, test.wantTime)
				}
				if test.wantStatus == backend.EvidenceIncomplete && evidence.Detail == "" {
					t.Errorf("%s freshness omitted the reason for incomplete evidence", kind)
				}
			}
		})
	}
}
