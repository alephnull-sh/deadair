package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

const testPresenceColumns = `[{"name":"Events","type":"long"},{"name":"WithValue","type":"long"}]`
const testPresenceSchema = `"schema":{"columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"Computer","type":"string"},{"name":"Message.Text","type":"string"}]}`
const testPresenceFreshnessResult = `[{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[null]]}]`

func testPresenceResult(rows string) string {
	return fmt.Sprintf(`[{"name":"PrimaryResult","columns":%s,"rows":%s}]`, testPresenceColumns, rows)
}

func testPresenceFeed() backend.ProducerExpectation {
	return backend.ProducerExpectation{
		ID: "event", Source: "Syslog", Basis: backend.FreshnessEventTime, MaxStale: time.Minute, CompareClocks: true,
		Match:         map[string]string{"Computer": "Linux-01"},
		FieldPresence: &backend.FieldExpectation{Field: "Message.Text", MinEvents: 1, MinPercent: 90},
	}
}

func TestProducerPresenceQueryUsesPrimaryClockAndExactColumn(t *testing.T) {
	var queries []string
	tableReads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tables") && r.Method == http.MethodGet:
			tableReads++
			fmt.Fprintf(w, `{"value":[{"name":"Syslog","properties":{"plan":"Analytics","provisioningState":"Succeeded",%s}}]}`, testPresenceSchema)
		case strings.HasSuffix(r.URL.Path, "/query") && r.Method == http.MethodPost:
			var request logsQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			queries = append(queries, request.Query)
			result := testPresenceFreshnessResult
			if strings.Contains(request.Query, "WithValue=countif") {
				result = testPresenceResult(`[[5,3]]`)
				if strings.Contains(request.Query, "ingestion_time()") {
					result = testPresenceResult(`[[0,0]]`)
				}
			}
			writeAllowedLogsResult(w, "Syslog", result)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := fixtureClient(server.URL, &recordingCredential{})
	event := testPresenceFeed()
	ingest := event
	ingest.ID, ingest.Basis, ingest.MaxStale = "ingest", backend.FreshnessIngestionTime, time.Second+123*time.Millisecond
	duplicate := event
	duplicate.ID = "duplicate"
	duplicate.FieldPresence = &backend.FieldExpectation{Field: event.FieldPresence.Field, MinEvents: 10, MinPercent: 99}
	items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{event, ingest, duplicate}, nil)
	if err != nil || len(items) != 3 {
		t.Fatalf("got %d observations, %v", len(items), err)
	}
	for _, item := range items {
		p := item.FieldPresence
		if p == nil || p.Status != backend.EvidenceAssessed || p.Method != "nonempty" || p.ObservedAt.IsZero() {
			t.Fatalf("%s: unexpected presence evidence %+v", item.ID, p)
		}
		if item.ID == "ingest" {
			if p.Events != 0 || p.WithValue != 0 {
				t.Errorf("%s: unexpected zero aggregate %+v", item.ID, p)
			}
		} else if p.Events != 5 || p.WithValue != 3 {
			t.Errorf("%s: unexpected presence counts %+v", item.ID, p)
		}
	}
	if *items[0].FieldPresence != *items[1].FieldPresence {
		t.Errorf("equivalent measurements were not reused")
	}
	wantQueries := []string{
		`Syslog | where TimeGenerated >= ago(24h) and TimeGenerated <= now() + 300s | where Computer == 'Linux-01' | summarize LastEvent=max(TimeGenerated)`,
		`Syslog | extend IngestionTime=ingestion_time() | where IngestionTime >= ago(24h) and IngestionTime <= now() + 300s | where Computer == 'Linux-01' | summarize LastEvent=max(IngestionTime)`,
		`Syslog | where TimeGenerated >= ago(60s) and TimeGenerated <= now() | where Computer == 'Linux-01' | summarize Events=count(), WithValue=countif(not(isempty(tostring(['Message.Text']))))`,
		`Syslog | where ingestion_time() >= ago(11230000tick) and ingestion_time() <= now() | where Computer == 'Linux-01' | summarize Events=count(), WithValue=countif(not(isempty(tostring(['Message.Text']))))`,
	}
	if !slices.Equal(queries, wantQueries) || tableReads != 1 {
		t.Fatalf("table reads = %d, queries = %v", tableReads, queries)
	}
}

func TestProducerPresenceFailuresPreserveFreshness(t *testing.T) {
	validResult := testPresenceResult(`[[0,0]]`)
	for _, test := range []struct {
		name, schema, plan, state, result, detail string
		httpCode, queryLimit, wantCalls           int
		wantStatus, wantFreshness                 backend.EvidenceStatus
	}{
		{name: "case-sensitive exact column", schema: strings.Replace(testPresenceSchema, "Message.Text", "Message.text", 1), detail: "presence field", wantStatus: backend.EvidenceUnavailable, wantCalls: 2},
		{name: "no dynamic path fallback", schema: strings.Replace(testPresenceSchema, "Message.Text", "Message", 1), detail: "presence field", wantStatus: backend.EvidenceUnavailable, wantCalls: 2},
		{name: "incomplete schema", schema: `"schema":{}`, detail: "schema is incomplete", wantStatus: backend.EvidenceUnavailable, wantFreshness: backend.EvidenceUnavailable},
		{name: "updating table", state: "Updating", detail: "Updating", wantStatus: backend.EvidenceUnavailable, wantFreshness: backend.EvidenceUnavailable},
		{name: "basic plan", plan: "Basic", detail: "Analytics-plan", wantStatus: backend.EvidenceUnavailable, wantFreshness: backend.EvidenceUnavailable},
		{name: "shared budget", queryLimit: 2, detail: "budget", wantStatus: backend.EvidenceIncomplete, wantCalls: 2},
		{name: "query denied", httpCode: http.StatusForbidden, detail: "access is unavailable", wantStatus: backend.EvidenceUnavailable, wantCalls: 3},
		{name: "query failed", httpCode: http.StatusBadRequest, detail: "could not be read", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "partial response", result: `{"error":{"code":"PartialError","message":"private field value"},"tables":` + validResult + `}`, detail: "partial", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "permission evidence omitted", result: `{"tables":` + validResult + `}`, detail: "permission evidence", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "extra table", result: validResult[:len(validResult)-1] + `,{"name":"Extra"}]`, detail: "one field presence result table", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "extra row", result: testPresenceResult(`[[0,0],[0,0]]`), detail: "shape", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "no row", result: testPresenceResult(`[]`), detail: "shape", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "wrong column type", result: strings.Replace(validResult, `"long"`, `"string"`, 1), detail: "shape", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "null count", result: testPresenceResult(`[[null,0]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "fractional count", result: testPresenceResult(`[[1.5,0]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "quoted count", result: testPresenceResult(`[["private field value",0]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "overflowing count", result: testPresenceResult(`[[9223372036854775808,0]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "negative count", result: testPresenceResult(`[[0,-1]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
		{name: "numerator exceeds denominator", result: testPresenceResult(`[[0,1]]`), detail: "invalid field presence counts", wantStatus: backend.EvidenceIncomplete, wantCalls: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			schema, plan, state := test.schema, test.plan, test.state
			if schema == "" {
				schema = testPresenceSchema
			}
			if plan == "" {
				plan = "Analytics"
			}
			if state == "" {
				state = "Succeeded"
			}
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/tables") && r.Method == http.MethodGet:
					fmt.Fprintf(w, `{"value":[{"name":"Syslog","properties":{"plan":%q,"provisioningState":%q,%s}}]}`, plan, state, schema)
				case strings.HasSuffix(r.URL.Path, "/query") && r.Method == http.MethodPost:
					calls++
					var request logsQueryRequest
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
						return
					}
					if !strings.Contains(request.Query, "WithValue=countif") {
						writeAllowedLogsResult(w, "Syslog", testPresenceFreshnessResult)
					} else if test.httpCode != 0 {
						http.Error(w, "private field value", test.httpCode)
					} else if strings.HasPrefix(test.result, "{") {
						fmt.Fprint(w, test.result)
					} else {
						writeAllowedLogsResult(w, "Syslog", test.result)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client := fixtureClient(server.URL, &recordingCredential{})
			client.logsQueryLimit = test.queryLimit
			items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{testPresenceFeed()}, nil)
			if err != nil || len(items) != 1 {
				t.Fatalf("producer evidence: %+v, %v", items, err)
			}
			wantFreshness := test.wantFreshness
			if wantFreshness == "" {
				wantFreshness = backend.EvidenceAssessed
			}
			item := items[0]
			if item.Freshness.Status != wantFreshness || item.Comparison == nil || item.Comparison.Status != wantFreshness {
				t.Errorf("unexpected freshness evidence: %+v, comparison %+v", item.Freshness, item.Comparison)
			}
			got := item.FieldPresence
			if got == nil || got.Status != test.wantStatus || !strings.Contains(got.Detail, test.detail) || strings.Contains(got.Detail, "private") || got.Events != 0 || got.WithValue != 0 || got.Method != "" {
				t.Errorf("unexpected presence evidence: %+v", got)
			}
			if calls != test.wantCalls {
				t.Errorf("%d Logs calls, want %d", calls, test.wantCalls)
			}
		})
	}
}

func TestProducerPresenceRejectsUnsafeFieldsAndReservesQueries(t *testing.T) {
	for _, field := range []string{"", "Message..Text", `Message.Text'])))) | take 1`, "Message\nText", "Message.1", "Mêssage", strings.Repeat("X", 129)} {
		feed := testPresenceFeed()
		feed.FieldPresence.Field = field
		if _, err := ProducerSelector(feed); err == nil {
			t.Errorf("accepted invalid field %q", field)
		}
	}
	for _, window := range []time.Duration{time.Second - 1, 24*time.Hour + 1} {
		feed := testPresenceFeed()
		feed.MaxStale = window
		if _, err := ProducerSelector(feed); err == nil {
			t.Errorf("accepted invalid presence window %s", window)
		}
	}
	for _, source := range []string{"workspace('remote').Syslog", "Syslog | take 1"} {
		feed := testPresenceFeed()
		feed.Source = source
		if _, err := ProducerSelector(feed); err == nil {
			t.Errorf("accepted invalid presence source %q", source)
		}
	}
	producers := make([]backend.ProducerExpectation, 10)
	for i := range producers {
		feed := testPresenceFeed()
		feed.ID = fmt.Sprintf("feed-%d", i)
		feed.CompareClocks = i == 0
		producers[i] = feed
	}
	var client Client
	if _, err := client.ProducerFreshnessEvidence(context.Background(), producers, nil); err == nil || !strings.Contains(err.Error(), "more than 20 queries") {
		t.Fatalf("expected three measurement types to count against the limit, got %v", err)
	}
}
