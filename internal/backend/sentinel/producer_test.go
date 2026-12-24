package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func TestProducerQueriesUseOnlyConfiguredIdentities(t *testing.T) {
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tables") && r.Method == http.MethodGet:
			fmt.Fprint(w, `{"value":[{"name":"CommonSecurityLog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"DeviceName","type":"string"},{"name":"DeviceVendor","type":"string"}]}}}]}`)
		case strings.HasSuffix(r.URL.Path, "/query") && r.Method == http.MethodPost:
			var request logsQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			queries = append(queries, request.Query)
			writeAllowedLogsResult(w, "CommonSecurityLog", fmt.Sprintf(`[{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[%q]]}]`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := fixtureClient(server.URL, &recordingCredential{})
	p := backend.ProducerExpectation{ID: "edge-fw", Source: "CommonSecurityLog", Match: map[string]string{"DeviceName": "fw-london-01"}, Basis: backend.FreshnessIngestionTime, MaxStale: 15 * time.Minute}
	rules := []backend.Rule{
		{ID: "device", Enabled: true, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t, `CommonSecurityLog | where DeviceName == 'fw-london-01' and EventID == 123`)}},
		{ID: "vendor", Enabled: true, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t, `CommonSecurityLog | where DeviceVendor == 'Palo Alto Networks'`)}},
		{ID: "disabled", Enabled: false, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t, `CommonSecurityLog | where DeviceName == 'fw-london-01'`)}},
	}
	items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p}, rules)
	if err != nil || len(items) != 1 || items[0].Freshness.Status != backend.EvidenceAssessed || strings.Join(items[0].ConfirmedRules, ",") != "device" {
		t.Fatalf("producer evidence: %+v, %v", items, err)
	}
	if len(queries) != 1 || !strings.Contains(queries[0], `DeviceName == 'fw-london-01'`) || !strings.Contains(queries[0], "ingestion_time()") || strings.Contains(queries[0], "EventID") || !strings.Contains(queries[0], "ago(") {
		t.Fatalf("unexpected producer query: %v", queries)
	}
	p.Match = map[string]string{"DeviceProduct": "PAN-OS"}
	items, err = client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p}, nil)
	if err != nil || len(items) != 1 || items[0].Freshness.Status != backend.EvidenceUnavailable || len(queries) != 1 {
		t.Fatalf("missing identity column queried or reported fresh: %+v, %v", items, err)
	}
}

func TestProducerUsesExactAzureMonitorIdentities(t *testing.T) {
	const resourceID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/Ops/providers/Microsoft.Compute/virtualMachines/Linux-01"
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tables") && r.Method == http.MethodGet:
			fmt.Fprint(w, `{"value":[
				{"name":"Syslog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{
					"columns":[{"name":"Computer","type":"string"},{"name":"CollectorHostName","type":"string"}],
					"standardColumns":[{"name":"TimeGenerated","type":"datetime"},{"name":"_ResourceId","type":"string"}]}}},
				{"name":"Heartbeat","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{
					"columns":[{"name":"Computer","type":"string"}],
					"standardColumns":[{"name":"TimeGenerated","type":"datetime"},{"name":"_ResourceId","type":"string"}]}}}
			]}`)
		case strings.HasSuffix(r.URL.Path, "/query") && r.Method == http.MethodPost:
			var request logsQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			queries = append(queries, request.Query)
			writeAllowedLogsResult(w, "Syslog", `[{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[null]]}]`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := fixtureClient(server.URL, &recordingCredential{})
	feed := backend.ProducerExpectation{
		ID: "linux-syslog", Source: "Syslog", Basis: backend.FreshnessEventTime, MaxStale: 15 * time.Minute,
		Match: map[string]string{"Computer": "Linux-01", "CollectorHostName": "Relay-01", "_ResourceId": resourceID},
	}
	missing := feed
	missing.ID, missing.Source = "no-collector-column", "Heartbeat"
	rules := []backend.Rule{
		{ID: "exact", Enabled: true, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t,
			`Syslog | where _ResourceId == '`+resourceID+`' and Computer == 'Linux-01' | where CollectorHostName == 'Relay-01' | project TimeGenerated`)}},
		{ID: "table", Enabled: true, Patterns: []string{"Syslog"}},
		{ID: "partial", Enabled: true, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t,
			`Syslog | where Computer == 'Linux-01' and CollectorHostName == 'Relay-01'`)}},
		{ID: "different-case", Enabled: true, PredicateFreshness: []backend.PredicateFreshnessSelector{mustPredicateSelector(t,
			`Syslog | where _ResourceId == '`+resourceID+`' and Computer == 'linux-01' and CollectorHostName == 'Relay-01'`)}},
	}
	items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{feed, missing}, rules)
	if err != nil || len(items) != 2 {
		t.Fatalf("producer evidence: %+v, %v", items, err)
	}
	if items[0].ID != feed.ID || items[0].Freshness.Status != backend.EvidenceAssessed || strings.Join(items[0].ConfirmedRules, ",") != "exact" {
		t.Errorf("exact identity evidence: %+v", items[0])
	}
	if items[1].ID != missing.ID || items[1].Freshness.Status != backend.EvidenceUnavailable || len(items[1].ConfirmedRules) != 0 {
		t.Errorf("missing identity column evidence: %+v", items[1])
	}
	wantQuery := `Syslog | where TimeGenerated >= ago(24h) and TimeGenerated <= now() + 300s | where CollectorHostName == 'Relay-01' and Computer == 'Linux-01' and _ResourceId == '` + resourceID + `' | summarize LastEvent=max(TimeGenerated)`
	if len(queries) != 1 || queries[0] != wantQuery {
		t.Fatalf("unexpected producer queries: %v", queries)
	}
}

func TestProducerClockComparisonReusesQueriesAndPreservesClockEvidence(t *testing.T) {
	for _, eventFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("event clock fails=%t", eventFails), func(t *testing.T) {
			var queries []string
			latest := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
			older := latest.Add(-time.Hour)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/tables"):
					fmt.Fprint(w, `{"value":[{"name":"Syslog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"Computer","type":"string"}]}}}]}`)
				case strings.HasSuffix(r.URL.Path, "/query"):
					var request logsQueryRequest
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
						return
					}
					queries = append(queries, request.Query)
					last := older
					if strings.Contains(request.Query, "ingestion_time()") {
						last = latest
					} else if eventFails {
						http.Error(w, "private credential or query detail", http.StatusBadRequest)
						return
					}
					writeAllowedLogsResult(w, "Syslog", fmt.Sprintf(`[{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[%q]]}]`, last.Format(time.RFC3339)))
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client := fixtureClient(server.URL, &recordingCredential{})
			event := backend.ProducerExpectation{
				ID: "event", Source: "Syslog", Basis: backend.FreshnessEventTime, MaxStale: 15 * time.Minute, CompareClocks: true,
				Match: map[string]string{"Computer": "Linux-01"},
			}
			arrival := event
			arrival.ID, arrival.Basis, arrival.MaxStale = "arrival", backend.FreshnessIngestionTime, 30*time.Minute
			items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{event, arrival}, nil)
			if err != nil || len(items) != 2 || items[0].ID != "arrival" || items[1].ID != "event" {
				t.Fatalf("producer evidence: %+v, %v", items, err)
			}
			if items[0].Comparison == nil || items[1].Comparison == nil {
				t.Fatalf("comparison evidence missing: %+v", items)
			}
			if len(queries) != 2 || !strings.Contains(queries[0], "ingestion_time()") || strings.Contains(queries[1], "ingestion_time()") {
				t.Fatalf("expected one query per clock, got %v", queries)
			}
			for _, query := range queries {
				if !strings.Contains(query, `Computer == 'Linux-01'`) || !strings.Contains(query, "ago(24h)") {
					t.Fatalf("query lost selector or window: %s", query)
				}
			}
			for _, fresh := range []backend.FreshnessEvidence{items[0].Freshness, *items[1].Comparison} {
				if fresh.Status != backend.EvidenceAssessed || !fresh.LastEvent.Equal(latest) {
					t.Errorf("wrong arrival evidence: %+v", fresh)
				}
			}
			for _, regular := range []backend.FreshnessEvidence{items[1].Freshness, *items[0].Comparison} {
				if eventFails {
					if regular.Status != backend.EvidenceIncomplete || !regular.LastEvent.IsZero() || strings.Contains(regular.Detail, "private") {
						t.Errorf("failed event query evidence: %+v", regular)
					}
				} else if regular.Status != backend.EvidenceAssessed || !regular.LastEvent.Equal(older) {
					t.Errorf("wrong event evidence: %+v", regular)
				}
			}
		})
	}
}

func TestProducerClockComparisonYieldsToPrimaryBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tables"):
			fmt.Fprint(w, `{"value":[{"name":"Syslog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"Computer","type":"string"}]}}}]}`)
		case strings.HasSuffix(r.URL.Path, "/query"):
			writeAllowedLogsResult(w, "Syslog", `[{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[null]]}]`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := fixtureClient(server.URL, &recordingCredential{})
	client.logsQueryLimit = 2
	a := backend.ProducerExpectation{
		ID: "a", Source: "Syslog", Basis: backend.FreshnessIngestionTime, MaxStale: 15 * time.Minute, CompareClocks: true,
		Match: map[string]string{"Computer": "Linux-01"},
	}
	z := a
	z.ID, z.CompareClocks = "z", false
	z.Match = map[string]string{"Computer": "Linux-02"}
	items, err := client.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{a, z}, nil)
	if err != nil || len(items) != 2 || items[0].ID != "a" || items[1].ID != "z" {
		t.Fatalf("producer evidence: %+v, %v", items, err)
	}
	if items[0].Freshness.Status != backend.EvidenceAssessed || items[1].Freshness.Status != backend.EvidenceAssessed || items[1].Comparison != nil {
		t.Fatalf("comparison changed primary evidence: %+v", items)
	}
	comparison := items[0].Comparison
	if comparison == nil || comparison.Status != backend.EvidenceIncomplete || !strings.Contains(comparison.Detail, "budget") {
		t.Fatalf("budget-exhausted comparison: %+v", comparison)
	}
}

func TestProducerApostropheIsNotAdjacentLiterals(t *testing.T) {
	p := backend.ProducerExpectation{ID: "edge", Source: "Syslog", Basis: backend.FreshnessEventTime, MaxStale: time.Hour}
	for name, want := range map[string]string{
		"O'Brien":     `Computer == "O'Brien"`,
		`Node "west"`: `Computer == 'Node "west"'`,
	} {
		p.Match = map[string]string{"Computer": name}
		s, err := ProducerSelector(p)
		if err != nil || s.Expression != want || !producerFilterRequires(want, s.Expression) {
			t.Fatalf("selector %q: %q, %v", name, s.Expression, err)
		}
		if producerFilterRequires(`Computer == 'O''Brien'`, s.Expression) {
			t.Fatal("an adjacent string was treated as an embedded quote")
		}
	}
}

func TestProducerSelectorRequiresIdentityAndBounds(t *testing.T) {
	p := backend.ProducerExpectation{ID: "edge-fw", Source: "CommonSecurityLog", Match: map[string]string{"DeviceVendor": "Palo Alto Networks", "DeviceProduct": "PAN-OS", "DeviceName": "fw-london-01"}, MaxStale: 15 * time.Minute, Basis: backend.FreshnessIngestionTime}
	s, err := ProducerSelector(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Fields) != 3 {
		t.Fatalf("selector: %+v", s)
	}
	for _, field := range []string{"EventID", "OperationName", "DeviceName | take 1", "computer", "_ResourceID"} {
		bad := p
		bad.Match = map[string]string{field: "1"}
		if _, err := ProducerSelector(bad); err == nil {
			t.Fatalf("accepted non-identity field %q", field)
		}
	}
	for _, value := range []string{"", "bad\nvalue", "bad\x1bvalue", strings.Repeat("a", 257)} {
		bad := p
		bad.Match = map[string]string{"DeviceName": value}
		if _, err := ProducerSelector(bad); err == nil {
			t.Fatalf("accepted unsafe identity %q", value)
		}
	}
	tooMany := p
	tooMany.Match = map[string]string{"DeviceVendor": "Palo Alto Networks", "DeviceProduct": "PAN-OS", "DeviceName": "fw-london-01", "Computer": "linux-01"}
	if _, err := ProducerSelector(tooMany); err == nil {
		t.Fatal("accepted more than three identity fields")
	}
	p.MaxStale = 48 * time.Hour
	if _, err := ProducerSelector(p); err == nil {
		t.Fatal("accepted threshold outside query window")
	}
}

func TestProducerDependencyRequiresIdentityConjunction(t *testing.T) {
	p := `DeviceProduct == "PAN-OS" and DeviceVendor == "Palo Alto Networks"`
	for _, query := range []string{
		`DeviceVendor == "Palo Alto Networks" and DeviceProduct == "PAN-OS"`,
		`DeviceVendor == "Palo Alto Networks" and EventID == 123 and DeviceProduct == "PAN-OS"`,
	} {
		if !producerFilterRequires(query, p) {
			t.Errorf("missed dependency: %s", query)
		}
	}
	for _, query := range []string{`DeviceVendor == "Palo Alto Networks"`, `DeviceProduct == "FortiGate"`, `DeviceProduct == "PAN-OS" or DeviceVendor == "Palo Alto Networks"`} {
		if producerFilterRequires(query, p) {
			t.Errorf("invented dependency: %s", query)
		}
	}
	if producerFilterRequires(`DeviceVendor == "Palo Alto Networks" and DeviceProduct == "PAN-OS"`, p+` and DeviceName == "fw-london-01"`) {
		t.Fatal("table/vendor consumer became device dependency")
	}
}
