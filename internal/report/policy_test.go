package report

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/state"
)

func TestInvestigationGuidePoliciesLoad(t *testing.T) {
	data, err := os.ReadFile("../../docs/investigate.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, ending := range []string{"\n", "\r\n"} {
		t.Run(fmt.Sprintf("line ending %q", ending), func(t *testing.T) {
			blocks := regexp.MustCompile("(?s)```json\\r?\\n(.*?)\\r?\\n```").FindAllStringSubmatch(strings.ReplaceAll(text, "\n", ending), -1)
			count := 0
			for _, block := range blocks {
				body := block[1]
				if !strings.Contains(body, `"version"`) {
					continue // Downtime files have a separate format.
				}
				writePolicy(t, body, time.Now().UTC())
				count++
			}
			if count != 2 {
				t.Fatalf("checked %d policies, want 2", count)
			}
		})
	}
}

func writePolicy(t *testing.T, body string, now time.Time) *Policy {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(path, now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func policyFixture(now time.Time, store *state.Store, p *Policy) *Report {
	g := graph.Build(
		[]backend.Rule{{ID: "logical-1", BackendObjectID: "saved-1", Name: "Rule", Enabled: true, Severity: "high", Patterns: []string{"logs-*"}}},
		[]backend.Source{{Name: "logs-prod", Docs: 10, LastEvent: now.Add(-45 * time.Minute)}},
	)
	return BuildWithOptions("elastic", g, BuildOptions{
		Check:  health.Check{MaxStale: 30 * time.Minute, Now: func() time.Time { return now }},
		Policy: p, Store: store, TargetID: "target-prod", Instance: "prod",
		ScanScope: ScanScope{Mode: "installed", Stateful: store != nil},
	})
}

func TestPolicySourceThresholdAndExpiredAcceptance(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	p := writePolicy(t, fmt.Sprintf(`{
  "version": 1,
  "severity_threshold": "high",
  "gate_classes": ["dead-detection", "source-degraded", "partial-input"],
  "sources": [{"pattern": "logs-*", "max_stale": "1h"}],
  "accepted": [{"finding_id": "unused-id", "reason": "migration", "expires_at": %q}]
}`, now.Add(-time.Hour).Format(time.RFC3339)), now)
	r := policyFixture(now, nil, p)
	if r.Summary.DegradedSources != 0 || r.Summary.DeadDetections != 0 {
		t.Fatalf("per-source max_stale was not applied: %+v", r.Summary)
	}
	if r.Policy == nil || r.Policy.AcceptedExpired != 1 {
		t.Fatalf("expired acceptance summary = %+v", r.Policy)
	}
}

func TestExpiredAcceptanceDoesNotSuppressGate(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	findingID := stableFindingID("target-prod", "prod", "elastic", FindingDead, "logical-1", ReasonStarved, "", "")
	p := writePolicy(t, fmt.Sprintf(`{
  "version": 1,
  "gate_classes": ["dead-detection"],
  "accepted": [{"finding_id": %q, "reason": "temporary migration", "expires_at": %q}]
}`, findingID, now.Add(-time.Minute).Format(time.RFC3339)), now)
	r := policyFixture(now, nil, p)
	var got *Finding
	for i := range r.Findings {
		if r.Findings[i].ID == findingID {
			got = &r.Findings[i]
		}
	}
	if got == nil || got.Accepted == nil || got.Accepted.Status != "expired" || !got.Gates {
		t.Fatalf("expired accepted finding = %+v", got)
	}
	if r.ExitCode() != ExitFindings {
		t.Fatalf("exit = %d, want findings", r.ExitCode())
	}
}

func TestActiveAcceptanceSuppressesGate(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	findingID := stableFindingID("target-prod", "prod", "elastic", FindingDead, "logical-1", ReasonStarved, "", "")
	p := writePolicy(t, fmt.Sprintf(`{
  "version": 1,
  "gate_classes": ["dead-detection"],
  "accepted": [{"finding_id": %q, "reason": "temporary migration", "expires_at": %q}]
}`, findingID, now.Add(time.Hour).Format(time.RFC3339)), now)
	r := policyFixture(now, nil, p)
	for _, finding := range r.Findings {
		if finding.ID == findingID {
			if finding.Accepted == nil || finding.Accepted.Status != "active" || finding.Gates {
				t.Fatalf("active accepted finding = %+v", finding)
			}
			if r.ExitCode() != ExitHealthy {
				t.Fatalf("exit = %d, want healthy", r.ExitCode())
			}
			return
		}
	}
	t.Fatal("accepted finding not found")
}

func TestFindingLifecycleAndIdentity(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	store := state.New()
	first := policyFixture(now, store, nil)
	second := policyFixture(now.Add(time.Minute), store, nil)
	if len(first.Findings) == 0 || len(second.Findings) == 0 {
		t.Fatal("expected findings")
	}
	byID := map[string]Finding{}
	for _, finding := range second.Findings {
		byID[finding.ID] = finding
	}
	for _, finding := range first.Findings {
		later, ok := byID[finding.ID]
		if !ok {
			t.Fatalf("finding ID changed across scans: %s", finding.ID)
		}
		if later.Occurrences != 2 || !later.FirstSeen.Equal(finding.FirstSeen) {
			t.Fatalf("lifecycle = %+v then %+v", finding, later)
		}
	}

	healthyGraph := graph.Build(
		[]backend.Rule{{ID: "logical-1", BackendObjectID: "saved-2", Name: "Rule", Enabled: true, Severity: "high", Patterns: []string{"logs-*"}}},
		[]backend.Source{{Name: "logs-prod", Docs: 10, LastEvent: now.Add(2 * time.Minute)}},
	)
	recovered := BuildWithOptions("elastic", healthyGraph, BuildOptions{
		Check: health.Check{MaxStale: 30 * time.Minute, Now: func() time.Time { return now.Add(2 * time.Minute) }},
		Store: store, TargetID: "target-prod", Instance: "prod",
		ScanScope: ScanScope{Mode: "installed", Stateful: true},
	})
	if len(recovered.RecoveredFindings) == 0 {
		t.Fatal("expected recovered findings")
	}
	for _, finding := range recovered.RecoveredFindings {
		if finding.RecoveredAt == nil {
			t.Fatalf("recovered finding lacks recovered_at: %+v", finding)
		}
	}
	// A new Elastic saved-object ID must not change logical finding identity.
	for _, finding := range first.Findings {
		if strings.Contains(finding.ID, "saved") {
			t.Fatalf("finding ID exposes storage identity: %s", finding.ID)
		}
	}
}

func TestFindingLifecycleIsolatedByScanScope(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	store := state.New()
	rule := backend.Rule{ID: "logical-1", Name: "Rule", Enabled: true, Severity: "high", Patterns: []string{"logs-*"}}
	stale := graph.Build([]backend.Rule{rule}, []backend.Source{{Name: "logs-prod", Docs: 10, LastEvent: now.Add(-time.Hour)}})
	installedScope := ScanScope{Mode: "installed", Stateful: true, ConfigurationID: "config-installed"}
	first := BuildWithOptions("elastic", stale, BuildOptions{
		Check: health.Check{MaxStale: 30 * time.Minute, Now: func() time.Time { return now }},
		Store: store, TargetID: "target-prod", Instance: "prod", ScanScope: installedScope,
	})
	if len(first.Findings) == 0 {
		t.Fatal("expected installed-scan findings")
	}

	candidate := BuildWithOptions("elastic", graph.Build([]backend.Rule{rule}, []backend.Source{{Name: "logs-prod", Docs: 10, LastEvent: now}}), BuildOptions{
		Check: health.Check{MaxStale: 30 * time.Minute, Now: func() time.Time { return now.Add(time.Minute) }},
		Store: store, TargetID: "target-prod", Instance: "prod", SkipUnused: true,
		ScanScope: ScanScope{Mode: "candidate", Stateful: true, ConfigurationID: "config-candidate", CandidateRuleIDs: []string{"logical-1"}},
	})
	if len(candidate.RecoveredFindings) != 0 {
		t.Fatalf("candidate scan recovered installed findings: %+v", candidate.RecoveredFindings)
	}

	recovered := BuildWithOptions("elastic", graph.Build([]backend.Rule{rule}, []backend.Source{{Name: "logs-prod", Docs: 10, LastEvent: now.Add(2 * time.Minute)}}), BuildOptions{
		Check: health.Check{MaxStale: 30 * time.Minute, Now: func() time.Time { return now.Add(2 * time.Minute) }},
		Store: store, TargetID: "target-prod", Instance: "prod", ScanScope: installedScope,
	})
	if len(recovered.RecoveredFindings) == 0 {
		t.Fatal("returning to the installed scope did not recover its prior findings")
	}
}

func TestPolicyRejectsMalformedInput(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"gate_classes":["unknown"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path, now); err == nil {
		t.Fatal("unknown finding class was accepted")
	}
}

func TestPolicyLoadsAzureMonitorProducerIdentity(t *testing.T) {
	p := writePolicy(t, `{
  "version": 1,
  "gate_classes": ["producer-stale"],
  "producers": [{
    "id": "linux-syslog",
    "source": "Syslog",
    "match": {
      "Computer": "Linux-01",
      "CollectorHostName": "Relay-01",
      "_ResourceId": "/subscriptions/example/resourceGroups/Ops/providers/Microsoft.Compute/virtualMachines/Linux-01"
    },
    "max_stale": "15m",
    "compare_clocks": true
  }]
}`, time.Now().UTC())
	got := p.ProducerExpectations()
	if len(got) != 1 || got[0].Basis != backend.FreshnessIngestionTime || got[0].MaxStale != 15*time.Minute || !got[0].CompareClocks || got[0].FieldPresence != nil {
		t.Fatalf("producer expectations = %+v", got)
	}
	for field, value := range map[string]string{
		"Computer":          "Linux-01",
		"CollectorHostName": "Relay-01",
		"_ResourceId":       "/subscriptions/example/resourceGroups/Ops/providers/Microsoft.Compute/virtualMachines/Linux-01",
	} {
		if got[0].Match[field] != value {
			t.Errorf("match[%q] = %q, want %q", field, got[0].Match[field], value)
		}
	}
}

func TestPolicyLoadsSearchProducerFieldPresence(t *testing.T) {
	for _, key := range []string{"host.name", "agent.id", "event.dataset", "data_stream.dataset", "observer.name", "service.name"} {
		t.Run(key, func(t *testing.T) {
			p := writePolicy(t, fmt.Sprintf(`{
  "version": 1,
  "gate_classes": ["producer-stale"],
  "producers": [{
    "id": "edge-proxy",
    "source": "logs-proxy",
    "match": {%q: "edge-01"},
    "max_stale": "30m",
    "field_presence": {"field": "request.method", "min_events": 1000000, "min_percent": 100}
  }]
}`, key), time.Now().UTC())
			got := p.ProducerExpectations()[0]
			if got.Basis != backend.FreshnessEventTime || got.Match[key] != "edge-01" || got.MaxStale != 30*time.Minute ||
				got.FieldPresence == nil || *got.FieldPresence != (backend.FieldExpectation{Field: "request.method", MinEvents: 1_000_000, MinPercent: 100}) {
				t.Fatalf("producer expectation = %+v, field presence = %+v", got, got.FieldPresence)
			}
		})
	}
}

func TestPolicyRejectsUnsupportedProducerIdentity(t *testing.T) {
	for _, match := range []string{`"Computer":"a","host.name":"b"`, `"host.id":"a"`} {
		path := filepath.Join(t.TempDir(), "policy.json")
		body := fmt.Sprintf(`{"version":1,"gate_classes":["producer-stale"],"producers":[{"id":"feed","source":"logs","match":{%s},"max_stale":"15m"}]}`, match)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicy(path, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), ".match") {
			t.Errorf("LoadPolicy with match {%s} = %v, want identity error", match, err)
		}
	}
}

func TestPolicyRequiresExplicitFieldPresenceThresholds(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "null", body: `null`},
		{name: "list", body: `[]`},
		{name: "empty", body: `{}`},
		{name: "missing field", body: `{"min_events":1,"min_percent":1}`},
		{name: "expression", body: `{"field":"ProcessName | count","min_events":1,"min_percent":1}`},
		{name: "malformed path", body: `{"field":"process..name","min_events":1,"min_percent":1}`},
		{name: "missing minimum count", body: `{"field":"ProcessName","min_percent":1}`},
		{name: "missing minimum percent", body: `{"field":"ProcessName","min_events":1}`},
		{name: "null minimum count", body: `{"field":"ProcessName","min_events":null,"min_percent":1}`},
		{name: "fractional minimum count", body: `{"field":"ProcessName","min_events":1.5,"min_percent":1}`},
		{name: "fractional minimum percent", body: `{"field":"ProcessName","min_events":1,"min_percent":1.5}`},
		{name: "zero minimum count", body: `{"field":"ProcessName","min_events":0,"min_percent":1}`},
		{name: "zero minimum percent", body: `{"field":"ProcessName","min_events":1,"min_percent":0}`},
		{name: "excess minimum count", body: `{"field":"ProcessName","min_events":1000001,"min_percent":1}`},
		{name: "excess minimum percent", body: `{"field":"ProcessName","min_events":1,"min_percent":101}`},
		{name: "extra key", body: `{"field":"ProcessName","min_events":1,"min_percent":1,"query":"where true"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.json")
			body := fmt.Sprintf(`{"version":1,"gate_classes":["producer-stale"],"producers":[{"id":"feed","source":"Syslog","match":{"Computer":"a"},"max_stale":"15m","field_presence":%s}]}`, tc.body)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadPolicy(path, time.Now().UTC()); err == nil {
				t.Fatal("invalid field_presence was accepted")
			}
		})
	}
}

func TestProducerPolicyReservesClockQueryBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		producers  int
		comparison int
		presence   int
		wantError  bool
	}{
		{name: "twenty primary clocks", producers: 20},
		{name: "twenty-one primary clocks", producers: 21, wantError: true},
		{name: "twenty mixed clocks", producers: 19, comparison: 1},
		{name: "ten producers comparing clocks", producers: 10, comparison: 10},
		{name: "twenty-one mixed clocks", producers: 19, comparison: 2, wantError: true},
		{name: "twenty mixed measurements", producers: 10, comparison: 4, presence: 6},
		{name: "twenty-one mixed measurements", producers: 10, comparison: 4, presence: 7, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Policy{Version: 1, GateClasses: []string{FindingProducerStale}}
			for i := 0; i < tc.producers; i++ {
				item := ProducerPolicy{
					ID: fmt.Sprintf("producer-%d", i), Source: "Syslog", Match: map[string]string{"Computer": "Linux-01"},
					MaxStale: "15m", CompareClocks: i < tc.comparison,
				}
				if i < tc.presence {
					item.FieldPresence = &backend.FieldExpectation{Field: "ProcessName", MinEvents: 1, MinPercent: 1}
				}
				p.Producers = append(p.Producers, item)
			}
			if err := p.validate(time.Now().UTC()); (err != nil) != tc.wantError {
				t.Fatalf("validate() = %v, want error %t", err, tc.wantError)
			}
		})
	}
}

func TestPolicySourceAnnotationsWithoutMaxStale(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	p := writePolicy(t, `{
  "version": 1,
  "gate_classes": ["dead-detection"],
  "sources": [{
    "pattern": "logs-*",
    "owner": "Linux platform",
    "runbook": "https://wiki.example.net/runbooks/linux"
  }]
}`, now)
	if got := p.MaxStaleFor("logs-prod", 30*time.Minute); got != 30*time.Minute {
		t.Fatalf("MaxStaleFor = %s, want fallback 30m", got)
	}
	r := policyFixture(now, nil, p)
	if len(r.SourceImpacts) != 1 || r.SourceImpacts[0].Owner != "Linux platform" || r.SourceImpacts[0].Runbook != "https://wiki.example.net/runbooks/linux" {
		t.Fatalf("SourceImpacts = %+v", r.SourceImpacts)
	}

	emptyPath := filepath.Join(t.TempDir(), "empty-source.json")
	if err := os.WriteFile(emptyPath, []byte(`{"version":1,"gate_classes":["dead-detection"],"sources":[{"pattern":"logs-*"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(emptyPath, now); err == nil {
		t.Fatal("expected empty source policy without max_stale/owner/runbook to fail")
	}
}
