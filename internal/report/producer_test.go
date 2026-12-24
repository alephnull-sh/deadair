package report

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
)

func TestProducerFindingsMaintenanceAndRecovery(t *testing.T) {
	now := time.Now().UTC()
	p := &Policy{Version: 1, GateClasses: []string{FindingProducerStale}, Producers: []ProducerPolicy{{ID: "edge-fw", Source: "CommonSecurityLog", Match: map[string]string{"DeviceName": "fw-london-01"}, MaxStale: "15m"}}}
	if err := p.validate(now); err != nil {
		t.Fatal(err)
	}
	rules := []backend.Rule{{ID: "feed", Name: "Firewall rule", Enabled: true, Severity: "high", Patterns: []string{"CommonSecurityLog"}}, {ID: "other", Name: "Other vendor", Enabled: true, Patterns: []string{"CommonSecurityLog"}}}
	g := graph.Build(rules, []backend.Source{{Name: "CommonSecurityLog", Docs: 100, LastEvent: now}})
	item := backend.ProducerEvidence{ID: "edge-fw", Source: "CommonSecurityLog", ConfirmedRules: []string{"feed"}, Freshness: backend.FreshnessEvidence{Status: backend.EvidenceAssessed, LastEvent: now.Add(-time.Hour), ObservedAt: now, Window: 24 * time.Hour}}
	opts := BuildOptions{Policy: p, Check: health.Check{MaxStale: time.Hour, Now: func() time.Time { return now }}, ProducerEvidence: []backend.ProducerEvidence{item}}
	r := BuildWithOptions("sentinel", g, opts)
	if len(r.Findings) != 1 || r.Findings[0].Class != FindingProducerStale || r.ExitCode() != ExitFindings || len(r.DeadDetections) != 0 {
		t.Fatalf("producer gate: %+v", r.Findings)
	}
	feed := r.Producers[0]
	if len(feed.ConfirmedDetections) != 1 || feed.ConfirmedDetections[0].RuleID != "feed" || len(feed.OtherTableConsumers) != 1 {
		t.Fatalf("producer associations: %+v", feed)
	}
	if feed.Comparison != nil {
		t.Fatal("default producer report included a clock comparison")
	}
	previous := r.Findings[0]
	now = now.Add(time.Minute)
	p.Producers[0].CompareClocks = true
	p.Producers[0].FieldPresence = &backend.FieldExpectation{Field: "Message", MinEvents: 1, MinPercent: 50}
	opts.ProducerEvidence[0].FieldPresence = &backend.FieldPresenceEvidence{
		Status: backend.EvidenceAssessed, ObservedAt: now, Events: 10, WithValue: 8, Method: "nonempty",
	}
	opts.ProducerEvidence[0].Comparison = &backend.FreshnessEvidence{
		Status: backend.EvidenceAssessed, LastEvent: now, ObservedAt: now, Window: 24 * time.Hour,
	}
	r = BuildWithOptions("sentinel", g, opts)
	comparison := r.Producers[0].Comparison
	if comparison == nil || comparison.Basis != backend.FreshnessEventTime || comparison.FreshnessStatus != "ok" {
		t.Fatalf("healthy comparison: %+v", comparison)
	}
	if len(r.Findings) != 1 || r.Findings[0].ID != previous.ID || r.ExitCode() != ExitFindings || findingRecoveryConfirmed(r, previous) {
		t.Fatalf("healthy comparison changed primary finding: %+v", r.Findings)
	}
	opts.Scope = map[string]bool{"OtherTable": true}
	r = BuildWithOptions("sentinel", g, opts)
	if len(r.SourceImpacts) != 0 || len(r.Producers[0].ConfirmedDetections) != 1 {
		t.Fatal("source display filter erased producer dependencies")
	}
	opts.Scope = nil
	opts.Check.Downtime = []health.DowntimeWindow{{Patterns: []string{"producer:edge-fw"}, Start: 0, End: 24 * time.Hour}}
	r = BuildWithOptions("sentinel", g, opts)
	if len(r.Findings) != 1 || !r.Findings[0].Suppressed || r.ExitCode() != ExitHealthy || r.Producers[0].Observation.FreshnessStatus != "stale" ||
		r.Producers[0].Comparison == nil || !r.Producers[0].Comparison.ExpectedDowntime || r.Producers[0].Comparison.FreshnessStatus != "ok" {
		t.Fatalf("maintenance erased observation: %+v", r)
	}
	if findingRecoveryConfirmed(r, previous) {
		t.Fatal("maintenance became recovery")
	}
	opts.Check.Downtime = nil
	for _, status := range []backend.EvidenceStatus{backend.EvidenceUnavailable, backend.EvidenceIncomplete} {
		opts.ProducerEvidence[0].Freshness.Status = status
		r = BuildWithOptions("sentinel", g, opts)
		if findingRecoveryConfirmed(r, previous) {
			t.Fatal("missing evidence became recovery")
		}
		if r.Producers[0].Observation.FreshnessStatus != "unknown" || r.Producers[0].Comparison == nil || r.Producers[0].Comparison.FreshnessStatus != "ok" {
			t.Fatalf("missing primary evidence: %+v", r.Producers[0])
		}
	}
	opts.ProducerEvidence[0].Freshness = backend.FreshnessEvidence{Status: backend.EvidenceAssessed, LastEvent: now, ObservedAt: now, Window: 24 * time.Hour}
	opts.ProducerEvidence[0].Comparison.LastEvent = now.Add(-time.Hour)
	r = BuildWithOptions("sentinel", g, opts)
	if r.Producers[0].Comparison == nil || r.Producers[0].Comparison.FreshnessStatus != "stale" || len(r.Findings) != 0 || !findingRecoveryConfirmed(r, previous) {
		t.Fatalf("stale comparison changed primary recovery: %+v", r.Producers[0])
	}
	for _, evidence := range []*backend.FreshnessEvidence{nil, {Status: backend.EvidenceIncomplete, Detail: "private comparison detail"}} {
		opts.ProducerEvidence[0].Comparison = evidence
		r = BuildWithOptions("sentinel", g, opts)
		comparison := r.Producers[0].Comparison
		if comparison == nil || comparison.Status != backend.EvidenceUnavailable || comparison.FreshnessStatus != "unknown" ||
			!findingRecoveryConfirmed(r, previous) || len(r.Findings) != 0 {
			t.Fatalf("unavailable comparison changed recovery: %+v", r.Producers[0])
		}
		r.Redact()
		encoded, err := json.Marshal(r)
		if err != nil || strings.Contains(string(encoded), "private comparison detail") || strings.Contains(string(encoded), "fw-london-01") {
			t.Fatalf("redacted producer report exposed identity or detail, marshal error %v", err)
		}
	}
	opts.ScanScope.Mode = "candidate"
	if r := BuildWithOptions("sentinel", g, opts); len(r.Producers) != 0 {
		t.Fatal("candidate scope included producer measurements")
	}
}

func TestProducerFieldPresenceUsesExactThresholds(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name            string
		events, present int64
		minEvents       int64
		minPercent      int
		verdict         string
	}{
		{name: "exact bounds", events: 20, present: 19, minEvents: 20, minPercent: 95, verdict: "within_threshold"},
		{name: "rounding would pass", events: 199, present: 189, minEvents: 20, minPercent: 95, verdict: "below_threshold"},
		{name: "all values absent", events: 20, minEvents: 20, minPercent: 95, verdict: "below_threshold"},
		{name: "minimum count", events: 19, present: 19, minEvents: 20, minPercent: 95, verdict: "insufficient_data"},
		{name: "no events", minEvents: 1, minPercent: 95, verdict: "insufficient_data"},
		{name: "maximum int64", events: math.MaxInt64, present: math.MaxInt64, minEvents: 1, minPercent: 100, verdict: "within_threshold"},
		{name: "overflow would pass", events: math.MaxInt64, present: math.MaxInt64 - 1, minEvents: 1, minPercent: 100, verdict: "below_threshold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ProducerPolicy{FieldPresence: &backend.FieldExpectation{Field: "Message", MinEvents: tc.minEvents, MinPercent: tc.minPercent}, duration: time.Hour}
			evidence := &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, Method: "nonempty", Events: tc.events, WithValue: tc.present}
			got := fieldPresenceHealth(p, evidence, now)
			if got.Verdict != tc.verdict || got.Status != backend.EvidenceAssessed || got.Events != tc.events || got.WithValue != tc.present {
				t.Errorf("field presence = %+v, want assessed %s", got, tc.verdict)
			}
		})
	}
}

func TestProducerFieldPresenceWithholdsUnusableEvidence(t *testing.T) {
	now := time.Now().UTC()
	p := ProducerPolicy{FieldPresence: &backend.FieldExpectation{Field: "Message", MinEvents: 1, MinPercent: 50}, duration: time.Hour}
	for _, tc := range []struct {
		name     string
		evidence *backend.FieldPresenceEvidence
		status   backend.EvidenceStatus
	}{
		{name: "missing", status: backend.EvidenceUnavailable},
		{name: "zero value", evidence: &backend.FieldPresenceEvidence{}, status: backend.EvidenceUnavailable},
		{name: "unavailable with counts", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceUnavailable, ObservedAt: now, Method: "nonempty", Events: 1, WithValue: 1}, status: backend.EvidenceUnavailable},
		{name: "partial with counts", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceIncomplete, ObservedAt: now, Method: "nonempty", Events: 1, WithValue: 1}, status: backend.EvidenceIncomplete},
		{name: "negative denominator", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, Method: "nonempty", Events: -1}, status: backend.EvidenceIncomplete},
		{name: "negative numerator", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, Method: "nonempty", Events: 1, WithValue: -1}, status: backend.EvidenceIncomplete},
		{name: "numerator above denominator", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, Method: "nonempty", Events: 1, WithValue: 2}, status: backend.EvidenceIncomplete},
		{name: "unknown method", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, Method: "unrecognized", Events: 1, WithValue: 1}, status: backend.EvidenceIncomplete},
		{name: "missing timestamp", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, Method: "nonempty", Events: 1, WithValue: 1}, status: backend.EvidenceIncomplete},
		{name: "future timestamp", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now.Add(time.Second), Method: "nonempty", Events: 1, WithValue: 1}, status: backend.EvidenceIncomplete},
		{name: "invalid timestamp", evidence: &backend.FieldPresenceEvidence{Status: backend.EvidenceAssessed, ObservedAt: now.AddDate(10_000, 0, 0), Method: "nonempty", Events: 1, WithValue: 1}, status: backend.EvidenceIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := fieldPresenceHealth(p, tc.evidence, now)
			if got.Status != tc.status || got.Verdict != "unknown" || got.Events != 0 || got.WithValue != 0 || got.WindowSeconds != 3600 {
				t.Errorf("field presence = %+v, want %s with withheld counts", got, tc.status)
			}
			if _, err := json.Marshal(got); err != nil {
				t.Errorf("cannot marshal field presence: %v", err)
			}
		})
	}
}

func TestProducerFieldPresenceReportContractAndPrivacy(t *testing.T) {
	now := time.Now().UTC()
	const field, detail = "custom.internal_field", "private backend detail"
	p := &Policy{Version: 1, GateClasses: []string{FindingProducerStale, FindingImpaired}, Producers: []ProducerPolicy{
		{ID: "edge-proxy", Source: "logs-prod", Match: map[string]string{"host.name": "private-host"}, MaxStale: "15m"},
	}}
	if err := p.validate(now); err != nil {
		t.Fatal(err)
	}
	g := graph.Build(
		[]backend.Rule{{ID: "rule", Name: "Rule", Enabled: true, Patterns: []string{"logs-prod"}, RequiredFields: []string{field}}},
		[]backend.Source{{Name: "logs-prod", Docs: 100, LastEvent: now}},
	)
	opts := BuildOptions{
		Policy: p, Check: health.Check{MaxStale: time.Hour, Now: func() time.Time { return now }},
		SourceFields: map[string]map[string]bool{"logs-prod": {field: true}},
		ProducerEvidence: []backend.ProducerEvidence{{
			ID: "edge-proxy", Source: "logs-prod",
			Freshness: backend.FreshnessEvidence{Status: backend.EvidenceAssessed, LastEvent: now, ObservedAt: now, Window: time.Hour},
			FieldPresence: &backend.FieldPresenceEvidence{
				Status: backend.EvidenceAssessed, ObservedAt: now, Method: "indexed", Events: 20, WithValue: 2, Detail: detail,
			},
		}},
	}
	schema := loadContractSchema(t, "report-v1.schema.json")
	validate := func(r *Report) {
		t.Helper()
		if r.SchemaVersion != "deadair.report.v1" {
			t.Fatalf("report schema version = %q", r.SchemaVersion)
		}
		if err := validateContract(schema, schema, nil, marshalContractValue(t, r), "$"); err != nil {
			t.Fatal(err)
		}
	}
	legacy := BuildWithOptions("elastic", g, opts)
	validate(legacy)
	data, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(data), `"field_presence"`) {
		t.Fatalf("legacy v1 report included field presence, marshal error %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Producers[0].FieldPresence != nil {
		t.Fatalf("legacy v1 report did not decode, unmarshal error %v", err)
	}

	p.Producers[0].FieldPresence = &backend.FieldExpectation{Field: field, MinEvents: 10, MinPercent: 90}
	r := BuildWithOptions("elastic", g, opts)
	validate(r)
	producer := r.Producers[0]
	presence := producer.FieldPresence
	if presence == nil || presence.Verdict != "below_threshold" || presence.Method != "indexed" || presence.WindowSeconds != 900 ||
		producer.Observation.FreshnessStatus != "ok" || len(r.Findings) != 0 || len(r.ImpairedDetections) != 0 || r.ExitCode() != ExitHealthy {
		t.Fatalf("field presence changed freshness, findings or required fields: producer %+v, findings %+v", producer, r.Findings)
	}
	r.Redact()
	validate(r)
	data, err = json.Marshal(r)
	if err != nil || strings.Contains(string(data), field) || strings.Contains(string(data), detail) || strings.Contains(string(data), "private-host") ||
		presence.Verdict != "below_threshold" || presence.WithValue != 2 {
		t.Fatalf("redaction exposed private field or detail, or changed aggregate evidence, marshal error %v", err)
	}
	opts.ProducerEvidence[0].Source = "other-source"
	presence = BuildWithOptions("elastic", g, opts).Producers[0].FieldPresence
	if presence == nil || presence.Status != backend.EvidenceUnavailable || presence.Verdict != "unknown" || presence.Events != 0 {
		t.Fatalf("measurement from another source was accepted: %+v", presence)
	}
}

func TestSummaryFindingRequiresPolicyAndPositiveRecovery(t *testing.T) {
	now := time.Now().UTC()
	item := backend.SummaryRuleRunEvidence{ID: "network-hourly", Output: backend.DependencyRef{Name: "NetworkSummary_CL"}, Status: backend.EvidenceAssessed, ObservedAt: now, RunAt: now.Add(-time.Minute), RunStatus: "Failed"}
	build := func() *Report {
		return BuildWithOptions("sentinel", emptyGraph(), BuildOptions{
			Check: health.Check{Now: func() time.Time { return now }}, SummaryRuleRunEvidence: []backend.SummaryRuleRunEvidence{item},
		})
	}
	r := build()
	if len(r.Findings) != 1 || r.ExitCode() != ExitHealthy {
		t.Fatalf("default pipeline finding: %+v", r.Findings)
	}
	previous := r.Findings[0]
	item.RunStatus = "Succeeded"
	item.Overdue = true
	item.Status = backend.EvidenceIncomplete
	r = build()
	if r.SummaryRuleRuns[0].HealthStatus != "late" || r.Findings[0].ID != previous.ID || findingRecoveryConfirmed(r, previous) {
		t.Fatal("overdue success recovered the pipeline")
	}
	item.Overdue = false
	item.Status = backend.EvidenceAssessed
	now = previous.LastSeen.Add(time.Minute)
	item.ObservedAt = now
	r = build()
	if findingRecoveryConfirmed(r, previous) {
		t.Fatal("rereading an old successful execution became recovery")
	}
	item.RunAt = previous.LastSeen.Add(30 * time.Second)
	r = build()
	if !findingRecoveryConfirmed(r, previous) {
		t.Fatal("current successful pipeline did not recover")
	}
	item.RunAt = now.Add(time.Minute)
	item.RunStatus = "Failed"
	r = build()
	if r.SummaryRuleRuns[0].HealthStatus != "unknown" || len(r.Findings) != 0 {
		t.Fatal("summary after scan was presented as a confirmed failure")
	}
}

func TestUnavailableSummaryCannotBecomeOverdueFromAFlagAlone(t *testing.T) {
	now := time.Now().UTC()
	for _, status := range []backend.EvidenceStatus{backend.EvidenceUnavailable, backend.EvidenceDisabled} {
		item := backend.SummaryRuleRunEvidence{Status: status, RunStatus: "Succeeded", RunAt: now.Add(-time.Hour), ObservedAt: now, Overdue: true}
		if got := summaryHealth(item); got != "unknown" {
			t.Fatalf("%s evidence became %s", status, got)
		}
	}
}

func TestRedactedSummaryRecoveryKeepsEvidenceIdentity(t *testing.T) {
	now := time.Now().UTC()
	newReport := func() *Report {
		return &Report{SchemaVersion: ReportSchemaVersion, Backend: "sentinel", Instance: "workspace", TargetID: "target",
			Scope: ScanScope{Mode: "installed", ConfigurationID: "config"}}
	}
	older := newReport()
	older.GeneratedAt = now
	older.Findings = []Finding{{ID: "finding", Class: FindingSummaryPipeline, Source: "NetworkSummary_CL", Dependency: "network-summary#latest-run", LastSeen: now}}
	newer := newReport()
	runAt := now.Add(time.Minute)
	newer.GeneratedAt = runAt.Add(time.Minute)
	newer.SummaryRuleRuns = []SummaryRuleRun{{ID: "network-summary#latest-run", Output: backend.DependencyRef{Name: "NetworkSummary_CL", Monitorable: true},
		Status: backend.EvidenceAssessed, HealthStatus: "ok", RunStatus: "Succeeded", RunAt: &runAt, ObservedAt: runAt.Add(time.Minute)}}
	older.Redact()
	newer.Redact()
	if older.Findings[0].Dependency != newer.SummaryRuleRuns[0].ID {
		t.Fatal("redaction broke the finding-to-execution identity")
	}
	diff, err := Diff(older, newer)
	if err != nil || len(diff.RecoveredFindings) != 1 || diff.RecoveredFindings[0].ID != older.Findings[0].ID {
		t.Fatalf("redacted summary recovery: %+v, %v", diff, err)
	}
}
