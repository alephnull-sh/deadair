package report

import (
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/state"
)

func findingRecoveryConfirmed(current *Report, previous Finding) bool {
	recovery := findingRecovery{report: current}
	return recovery.confirmed(previous)
}

func TestProducerFreshnessUsesEachClockObservationTime(t *testing.T) {
	started := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	const source, producer = "CommonSecurityLog", "edge-fw"
	policy := &Policy{Version: 1, GateClasses: []string{FindingProducerStale}, Producers: []ProducerPolicy{
		{ID: producer, Source: source, Match: map[string]string{"DeviceName": "fw"}, MaxStale: "1m", CompareClocks: true},
	}}
	if err := policy.validate(started); err != nil {
		t.Fatal(err)
	}
	store := state.New()
	opts := recoveryOptions(store)
	opts.Policy = policy
	generatedAt := started
	opts.Check.Now = func() time.Time { return generatedAt }
	opts.ProducerEvidence = []backend.ProducerEvidence{{ID: producer, Source: source, Freshness: backend.FreshnessEvidence{
		Status: backend.EvidenceAssessed, ObservedAt: started, LastEvent: started.Add(-time.Hour), Window: 24 * time.Hour,
	}}}
	older := BuildWithOptions("sentinel", emptyGraph(), opts)
	finding := recoveryProofFinding(t, older, "", "feed-quiet")

	primary := &opts.ProducerEvidence[0].Freshness
	primary.ObservedAt = started.Add(time.Minute)
	primary.LastEvent = primary.ObservedAt.Add(-time.Second)
	comparisonAt := started.Add(10 * time.Minute)
	opts.ProducerEvidence[0].Comparison = &backend.FreshnessEvidence{
		Status: backend.EvidenceAssessed, ObservedAt: comparisonAt, LastEvent: comparisonAt.Add(-2 * time.Second), Window: 24 * time.Hour,
	}
	generatedAt = started.Add(20 * time.Minute)
	newer := BuildWithOptions("sentinel", emptyGraph(), opts)
	feed := newer.Producers[0]
	if newer.ExitCode() != ExitHealthy || feed.Observation.FreshnessStatus != "ok" || feed.Observation.AgeSeconds != 1 ||
		feed.Comparison == nil || feed.Comparison.FreshnessStatus != "ok" || feed.Comparison.AgeSeconds != 2 {
		t.Fatalf("expected each clock to be fresh as of its observation: %+v, comparison %+v", feed.Observation, feed.Comparison)
	}
	assertRecoveryProof(t, store, older, newer, finding, true)

	// Maintenance starts after both observations, during report generation.
	opts.Check.Downtime = []health.DowntimeWindow{{Patterns: []string{source}, Start: 12*time.Hour + 15*time.Minute, End: 13 * time.Hour}}
	duringDowntime := BuildWithOptions("sentinel", emptyGraph(), opts)
	feed = duringDowntime.Producers[0]
	if !feed.Observation.ExpectedDowntime || !feed.Comparison.ExpectedDowntime || findingRecoveryConfirmed(duringDowntime, finding) {
		t.Errorf("maintenance at generation did not suppress recovery: %+v, comparison %+v", feed.Observation, feed.Comparison)
	}
}

func TestProducerRecoveryRequiresCurrentPrimaryMeasurement(t *testing.T) {
	started := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	const source, producer = "CommonSecurityLog", "edge-fw"
	for _, tc := range []struct {
		name   string
		change func(*backend.FreshnessEvidence, time.Time)
		want   bool
	}{
		{name: "new assessment with a fresh event", want: true},
		{name: "replayed assessment", change: func(e *backend.FreshnessEvidence, _ time.Time) { e.ObservedAt = started }},
		{name: "missing observation time", change: func(e *backend.FreshnessEvidence, _ time.Time) { e.ObservedAt = time.Time{} }},
		{name: "future observation time", change: func(e *backend.FreshnessEvidence, at time.Time) { e.ObservedAt = at.Add(time.Second) }},
		{name: "future event inside clock tolerance", change: func(e *backend.FreshnessEvidence, at time.Time) { e.LastEvent = at.Add(time.Second) }},
		{name: "event outside observation clock tolerance", change: func(e *backend.FreshnessEvidence, at time.Time) {
			e.ObservedAt, e.LastEvent = at.Add(-backend.FreshnessClockSkew-time.Second), at
		}},
		{name: "inventory only", change: func(e *backend.FreshnessEvidence, _ time.Time) { e.Method = "source-inventory" }},
		{name: "incomplete assessment", change: func(e *backend.FreshnessEvidence, _ time.Time) { e.Status = backend.EvidenceIncomplete }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := state.New()
			policy := &Policy{Version: 1, GateClasses: []string{FindingProducerStale}, Producers: []ProducerPolicy{
				{ID: producer, Source: source, Match: map[string]string{"DeviceName": "fw"}, MaxStale: "15m", CompareClocks: true},
			}}
			if err := policy.validate(started); err != nil {
				t.Fatal(err)
			}
			build := func(at time.Time, primary backend.FreshnessEvidence, comparison *backend.FreshnessEvidence) *Report {
				opts := recoveryOptions(store)
				opts.Policy = policy
				opts.Check.Now = func() time.Time { return at }
				opts.ProducerEvidence = []backend.ProducerEvidence{{ID: producer, Source: source, Freshness: primary, Comparison: comparison}}
				return BuildWithOptions("sentinel", emptyGraph(), opts)
			}
			old := build(started, backend.FreshnessEvidence{Status: backend.EvidenceAssessed, ObservedAt: started,
				LastEvent: started.Add(-time.Hour), Window: 24 * time.Hour}, nil)
			finding := recoveryProofFinding(t, old, "", "feed-quiet")
			at := started.Add(10 * time.Minute)
			evidence := backend.FreshnessEvidence{Status: backend.EvidenceAssessed, ObservedAt: at, LastEvent: started, Window: 24 * time.Hour}
			if tc.change != nil {
				tc.change(&evidence, at)
			}
			comparison := backend.FreshnessEvidence{Status: backend.EvidenceAssessed, ObservedAt: at.Add(time.Second), LastEvent: at, Window: 24 * time.Hour}
			current := build(at, evidence, &comparison)
			if got := current.Producers[0].Comparison; got == nil || got.Status != backend.EvidenceUnavailable || got.FreshnessStatus != "unknown" {
				t.Errorf("future clock comparison = %+v, want unavailable", got)
			}
			assertRecoveryProof(t, store, old, current, finding, tc.want)
		})
	}
}

func TestSummaryRecoveryRequiresCurrentSuccessfulExecution(t *testing.T) {
	started := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	const source, pipeline = "NetworkSummary_CL", "network-hourly"
	for _, tc := range []struct {
		name   string
		change func(*backend.SummaryRuleRunEvidence, time.Time)
		want   bool
	}{
		{name: "new successful execution", want: true},
		{name: "previous execution reread", change: func(e *backend.SummaryRuleRunEvidence, _ time.Time) { e.RunAt = started }},
		{name: "future observation", change: func(e *backend.SummaryRuleRunEvidence, at time.Time) { e.ObservedAt = at.Add(time.Second) }},
		{name: "future execution", change: func(e *backend.SummaryRuleRunEvidence, at time.Time) { e.RunAt = at.Add(time.Second) }},
		{name: "definition modified after execution", change: func(e *backend.SummaryRuleRunEvidence, at time.Time) { e.RuleModifiedAt = at }},
		{name: "incomplete success", change: func(e *backend.SummaryRuleRunEvidence, _ time.Time) { e.Status = backend.EvidenceIncomplete }},
		{name: "overdue assessed success", change: func(e *backend.SummaryRuleRunEvidence, _ time.Time) { e.Overdue = true }},
		{name: "maintenance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := state.New()
			build := func(at time.Time, evidence backend.SummaryRuleRunEvidence, maintenance bool) *Report {
				opts := recoveryOptions(store)
				opts.Check.Now = func() time.Time { return at }
				if maintenance {
					opts.Check.Downtime = []health.DowntimeWindow{{Patterns: []string{source}, End: 24 * time.Hour}}
				}
				opts.SummaryRuleRunEvidence = []backend.SummaryRuleRunEvidence{evidence}
				return BuildWithOptions("sentinel", emptyGraph(), opts)
			}
			evidence := backend.SummaryRuleRunEvidence{ID: pipeline, Output: backend.DependencyRef{Name: source, Kind: "telemetry_table", Monitorable: true},
				Status: backend.EvidenceAssessed, ObservedAt: started, RunAt: started.Add(-time.Minute), RunStatus: "Failed"}
			old := build(started, evidence, false)
			finding := recoveryProofFinding(t, old, "", "pipeline-unhealthy")
			at := started.Add(time.Minute)
			evidence.ObservedAt, evidence.RunAt, evidence.RunStatus = at, at.Add(-time.Second), "Succeeded"
			if tc.change != nil {
				tc.change(&evidence, at)
			}
			current := build(at, evidence, tc.name == "maintenance")
			assertRecoveryProof(t, store, old, current, finding, tc.want)
		})
	}
}

func TestMonitoringRecoveryRejectsContradictoryStoredVerdicts(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	stale := now.Add(-time.Hour)
	producer := ProducerHealth{ID: "edge", Source: "logs-prod", MaxStaleSeconds: 900,
		Observation: SourceObservation{Status: backend.EvidenceAssessed, Basis: backend.FreshnessIngestionTime, FreshnessStatus: "ok", ObservedAt: now, LastEvent: &now}}
	previous := Finding{Class: FindingProducerStale, Dependency: producer.ID, Source: producer.Source, LastSeen: now.Add(-time.Minute)}
	current := &Report{Backend: "elastic", GeneratedAt: now, Producers: []ProducerHealth{producer}}
	if findingRecoveryConfirmed(current, previous) {
		t.Error("Elastic producer recovered using ingestion time")
	}
	current.Producers[0].Observation.Basis = backend.FreshnessEventTime
	current.Producers[0].Observation.LastEvent = &stale
	if findingRecoveryConfirmed(current, previous) {
		t.Error("producer recovered using stale event and a stored ok verdict")
	}
	previous.Class = FindingSummaryPipeline
	current.SummaryRuleRuns = []SummaryRuleRun{{ID: previous.Dependency, Output: backend.DependencyRef{Name: previous.Source},
		Status: backend.EvidenceAssessed, HealthStatus: "ok", RunStatus: "Failed", ObservedAt: now, RunAt: &now}}
	if findingRecoveryConfirmed(current, previous) {
		t.Error("summary pipeline recovered using a failed execution and a stored ok verdict")
	}
}
