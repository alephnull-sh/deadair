package report

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/redact"
	"github.com/alephnull-sh/deadair/internal/state"
)

func TestIngestLagRecoveryRequiresCurrentEvidenceForSameRuleAndSource(t *testing.T) {
	const source = "source-primary"
	rule := backend.Rule{ID: "rule-primary", BackendObjectID: "primary-object", Name: "Primary detection", Enabled: true,
		Patterns: []string{source}, Lookback: 10 * time.Minute, Interval: 5 * time.Minute}
	otherRule := rule
	otherRule.ID, otherRule.BackendObjectID = "rule-other", "other-object"
	type scanInput struct {
		rule                backend.Rule
		source              backend.Source
		match               string
		resolutionAt        time.Time
		ambiguous           bool
		patternOnly         bool
		unrelatedIncomplete bool
	}
	for _, tc := range []struct {
		name   string
		before func(*scanInput)
		change func(*scanInput, time.Time)
		want   bool
	}{
		{name: "back at the window margin", want: true},
		{name: "incomplete assessment for unrelated rule", change: func(in *scanInput, _ time.Time) { in.unrelatedIncomplete = true }, want: true},
		{name: "zero lag and zero margin", change: func(in *scanInput, _ time.Time) {
			in.rule.Lookback = in.rule.Interval
			in.source.IngestLag.P95 = 0
			in.source.IngestLag.Max = 0
		}, want: true},
		{name: "rule disappeared", change: func(in *scanInput, _ time.Time) { in.rule.ID = "" }},
		{name: "rule disabled", change: func(in *scanInput, _ time.Time) { in.rule.Enabled = false }},
		{name: "rule reads another source", change: func(in *scanInput, _ time.Time) { in.match = "source-alternate" }},
		{name: "pattern matches without authoritative resolution", change: func(in *scanInput, _ time.Time) { in.patternOnly = true }},
		{name: "rule input resolution ambiguous", change: func(in *scanInput, _ time.Time) { in.ambiguous = true }},
		{name: "resolution replayed", change: func(in *scanInput, old time.Time) { in.resolutionAt = old }},
		{name: "resolution timestamp missing", change: func(in *scanInput, _ time.Time) { in.resolutionAt = time.Time{} }},
		{name: "resolution timestamp in the future", change: func(in *scanInput, old time.Time) { in.resolutionAt = old.Add(time.Hour) }},
		{name: "rule on a different clock", change: func(in *scanInput, _ time.Time) { in.rule.TimestampOverride = "event.ingested" }},
		{name: "rule has no comparable window", change: func(in *scanInput, _ time.Time) { in.rule.Lookback = 0 }},
		{name: "unchanged lag with wider margin", change: func(in *scanInput, _ time.Time) {
			in.rule.Lookback += time.Minute
			in.source.IngestLag.P95 = 6 * time.Minute
		}},
		{name: "lower lag with wider margin", change: func(in *scanInput, _ time.Time) { in.rule.Lookback += time.Minute }, want: true},
		{name: "lower lag exceeds narrowed margin", change: func(in *scanInput, _ time.Time) { in.rule.Lookback -= time.Minute }},
		{name: "missing prior window", before: func(in *scanInput) { in.source.IngestLag.Window = 0 }},
		{name: "missing current window", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.Window = 0 }},
		{name: "changed current window", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.Window *= 2 }},
		{name: "sample shrank below twenty", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.SampleCount = 19 }},
		{name: "one pair after twenty", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.SampleCount = 1 }},
		{name: "twenty pairs after one hundred", before: func(in *scanInput) { in.source.IngestLag.SampleCount = 100 }, want: true},
		{name: "sparse source sample size holds", before: func(in *scanInput) { in.source.IngestLag.SampleCount = 3 },
			change: func(in *scanInput, _ time.Time) { in.source.IngestLag.SampleCount = 3 }, want: true},
		{name: "sparse source sample size shrinks", before: func(in *scanInput) { in.source.IngestLag.SampleCount = 3 },
			change: func(in *scanInput, _ time.Time) { in.source.IngestLag.SampleCount = 2 }},
		{name: "source starved while lag was still high", change: func(in *scanInput, now time.Time) {
			in.source.LastEvent = now.Add(-2 * time.Hour)
			in.source.IngestLag.P95 = 6 * time.Minute
		}},
		{name: "source freshness unavailable", change: func(in *scanInput, _ time.Time) {
			in.source.LastEvent = time.Time{}
			in.source.Freshness.Status = backend.EvidenceUnavailable
		}},
		{name: "lag measurement unavailable", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.Status = backend.EvidenceUnavailable }},
		{name: "lag timestamp missing", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.ObservedAt = time.Time{} }},
		{name: "lag timestamp replayed", change: func(in *scanInput, old time.Time) { in.source.IngestLag.ObservedAt = old }},
		{name: "lag timestamp in the future", change: func(in *scanInput, old time.Time) { in.source.IngestLag.ObservedAt = old.Add(time.Hour) }},
		{name: "empty lag sample", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.SampleCount = 0 }},
		{name: "negative p95", change: func(in *scanInput, _ time.Time) { in.source.IngestLag.P95 = -time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := state.New()
			build := func(in scanInput, now time.Time) *Report {
				rules := []backend.Rule{otherRule}
				resolved := []backend.InputResolution{{RuleID: otherRule.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{source}, ObservedAt: now}}
				if in.rule.ID != "" {
					rules = append(rules, in.rule)
					resolved = append(resolved, backend.InputResolution{RuleID: in.rule.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{in.match}, ObservedAt: in.resolutionAt})
				}
				if in.ambiguous {
					resolved = append(resolved, backend.InputResolution{RuleID: in.rule.ID, Diagnostic: true, Status: backend.ResolutionAmbiguous, ObservedAt: now})
				}
				sources := []backend.Source{in.source, {Name: "source-alternate", Docs: 5, LastEvent: now}}
				opts := recoveryOptions(store, RuntimeAssessment{Name: AssessmentSourceResolution, Status: backend.EvidenceAssessed}, RuntimeAssessment{Name: AssessmentIngestLag, Status: backend.EvidenceAssessed})
				opts.Check.Now = func() time.Time { return now }
				if in.unrelatedIncomplete {
					resolved[0].Status = backend.ResolutionUnavailable
					opts.Assessments[0].Status = backend.EvidenceIncomplete
				}
				if in.patternOnly {
					return BuildWithOptions("elastic", graph.Build(rules, sources), opts)
				}
				return BuildWithOptions("elastic", graph.BuildResolved(rules, sources, resolved), opts)
			}
			at := time.Now().UTC()
			in := scanInput{rule: rule, match: source, resolutionAt: at, source: backend.Source{Name: source, Docs: 20, LastEvent: at, IngestLag: backend.IngestLagEvidence{
				Status: backend.EvidenceAssessed, ObservedAt: at, Window: time.Hour, SampleCount: 20, P95: 6 * time.Minute, Max: 6 * time.Minute,
			}}}
			if tc.before != nil {
				tc.before(&in)
			}
			older := build(in, at)
			finding := recoveryProofFinding(t, older, rule.ID, ReasonLagBlindWindow)
			path := filepath.Join(t.TempDir(), "state.json")
			if err := store.SaveFindingUpdates(path); err != nil {
				t.Fatal(err)
			}
			var err error
			store, err = state.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			now := at.Add(time.Minute)
			in.resolutionAt = now
			in.source.LastEvent = now
			in.source.IngestLag.ObservedAt = now
			in.source.IngestLag.Window = time.Hour
			in.source.IngestLag.SampleCount = 20
			in.source.IngestLag.P95 = 5 * time.Minute
			if tc.change != nil {
				tc.change(&in, older.GeneratedAt)
			}
			newer := build(in, now)
			assertRecoveryProof(t, store, older, newer, finding, tc.want)
		})
	}
}

func TestStarvedRecoveryUsesOnlyTheRulesCurrentClock(t *testing.T) {
	for _, backendName := range []string{"sentinel", "elastic", "opensearch"} {
		for _, tc := range []struct {
			name string
			want bool
		}{
			{name: "fresh matching clock", want: true},
			{name: "stale observation replayed"},
			{name: "event dated after scan"},
			{name: "only wrong clock is fresh"},
			{name: "maintenance without fresh telemetry"},
		} {
			t.Run(backendName+"/"+tc.name, func(t *testing.T) {
				store := state.New()
				rule := backend.Rule{ID: "rule-primary", Name: "Primary detection", Enabled: true}
				const source = "source-primary"
				basis, wrong := backend.FreshnessEventTime, backend.FreshnessIngestionTime
				if backendName == "sentinel" {
					rule.RuleType = "nrt"
					rule.TimestampOverride = "ingestion_time()"
					basis, wrong = wrong, basis
				}
				build := func(src backend.Source, now time.Time, maintenance bool) *Report {
					opts := recoveryOptions(store, RuntimeAssessment{Name: AssessmentSourceResolution, Status: backend.EvidenceAssessed})
					opts.Check.Now = func() time.Time { return now }
					if maintenance {
						opts.Check.Downtime = []health.DowntimeWindow{{Patterns: []string{source}, End: 24 * time.Hour}}
					}
					resolved := []backend.InputResolution{{RuleID: rule.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{source}, ObservedAt: now}}
					return BuildWithOptions(backendName, graph.BuildResolved([]backend.Rule{rule}, []backend.Source{src}, resolved), opts)
				}
				at := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
				stale := backend.FreshnessEvidence{Status: backend.EvidenceAssessed, ObservedAt: at, LastEvent: at.Add(-2 * time.Hour)}
				src := backend.Source{Name: source, Docs: -1, Freshness: backend.FreshnessEvidence{Clocks: map[backend.FreshnessBasis]backend.FreshnessEvidence{basis: stale}}}
				older := build(src, at, false)
				finding := recoveryProofFinding(t, older, rule.ID, ReasonStarved)
				now := at.Add(time.Minute)
				fresh := backend.FreshnessEvidence{Status: backend.EvidenceAssessed, ObservedAt: now, LastEvent: now}
				switch tc.name {
				case "fresh matching clock":
					if backendName == "sentinel" {
						src.Freshness.Clocks[basis] = fresh
					} else {
						src.Freshness = backend.FreshnessEvidence{}
						src.LastEvent = fresh.LastEvent
					}
				case "stale observation replayed":
					fresh.ObservedAt = older.GeneratedAt
					src.Freshness.Clocks[basis] = fresh
				case "event dated after scan":
					fresh.LastEvent = now.Add(2 * time.Minute)
					src.Freshness.Clocks[basis] = fresh
				case "only wrong clock is fresh":
					src.Freshness.Clocks = map[backend.FreshnessBasis]backend.FreshnessEvidence{wrong: fresh}
				}
				newer := build(src, now, tc.name == "maintenance without fresh telemetry")
				assertRecoveryProof(t, store, older, newer, finding, tc.want)
			})
		}
	}
}

func recoveryProofFinding(t *testing.T, r *Report, ruleID, reason string) Finding {
	t.Helper()
	for _, finding := range r.Findings {
		if finding.RuleID == ruleID && finding.Reason == reason {
			return finding
		}
	}
	t.Fatalf("missing %s for %s in %+v", reason, ruleID, r.Findings)
	return Finding{}
}

func assertRecoveryProof(t *testing.T, store *state.Store, older, newer *Report, finding Finding, want bool) {
	t.Helper()
	matches := func(f Finding) bool { return f.ID == finding.ID }
	if got := slices.ContainsFunc(newer.RecoveredFindings, matches); got != want {
		t.Errorf("history recovered %s = %v, want %v", finding.ID, got, want)
	}
	for _, item := range store.Findings {
		if item.FindingID == finding.ID && item.Active == want {
			t.Errorf("history active %s = %v, want %v", finding.ID, item.Active, !want)
		}
	}
	// Compare the saved report shape and prove redaction preserves evidence joins.
	older.Redact()
	newer.Redact()
	loadedOlder := loadRecoveryProofReport(t, older)
	loaded := loadRecoveryProofReport(t, newer)
	d, err := Diff(loadedOlder, loaded)
	if err != nil {
		t.Fatal(err)
	}
	redactedID := redact.Default().Value("finding", finding.ID)
	redactedMatch := func(f Finding) bool { return f.ID == redactedID }
	if got := slices.ContainsFunc(d.RecoveredFindings, redactedMatch); got != want {
		t.Errorf("diff recovered %s = %v, want %v", finding.ID, got, want)
	}
	wantUnverified := !want && !slices.ContainsFunc(loaded.Findings, redactedMatch)
	if unverified := slices.ContainsFunc(d.UnverifiedRecoveries, redactedMatch); unverified != wantUnverified {
		t.Errorf("diff recovery unverified for %s = %v, want %v", finding.ID, unverified, wantUnverified)
	}
	if want && finding.Reason == ReasonLagBlindWindow {
		for i := range loadedOlder.Findings {
			if redactedMatch(loadedOlder.Findings[i]) {
				loadedOlder.Findings[i].IngestLagBaseline = nil
				break
			}
		}
		legacy, err := Diff(loadedOlder, loaded)
		if err != nil || !slices.ContainsFunc(legacy.UnverifiedRecoveries, redactedMatch) {
			t.Errorf("legacy diff without a baseline = %+v, %v", legacy, err)
		}
		// A valid older-format v1 report can carry measurements without the
		// comparable rule margin needed to establish recovery.
		for i := range loaded.SourceImpacts {
			for j := range loaded.SourceImpacts[i].Detections {
				loaded.SourceImpacts[i].Detections[j].IngestLagMarginSeconds = nil
			}
		}
		legacy, err = Diff(older, loaded)
		if err != nil || !slices.ContainsFunc(legacy.UnverifiedRecoveries, redactedMatch) {
			t.Errorf("legacy diff without a margin = %+v, %v", legacy, err)
		}
	}
}

func loadRecoveryProofReport(t *testing.T, r *Report) *Report {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Report
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatal(err)
	}
	return &loaded
}
