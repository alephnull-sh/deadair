package report

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/redact"
	"github.com/alephnull-sh/deadair/internal/state"
)

func TestScopedRuleRecoveryUsesExcludedMeasurements(t *testing.T) {
	const primary, visible = "private-source", "listed-source"
	rule := backend.Rule{
		ID: "private-rule", Name: "Private detection", BackendObjectID: "private-object",
		Enabled: true, Severity: "high", Lookback: 10 * time.Minute, Interval: 5 * time.Minute,
	}
	for _, reason := range []string{ReasonLagBlindWindow, ReasonStarved} {
		t.Run(reason, func(t *testing.T) {
			at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
			build := func(store *state.Store, now time.Time, affected, blind bool) *Report {
				source := backend.Source{Name: primary, Docs: 30, LastEvent: now}
				source.Freshness = backend.FreshnessEvidence{
					Status: backend.EvidenceAssessed, LastEvent: now, ObservedAt: now,
					Method: "bounded-source-freshness", Detail: "private freshness detail",
				}
				if reason == ReasonLagBlindWindow {
					source.IngestLag = backend.IngestLagEvidence{
						Status: backend.EvidenceAssessed, ObservedAt: now, Window: time.Hour,
						SampleCount: 30, P95: 4 * time.Minute, Max: 4 * time.Minute, Detail: "private lag detail",
					}
					if affected {
						source.IngestLag.P95, source.IngestLag.Max = 6*time.Minute, 6*time.Minute
					}
				}
				if affected && reason == ReasonStarved {
					source.LastEvent = now.Add(-2 * time.Hour)
					source.Freshness.LastEvent = source.LastEvent
				}
				resolution := backend.InputResolution{
					RuleID: rule.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{primary}, ObservedAt: now,
				}
				if blind {
					resolution.Status = backend.ResolutionUnavailable
					resolution.ResolvedSources = nil
				}
				opts := recoveryOptions(store,
					RuntimeAssessment{Name: AssessmentSourceResolution, Status: backend.EvidenceAssessed},
					RuntimeAssessment{Name: AssessmentIngestLag, Status: backend.EvidenceAssessed},
				)
				opts.Check.Now = func() time.Time { return now }
				opts.Scope = map[string]bool{visible: true}
				opts.ScanScope.Include = []string{visible}
				opts.SourceURL = func(string) string { return "private-source-link" }
				opts.RuleURL = func(backend.Rule) string { return "private-rule-link" }
				sources := []backend.Source{source, {Name: visible, Docs: 5, LastEvent: now}, {Name: "unused-hidden", Docs: 5, LastEvent: now}}
				return BuildWithOptions("elastic", graph.BuildResolved([]backend.Rule{rule}, sources, []backend.InputResolution{resolution}), opts)
			}
			store := state.New()
			older := build(store, at, true, false)
			finding := recoveryProofFinding(t, older, rule.ID, reason)
			if reason == ReasonLagBlindWindow && finding.IngestLagBaseline == nil {
				t.Fatal("excluded rule input lost its lag baseline")
			}
			path := filepath.Join(t.TempDir(), "state.json")
			if err := store.SaveFindingUpdates(path); err != nil {
				t.Fatal(err)
			}
			store, err := state.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			blind := build(store, at.Add(time.Minute), false, true)
			if len(blind.Findings) != 0 || len(blind.RecoveredFindings) != 0 || len(blind.ScopedRuleInputs) != 0 {
				t.Fatal("unresolved rule produced a finding, recovery, or scoped input proof")
			}
			newer := build(store, at.Add(2*time.Minute), false, false)
			if !slices.ContainsFunc(newer.RecoveredFindings, func(f Finding) bool { return f.ID == finding.ID }) {
				t.Fatal("state did not recover the rule after newer positive evidence arrived")
			}
			for _, report := range []*Report{older, blind, newer} {
				if len(report.Sources) != 1 || report.Sources[0].Name != visible ||
					len(report.SourceImpacts) != 1 || report.SourceImpacts[0].Source != visible {
					t.Fatal("source listing changed when building rule recovery evidence")
				}
			}
			if len(newer.ScopedRuleInputs) != 1 || newer.ScopedRuleInputs[0].Source != primary {
				t.Fatalf("scoped rule inputs = %+v", newer.ScopedRuleInputs)
			}
			evidence, err := json.Marshal(newer.ScopedRuleInputs)
			if err != nil {
				t.Fatal(err)
			}
			for _, omitted := range []string{"private freshness detail", "private lag detail", "private-source-link",
				"private-rule-link", "private-object", "Private detection", "unused-hidden"} {
				if strings.Contains(string(evidence), omitted) {
					t.Errorf("scoped rule input serialized %q", omitted)
				}
			}
			schema := loadContractSchema(t, "report-v1.schema.json")
			if err := validateContract(schema, schema, nil, marshalContractValue(t, newer), "report"); err != nil {
				t.Fatal(err)
			}
			older.Redact()
			newer.Redact()
			loadedOlder := loadRecoveryProofReport(t, older)
			loadedNewer := loadRecoveryProofReport(t, newer)
			loadedID := redact.Default().Value("finding", finding.ID)
			match := func(f Finding) bool { return f.ID == loadedID }
			if input := loadedNewer.ScopedRuleInputs[0]; input.Source == primary || input.Consumers[0].RuleID == rule.ID {
				t.Fatal("scoped rule input kept unredacted identifiers")
			}
			diff, err := Diff(loadedOlder, loadedNewer)
			if err != nil || !slices.ContainsFunc(diff.RecoveredFindings, match) {
				t.Fatalf("redacted saved reports did not verify recovery: %+v, %v", diff, err)
			}
			loadedOlder.Scope.Stateful, loadedNewer.Scope.Stateful = false, false
			loadedNewer.RecoveredFindings = nil
			diff, err = Diff(loadedOlder, loadedNewer)
			if err != nil || !slices.ContainsFunc(diff.RecoveredFindings, match) {
				t.Fatalf("saved reports without history did not verify recovery: %+v, %v", diff, err)
			}
			if reason == ReasonLagBlindWindow {
				loadedNewer.ScopedRuleInputs[0].Consumers[0].IngestLagMarginSeconds = nil
				diff, err = Diff(loadedOlder, loadedNewer)
				if err != nil || !slices.ContainsFunc(diff.UnverifiedRecoveries, match) {
					t.Fatalf("saved report without a current margin verified recovery: %+v, %v", diff, err)
				}
			}
			loadedNewer.ScopedRuleInputs = nil
			diff, err = Diff(loadedOlder, loadedNewer)
			if err != nil || !slices.ContainsFunc(diff.UnverifiedRecoveries, match) {
				t.Fatalf("legacy report without excluded input proof verified recovery: %+v, %v", diff, err)
			}
		})
	}
}

func TestScopedRuleFilterBlocksTableOnlyRecovery(t *testing.T) {
	const source = "private-table"
	rule := backend.Rule{
		ID: "rule", Enabled: true, OverrideClock: backend.FreshnessEventTime,
		PredicateFreshness: []backend.PredicateFreshnessSelector{{
			Source: source, Expression: "DeviceName == \"example\"", Fields: []string{"DeviceName"},
		}},
	}
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	store := state.New()
	build := func(now, sample time.Time, predicateObserved bool) *Report {
		clock := backend.FreshnessEvidence{Status: backend.EvidenceAssessed, LastEvent: sample, ObservedAt: now}
		sources := []backend.Source{{Name: source, Docs: -1, Freshness: backend.FreshnessEvidence{
			Clocks: map[backend.FreshnessBasis]backend.FreshnessEvidence{backend.FreshnessEventTime: clock},
		}}}
		opts := recoveryOptions(store, RuntimeAssessment{Name: AssessmentSourceResolution, Status: backend.EvidenceAssessed})
		opts.Check.Now = func() time.Time { return now }
		opts.Scope = map[string]bool{}
		opts.ScanScope.Exclude = []string{source}
		if predicateObserved {
			clock.Method = predicateEventTimeMethod
			opts.PredicateFreshnessEvidence = []backend.RulePredicateFreshnessEvidence{{
				RuleID: rule.ID, Source: source, Fields: []string{"DeviceName"}, Freshness: clock,
			}}
		}
		resolution := backend.InputResolution{RuleID: rule.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{source}, ObservedAt: now}
		return BuildWithOptions("sentinel", graph.BuildResolved([]backend.Rule{rule}, sources, []backend.InputResolution{resolution}), opts)
	}
	older := build(at, at.Add(-2*time.Hour), false)
	finding := recoveryProofFinding(t, older, rule.ID, ReasonStarved)
	if finding.PredicateFingerprint == "" || len(older.ScopedRuleInputs) != 1 || !older.ScopedRuleInputs[0].Consumers[0].FilteredInput {
		t.Fatal("start of filtered starvation lost its slice identity")
	}
	now := at.Add(time.Minute)
	tableOnly := build(now, now, false)
	if findingRecoveryConfirmed(tableOnly, finding) || len(tableOnly.RecoveredFindings) != 0 {
		t.Fatal("table activity closed a filtered rule")
	}
	legacyFinding := finding
	legacyFinding.PredicateFingerprint = ""
	if findingRecoveryConfirmed(tableOnly, legacyFinding) {
		t.Fatal("table activity closed a filtered rule with an unknown prior slice")
	}
	now = now.Add(time.Minute)
	sliceFresh := build(now, now, true)
	assertRecoveryProof(t, store, older, sliceFresh, finding, true)
}
