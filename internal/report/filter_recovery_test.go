package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/state"
)

const (
	filteredRule   = "rule-filtered"
	unfilteredRule = "rule-unfiltered"
	filterSource   = "Windows_CL"
	filterLiteral  = "sensitive-device-value"
	filterQuery    = `DeviceName == "sensitive-device-value"`
)

type filterRecoveryScan struct {
	now, tableLast, filterLast, filterObserved time.Time
	source, expression                         string
	clock                                      backend.FreshnessBasis
	status                                     backend.EvidenceStatus
}

func (in filterRecoveryScan) build(store *state.Store) *Report {
	otherClock := backend.FreshnessIngestionTime
	if in.clock == otherClock {
		otherClock = backend.FreshnessEventTime
	}
	filtered := backend.Rule{
		ID: filteredRule, Name: "Filtered", Enabled: true, OverrideClock: in.clock,
		BackendObjectID: "object-filtered",
	}
	if in.expression != "" {
		filtered.PredicateFreshness = []backend.PredicateFreshnessSelector{{
			Source: in.source, Fields: []string{"DeviceName"}, Expression: in.expression,
		}}
	}
	unfiltered := backend.Rule{ID: unfilteredRule, Name: "Unfiltered", Enabled: true, OverrideClock: otherClock}
	table := backend.FreshnessEvidence{
		Status: backend.EvidenceAssessed, ObservedAt: in.now, LastEvent: in.tableLast,
		Window: 24 * time.Hour, Method: "bounded-source-freshness",
	}
	source := backend.Source{Name: in.source, Docs: -1, LastEvent: in.tableLast, Freshness: table}
	source.Freshness.Clocks = map[backend.FreshnessBasis]backend.FreshnessEvidence{in.clock: table, otherClock: table}

	resolved := []backend.InputResolution{
		{RuleID: filtered.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{in.source}, ObservedAt: in.now},
		{RuleID: unfiltered.ID, Status: backend.ResolutionResolved, ResolvedSources: []string{in.source}, ObservedAt: in.now},
	}
	opts := recoveryOptions(store, RuntimeAssessment{Name: AssessmentSourceResolution, Status: backend.EvidenceAssessed})
	opts.Check.Now = func() time.Time { return in.now }
	if in.status != "" {
		opts.PredicateFreshnessEvidence = []backend.RulePredicateFreshnessEvidence{{
			RuleID: filtered.ID, BackendObjectID: filtered.BackendObjectID, Source: in.source, Fields: []string{"DeviceName"},
			Freshness: backend.FreshnessEvidence{
				Status: in.status, Method: predicateFreshnessMethod(in.clock),
				ObservedAt: in.filterObserved, LastEvent: in.filterLast, Window: 24 * time.Hour,
			},
		}}
	}
	return BuildWithOptions("sentinel", graph.BuildResolved([]backend.Rule{filtered, unfiltered}, []backend.Source{source}, resolved), opts)
}

func initialFilteredScan(clock backend.FreshnessBasis) filterRecoveryScan {
	now := time.Now().UTC()
	stale := now.Add(-2 * time.Hour)
	return filterRecoveryScan{
		now: now, tableLast: stale, filterLast: stale, filterObserved: now,
		source: filterSource, expression: filterQuery, clock: clock, status: backend.EvidenceAssessed,
	}
}

func (in filterRecoveryScan) next() filterRecoveryScan {
	in.now = in.now.Add(time.Minute)
	in.tableLast, in.filterLast, in.filterObserved = in.now, in.now, in.now
	return in
}

func TestFilteredStarvationRecoveryRequiresSameSliceNewActivity(t *testing.T) {
	cases := []struct {
		name   string
		change func(*filterRecoveryScan)
		want   bool
	}{
		{name: "fresh same slice", want: true},
		{name: "table fresh while slice stays stale", change: func(in *filterRecoveryScan) { in.filterLast = in.now.Add(-2 * time.Hour) }},
		{name: "slice no rows", change: func(in *filterRecoveryScan) { in.filterLast = time.Time{} }},
		{name: "slice unavailable", change: func(in *filterRecoveryScan) { in.status = backend.EvidenceUnavailable }},
		{name: "slice incomplete", change: func(in *filterRecoveryScan) { in.status = backend.EvidenceIncomplete }},
		{name: "slice sample omitted", change: func(in *filterRecoveryScan) { in.status = "" }},
		{name: "selector changed", change: func(in *filterRecoveryScan) { in.expression = `DeviceName == "different-device"` }},
		{name: "selector removed", change: func(in *filterRecoveryScan) { in.expression, in.status = "", "" }},
		{name: "selector clock changed", change: func(in *filterRecoveryScan) {
			if in.clock == backend.FreshnessEventTime {
				in.clock = backend.FreshnessIngestionTime
			} else {
				in.clock = backend.FreshnessEventTime
			}
		}},
		{name: "observation replayed", change: func(in *filterRecoveryScan) { in.filterObserved = in.now.Add(-time.Minute) }},
		{name: "old event still near threshold", change: func(in *filterRecoveryScan) { in.filterLast = in.now.Add(-2 * time.Minute) }},
		{name: "future event", change: func(in *filterRecoveryScan) { in.filterLast = in.now.Add(time.Second) }},
		{name: "future observation", change: func(in *filterRecoveryScan) { in.filterObserved = in.now.Add(time.Second) }},
	}
	for _, clock := range []backend.FreshnessBasis{backend.FreshnessEventTime, backend.FreshnessIngestionTime} {
		for _, tc := range cases {
			t.Run(string(clock)+"/"+tc.name, func(t *testing.T) {
				prior := initialFilteredScan(clock)
				store := state.New()
				older := prior.build(store)
				finding := recoveryProofFinding(t, older, filteredRule, ReasonStarved)
				if finding.PredicateFingerprint == "" || finding.PredicateFingerprint != older.RuleSourceFreshness[0].PredicateFingerprint {
					t.Fatal("finding lacks the measured slice identity")
				}
				path := filepath.Join(t.TempDir(), "state.json")
				if err := store.SaveFindingUpdates(path); err != nil {
					t.Fatal(err)
				}
				var err error
				store, err = state.Load(path)
				if err != nil {
					t.Fatal(err)
				}
				in := prior.next()
				if tc.change != nil {
					tc.change(&in)
				}
				newer := in.build(store)
				if newer.ExitCode() != ExitHealthy || len(newer.Findings) > 0 {
					t.Fatalf("filtered evidence created a finding or gate: %+v", newer.Findings)
				}
				if !slices.ContainsFunc(newer.RecoveredFindings, func(f Finding) bool { return f.Class == FindingSourceDegraded }) ||
					!slices.ContainsFunc(newer.RecoveredFindings, func(f Finding) bool { return f.RuleID == unfilteredRule }) {
					t.Fatalf("fresh table or unfiltered rule did not recover: %+v", newer.RecoveredFindings)
				}
				assertRecoveryProof(t, store, older, newer, finding, tc.want)
			})
		}
	}
}

func TestFilteredStarvationRecoveryRejectsActivityFromAnotherSource(t *testing.T) {
	prior := initialFilteredScan(backend.FreshnessEventTime)
	store := state.New()
	older := prior.build(store)
	finding := recoveryProofFinding(t, older, filteredRule, ReasonStarved)
	current := prior.next()
	current.source = "DifferentWindows_CL"
	newer := current.build(store)
	assertRecoveryProof(t, store, older, newer, finding, false)
}

func TestFilteredStarvationRecordsSelectorWhenPriorMeasurementFailed(t *testing.T) {
	prior := initialFilteredScan(backend.FreshnessEventTime)
	prior.status = ""
	store := state.New()
	older := prior.build(store)
	finding := recoveryProofFinding(t, older, filteredRule, ReasonStarved)
	if len(older.RuleSourceFreshness) != 0 || finding.PredicateFingerprint == "" {
		t.Fatalf("failed probe should preserve the known selector without measurement: %+v", older.RuleSourceFreshness)
	}
	current := prior.next()
	current.status = backend.EvidenceAssessed
	newer := current.build(store)
	assertRecoveryProof(t, store, older, newer, finding, true)
}

func TestFilteredStarvationRecoveryWithLegacyReportsAndState(t *testing.T) {
	prior := initialFilteredScan(backend.FreshnessEventTime)
	for _, tc := range []struct {
		name        string
		oldSlice    bool
		newActivity string
	}{
		{name: "fresh slice with unknown prior identity", oldSlice: true, newActivity: "fresh"},
		{name: "removed slice with unknown prior identity", oldSlice: true, newActivity: "removed"},
		{name: "current stale slice disproves table recovery", newActivity: "stale"},
		{name: "current unreadable slice precludes table recovery", newActivity: "unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := state.New()
			older := prior.build(store)
			for i := range older.Findings {
				older.Findings[i].PredicateFingerprint = ""
			}
			for i := range older.SourceImpacts {
				for j := range older.SourceImpacts[i].Detections {
					older.SourceImpacts[i].Detections[j].FilteredInput = false
				}
			}
			if tc.oldSlice {
				older.RuleSourceFreshness[0].PredicateFingerprint = ""
			} else {
				older.RuleSourceFreshness = nil
			}
			for key, item := range store.Findings {
				item.PredicateFingerprint = ""
				store.Findings[key] = item
			}
			in := prior.next()
			switch tc.newActivity {
			case "stale":
				in.filterLast = prior.filterLast
			case "removed":
				in.expression, in.status = "", ""
			case "unreadable":
				in.status = ""
			}
			newer := in.build(store)
			if tc.newActivity != "removed" && slices.ContainsFunc(newer.RecoveredFindings, func(f Finding) bool { return f.RuleID == filteredRule }) {
				t.Fatal("legacy state recovered a filtered rule with unknown prior predicate identity")
			}
			d, err := Diff(loadRecoveryProofReport(t, older), loadRecoveryProofReport(t, newer))
			if err != nil || len(d.RecoveredDead) != 1 || d.RecoveredDead[0].RuleID != unfilteredRule ||
				!slices.ContainsFunc(d.UnverifiedRecoveries, func(f Finding) bool { return f.RuleID == filteredRule }) {
				t.Fatalf("legacy filtered rule recovery = %+v, %v", d, err)
			}
		})
	}
}

func TestFilteredStarvationRecoveryAcrossUnverifiedSnapshot(t *testing.T) {
	prior := initialFilteredScan(backend.FreshnessEventTime)
	store := state.New()
	older := prior.build(store)
	finding := recoveryProofFinding(t, older, filteredRule, ReasonStarved)
	in := prior.next()
	in.filterLast = prior.filterLast
	middle := in.build(store)
	newer := in.next().build(store)
	middle.Redact()
	newer.Redact()
	d, err := Diff(loadRecoveryProofReport(t, middle), loadRecoveryProofReport(t, newer))
	if err != nil || len(d.RecoveredDead) != 1 || !slices.ContainsFunc(d.RecoveredFindings, func(f Finding) bool {
		return f.Reason == ReasonStarved && f.PredicateFingerprint == newer.RuleSourceFreshness[0].PredicateFingerprint
	}) {
		t.Fatalf("recovery across an unverified snapshot = %+v, %v", d, err)
	}
	for _, item := range store.Findings {
		if item.FindingID == finding.ID && item.Active {
			t.Fatal("state left the recovered finding active")
		}
	}
}

func TestPredicateFingerprintPrivacy(t *testing.T) {
	store := state.New()
	r := initialFilteredScan(backend.FreshnessEventTime).build(store)
	report, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := store.SaveFindingUpdates(path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := r.RuleSourceFreshness[0].PredicateFingerprint
	r.Redact()
	redacted, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{report, saved, redacted} {
		if bytes.Contains(data, []byte(filterLiteral)) {
			t.Fatal("a filter literal was serialized")
		}
	}
	if fingerprint == "" || bytes.Contains(redacted, []byte(fingerprint)) || !slices.ContainsFunc(r.Findings, func(f Finding) bool {
		return f.PredicateFingerprint == r.RuleSourceFreshness[0].PredicateFingerprint
	}) {
		t.Fatal("redaction must replace the fingerprint while preserving the finding join")
	}
}
