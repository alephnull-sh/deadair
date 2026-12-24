package report

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func TestDiffSavedReportTimeOrder(t *testing.T) {
	at := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		old, newer time.Time
		reject     bool
	}{
		{"forward", at, at.Add(time.Minute), false},
		{"equal", at, at, false},
		{"undated older", time.Time{}, at, false},
		{"undated newer", at, time.Time{}, false},
		{"reverse", at.Add(time.Minute), at, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, newer := comparableReport(), comparableReport()
			old.GeneratedAt, newer.GeneratedAt = tc.old, tc.newer
			err := ValidateComparable(old, newer)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "pass the older report first") {
					t.Fatalf("reverse chronology error = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDiffRetainsProducerRecoveryAndOutstandingEvidence(t *testing.T) {
	older, newer := comparableReport(), comparableReport()
	older.Backend, newer.Backend = "sentinel", "sentinel"
	older.GeneratedAt = time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	newer.GeneratedAt = older.GeneratedAt.Add(time.Minute)
	older.Scope.Stateful, newer.Scope.Stateful = true, true
	finding := Finding{ID: "quiet", Class: FindingProducerStale, Source: "logs-app", Dependency: "app", LastSeen: older.GeneratedAt}
	older.Findings = []Finding{finding}
	stale := older.GeneratedAt.Add(-time.Hour)
	fresh := newer.GeneratedAt.Add(-10 * time.Second)
	older.Producers = []ProducerHealth{{
		ID: finding.Dependency, Source: finding.Source, MaxStaleSeconds: 900,
		Observation: SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed,
			FreshnessStatus: "stale", ObservedAt: older.GeneratedAt, LastEvent: &stale, AgeSeconds: 3600},
	}}
	p := older.Producers[0]
	p.Observation.FreshnessStatus, p.Observation.LastEvent = "ok", &fresh
	p.Observation.ObservedAt, p.Observation.AgeSeconds = newer.GeneratedAt, 10
	p.Comparison = &SourceObservation{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceUnavailable, FreshnessStatus: "unknown"}
	p.FieldPresence = &FieldPresenceHealth{Field: "Message", Status: backend.EvidenceAssessed, Verdict: "insufficient_data"}
	newer.Producers = []ProducerHealth{p}
	newer.ImpairedDetections = []ImpairedDetection{{Reasons: []string{ReasonLagBlindWindow, ReasonMissingFields}}}
	finding.RecoveredAt = &newer.GeneratedAt
	newer.RecoveredFindings = []Finding{finding}

	d, err := Diff(older, newer)
	if err != nil || len(d.ProducerRecoveries) != 1 || d.Regressions() != 0 {
		t.Fatalf("diff = %+v, error = %v", d, err)
	}
	proof := d.ProducerRecoveries[0]
	if !proof.Confirmed || proof.ID != p.ID || proof.Source != p.Source || proof.Clock != backend.FreshnessEventTime ||
		proof.MaxStaleSeconds != 900 || proof.Before == nil || proof.Before.AgeSeconds != 3600 ||
		proof.After == nil || proof.After.AgeSeconds != 10 {
		t.Fatalf("producer proof = %+v", proof)
	}

	recheck := *newer
	recheck.GeneratedAt = newer.GeneratedAt.Add(time.Minute)
	recheck.Producers = slices.Clone(newer.Producers)
	recheck.Producers[0].Observation.ObservedAt = recheck.GeneratedAt
	finding.RecoveredAt = &recheck.GeneratedAt
	recheck.RecoveredFindings = []Finding{finding}
	d, err = Diff(newer, &recheck)
	if err != nil || d.HasChanges() || d.Regressions() != 0 || len(d.ProducerRecoveries) != 0 {
		t.Fatalf("already closed episode produced changes: %+v, error = %v", d, err)
	}
	open := d.LatestOutstanding
	if open == nil || open.LaggedRules != 1 || len(open.ProducerChecks) != 1 {
		t.Fatalf("outstanding evidence = %+v", open)
	}
	check := open.ProducerChecks[0]
	if check.ID != p.ID || check.PrimaryClock != nil || check.ComparisonClock == nil || check.FieldPresence == nil ||
		check.FieldPresence.Field != "Message" || check.FieldPresence.Verdict != "insufficient_data" {
		t.Fatalf("outstanding producer check = %+v", check)
	}

	newer.RecoveredFindings = nil
	newer.Producers[0].Observation = SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceUnavailable, FreshnessStatus: "unknown"}
	d, err = Diff(older, newer)
	if err != nil || len(d.UnverifiedRecoveries) != 1 || len(d.ProducerRecoveries) != 1 {
		t.Fatalf("unverified diff = %+v, error = %v", d, err)
	}
	proof = d.ProducerRecoveries[0]
	if proof.Confirmed || proof.Before == nil || proof.After == nil || proof.After.Status != backend.EvidenceUnavailable {
		t.Fatalf("unverified producer evidence = %+v", proof)
	}
}

func TestDiffFilteredActivityRequiresComparableTimedSamples(t *testing.T) {
	older, newer := comparableReport(), comparableReport()
	older.Backend, newer.Backend = "sentinel", "sentinel"
	older.GeneratedAt = time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	newer.GeneratedAt = older.GeneratedAt.Add(time.Minute)
	stale, fresh := older.GeneratedAt.Add(-time.Hour), newer.GeneratedAt.Add(-time.Second)
	a := RuleSourceFreshness{RuleID: "rule", BackendObjectID: "object", Source: "logs-app", Fields: []string{"service", "host"},
		Status: backend.EvidenceAssessed, Method: predicateEventTimeMethod, FreshnessStatus: "stale",
		ObservedAt: older.GeneratedAt, WindowSeconds: 86400, LastEvent: &stale}
	b := a
	b.Fields = []string{"host", "service"}
	b.FreshnessStatus, b.ObservedAt, b.LastEvent = "ok", newer.GeneratedAt, &fresh
	for _, tc := range []struct {
		name       string
		modify     func(a, b *RuleSourceFreshness)
		wantChange bool
		wantSame   bool
	}{
		{name: "legacy", wantChange: true},
		{name: "same predicate", wantChange: true, wantSame: true, modify: func(a, b *RuleSourceFreshness) {
			a.PredicateFingerprint, b.PredicateFingerprint = "same", "same"
		}},
		{name: "different predicate", modify: func(a, b *RuleSourceFreshness) {
			a.PredicateFingerprint, b.PredicateFingerprint = "first", "second"
		}},
		{name: "changed fields", modify: func(_, b *RuleSourceFreshness) { b.Fields = []string{"service"} }},
		{name: "changed object", modify: func(_, b *RuleSourceFreshness) { b.BackendObjectID = "other-object" }},
		{name: "changed method", modify: func(_, b *RuleSourceFreshness) { b.Method = predicateIngestionTimeMethod }},
		{name: "insufficient assessment", modify: func(_, b *RuleSourceFreshness) { b.Status = backend.EvidenceIncomplete }},
		{name: "replayed observation", modify: func(a, b *RuleSourceFreshness) { b.ObservedAt = a.ObservedAt }},
		{name: "unavailable current timestamp", modify: func(_, b *RuleSourceFreshness) { b.LastEvent = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := a, b
			if tc.modify != nil {
				tc.modify(&before, &after)
			}
			older.RuleSourceFreshness, newer.RuleSourceFreshness = []RuleSourceFreshness{before}, []RuleSourceFreshness{after}
			d, err := Diff(older, newer)
			if err != nil || d.HasChanges() != tc.wantChange || d.Regressions() != 0 {
				t.Fatalf("diff = %+v, error = %v", d, err)
			}
			if tc.wantChange {
				if len(d.FilteredActivityChanges) != 1 {
					t.Fatalf("filtered activity changes = %+v", d.FilteredActivityChanges)
				}
				sample := d.FilteredActivityChanges[0]
				if sample.Clock != backend.FreshnessEventTime || sample.IdenticalPredicate != tc.wantSame ||
					sample.Before.FreshnessStatus != "stale" || sample.After.FreshnessStatus != "ok" {
					t.Fatalf("filtered activity = %+v", sample)
				}
			}
		})
	}
}
