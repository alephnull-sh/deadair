package report

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/health"
)

// ProducerRecoveryEvidence retains the primary-clock samples for the finding.
// A missing sample has no saved evidence available for that side.
type ProducerRecoveryEvidence struct {
	FindingID       string                 `json:"finding_id"`
	ID              string                 `json:"id"`
	Source          string                 `json:"source"`
	Clock           backend.FreshnessBasis `json:"clock"`
	MaxStaleSeconds float64                `json:"max_stale_seconds"`
	Confirmed       bool                   `json:"confirmed"`
	Before          *SourceObservation     `json:"before,omitempty"`
	After           *SourceObservation     `json:"after,omitempty"`
}

type producerKey struct{ id, source string }

func producerIndex(producers []ProducerHealth) map[producerKey]*ProducerHealth {
	out := make(map[producerKey]*ProducerHealth, len(producers))
	for i := range producers {
		p := &producers[i]
		key := producerKey{p.ID, p.Source}
		if _, duplicate := out[key]; duplicate {
			// An ambiguous producer ID cannot substantiate a comparison.
			out[key] = nil
			continue
		}
		out[key] = p
	}
	return out
}

func producerRecoveryEvidence(older, newer *Report, recovered, unverified []Finding) []ProducerRecoveryEvidence {
	if len(recovered)+len(unverified) == 0 {
		return nil
	}
	before, after := producerIndex(older.Producers), producerIndex(newer.Producers)
	var out []ProducerRecoveryEvidence
	for _, group := range []struct {
		findings  []Finding
		confirmed bool
	}{{recovered, true}, {unverified, false}} {
		for _, f := range group.findings {
			if f.Class != FindingProducerStale {
				continue
			}
			key := producerKey{f.Dependency, f.Source}
			a, b := before[key], after[key]
			current := b
			if current == nil {
				current = a
			}
			if current == nil {
				continue
			}
			item := ProducerRecoveryEvidence{
				FindingID: f.ID, ID: current.ID, Source: current.Source, Clock: current.Observation.Clock(),
				MaxStaleSeconds: current.MaxStaleSeconds, Confirmed: group.confirmed,
			}
			if a != nil && a.Observation.Clock() == item.Clock && a.MaxStaleSeconds == item.MaxStaleSeconds {
				item.Before = &a.Observation
			}
			if b != nil {
				item.After = &b.Observation
			}
			out = append(out, item)
		}
	}
	return out
}

// DiffOutstanding describes the latest scan, including findings unchanged
// since the older report. It has no effect on the diff gate.
type DiffOutstanding struct {
	LaggedRules    int                         `json:"lagged_rules,omitempty"`
	ProducerChecks []OutstandingProducerChecks `json:"producer_checks,omitempty"`
}

// OutstandingProducerChecks groups unresolved measurements by expected feed.
type OutstandingProducerChecks struct {
	ID              string               `json:"id"`
	Source          string               `json:"source"`
	MaxStaleSeconds float64              `json:"max_stale_seconds"`
	PrimaryClock    *SourceObservation   `json:"primary_clock,omitempty"`
	ComparisonClock *SourceObservation   `json:"comparison_clock,omitempty"`
	FieldPresence   *FieldPresenceHealth `json:"field_presence,omitempty"`
}

func latestDiffOutstanding(r *Report) *DiffOutstanding {
	out := &DiffOutstanding{}
	for _, d := range r.ImpairedDetections {
		if slices.Contains(d.Reasons, ReasonLagBlindWindow) {
			out.LaggedRules++
		}
	}
	for i := range r.Producers {
		p := &r.Producers[i]
		if !p.needsReview() {
			continue
		}
		item := OutstandingProducerChecks{ID: p.ID, Source: p.Source, MaxStaleSeconds: p.MaxStaleSeconds}
		if !observationCurrent(p.Observation) {
			item.PrimaryClock = &p.Observation
		}
		if p.Comparison != nil && !observationCurrent(*p.Comparison) {
			item.ComparisonClock = p.Comparison
		}
		if f := p.FieldPresence; f != nil && (f.Status != backend.EvidenceAssessed || f.Verdict != "within_threshold") {
			item.FieldPresence = f
		}
		out.ProducerChecks = append(out.ProducerChecks, item)
	}
	if out.LaggedRules == 0 && len(out.ProducerChecks) == 0 {
		return nil
	}
	sort.Slice(out.ProducerChecks, func(i, j int) bool {
		a, b := out.ProducerChecks[i], out.ProducerChecks[j]
		if a.ID == b.ID {
			return a.Source < b.Source
		}
		return a.ID < b.ID
	})
	return out
}

// FilteredActivityChange compares two assessed rule/source observations.
// IdenticalPredicate is set only when both reports establish predicate identity.
type FilteredActivityChange struct {
	Before             RuleSourceFreshness    `json:"before"`
	After              RuleSourceFreshness    `json:"after"`
	Clock              backend.FreshnessBasis `json:"clock"`
	IdenticalPredicate bool                   `json:"identical_predicate,omitempty"`
	RecoveredProducer  string                 `json:"recovered_producer,omitempty"`
}

type filteredActivityKey struct{ rule, object, source, method, fields string }

func filteredActivityIndex(items []RuleSourceFreshness) map[filteredActivityKey]*RuleSourceFreshness {
	out := make(map[filteredActivityKey]*RuleSourceFreshness, len(items))
	for i := range items {
		item := &items[i]
		fields := slices.Clone(item.Fields)
		slices.Sort(fields)
		key := filteredActivityKey{item.RuleID, item.BackendObjectID, item.Source, item.Method, strings.Join(fields, "\x00")}
		if _, duplicate := out[key]; duplicate {
			out[key] = nil
			continue
		}
		out[key] = item
	}
	return out
}

func filteredActivityChanges(older, newer *Report, producerRecoveries []ProducerRecoveryEvidence) []FilteredActivityChange {
	if len(older.RuleSourceFreshness) == 0 || len(newer.RuleSourceFreshness) == 0 ||
		older.GeneratedAt.IsZero() || !newer.GeneratedAt.After(older.GeneratedAt) {
		return nil
	}
	before, after := filteredActivityIndex(older.RuleSourceFreshness), filteredActivityIndex(newer.RuleSourceFreshness)
	var out []FilteredActivityChange
	for key, b := range after {
		a := before[key]
		clock := predicateFreshnessClock(key.method)
		if key.rule == "" || key.source == "" || key.fields == "" ||
			(clock != backend.FreshnessEventTime && clock != backend.FreshnessIngestionTime) ||
			!timedFilteredActivity(a, older.GeneratedAt) || !timedFilteredActivity(b, newer.GeneratedAt) ||
			!b.ObservedAt.After(older.GeneratedAt) || a.WindowSeconds != b.WindowSeconds ||
			a.FreshnessStatus == b.FreshnessStatus ||
			(a.FreshnessStatus != string(health.StatusOK) && b.FreshnessStatus != string(health.StatusOK)) {
			continue
		}
		identified := a.PredicateFingerprint != "" && b.PredicateFingerprint != ""
		if identified && a.PredicateFingerprint != b.PredicateFingerprint {
			continue
		}
		item := FilteredActivityChange{Before: *a, After: *b, Clock: clock, IdenticalPredicate: identified}
		if b.FreshnessStatus == string(health.StatusOK) {
			item.RecoveredProducer = matchingRecoveredProducer(newer, producerRecoveries, item)
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(x, y FilteredActivityChange) int {
		a, b := x.After, y.After
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.BackendObjectID, b.BackendObjectID), cmp.Compare(a.Method, b.Method),
			slices.Compare(a.Fields, b.Fields))
	})
	return out
}

func timedFilteredActivity(item *RuleSourceFreshness, generatedAt time.Time) bool {
	if item == nil || item.Status != backend.EvidenceAssessed || item.ExpectedDowntime ||
		item.ObservedAt.IsZero() || item.ObservedAt.After(generatedAt) {
		return false
	}
	switch health.Status(item.FreshnessStatus) {
	case health.StatusOK, health.StatusStale, health.StatusEmpty:
	default:
		return false
	}
	if item.LastEvent == nil {
		return item.FreshnessStatus != string(health.StatusOK) && item.AgeLowerBound && item.WindowSeconds > 0
	}
	return !item.LastEvent.IsZero() && !item.LastEvent.After(generatedAt) &&
		!item.LastEvent.After(item.ObservedAt.Add(backend.FreshnessClockSkew))
}

func matchingRecoveredProducer(r *Report, recoveries []ProducerRecoveryEvidence, change FilteredActivityChange) string {
	for _, evidence := range recoveries {
		if !evidence.Confirmed || evidence.Source != change.After.Source || evidence.Clock != change.Clock {
			continue
		}
		for _, p := range r.Producers {
			if p.ID != evidence.ID || p.Source != evidence.Source {
				continue
			}
			for _, rule := range p.ConfirmedDetections {
				if rule.RuleID == change.After.RuleID && rule.BackendObjectID == change.After.BackendObjectID {
					return p.ID
				}
			}
		}
	}
	return ""
}
