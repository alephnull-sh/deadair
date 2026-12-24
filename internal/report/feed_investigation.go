package report

import (
	"sort"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// ProducerInvestigation joins saved evidence for display. It never assigns a
// table's health to a producer or promotes an advisory observation to a gate.
type ProducerInvestigation struct {
	ProducerHealth
	Table       *SourceObservation
	Finding     *Finding
	Recovery    *Finding
	Explanation string
	Check       string
}

// ProducerInvestigations returns the same ordered cases for the terminal and
// the static report. Separate expectations on the same table stay separate.
func (r *Report) ProducerInvestigations() []ProducerInvestigation {
	if len(r.Producers) == 0 {
		return nil
	}
	type feed struct{ source, id string }
	index := func(items []Finding) map[feed]*Finding {
		out := make(map[feed]*Finding)
		for i := range items {
			f := items[i]
			if f.Class == FindingProducerStale {
				f.Gates = r.FindingGates(f)
				copied := f
				out[feed{f.Source, f.Dependency}] = &copied
			}
		}
		return out
	}
	active, recovered := index(r.Findings), index(r.RecoveredFindings)
	tables := make(map[string][]SourceObservation, len(r.SourceImpacts))
	for _, s := range r.SourceImpacts {
		tables[s.Source] = s.Freshness
	}
	out := make([]ProducerInvestigation, 0, len(r.Producers))
	for _, p := range r.Producers {
		key := feed{p.Source, p.ID}
		item := ProducerInvestigation{ProducerHealth: p, Finding: active[key]}
		if item.Finding == nil && observationCurrent(p.Observation) && !p.Observation.ExpectedDowntime {
			item.Recovery = recovered[key]
		}
		for i := range tables[p.Source] {
			o := &tables[p.Source][i]
			if o.Clock() == p.Observation.Clock() && o.Status == backend.EvidenceAssessed && !o.ExpectedDowntime {
				item.Table = o
				break
			}
		}
		item.Explanation, item.Check = producerAdvice(p)
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.priority() != b.priority() {
			return a.priority() < b.priority()
		}
		if len(a.ConfirmedDetections) != len(b.ConfirmedDetections) {
			return len(a.ConfirmedDetections) > len(b.ConfirmedDetections)
		}
		return a.ID < b.ID
	})
	return out
}

func observationCurrent(o SourceObservation) bool {
	return o.Status == backend.EvidenceAssessed && o.FreshnessStatus == "ok"
}

func (p ProducerInvestigation) priority() int {
	switch {
	case p.Observation.ExpectedDowntime:
		return 4
	case p.Finding != nil && p.Finding.Gates:
		return 0
	case !observationCurrent(p.Observation):
		return 1
	case p.optionalCheckNeedsReview():
		return 2
	case p.Recovery != nil:
		return 3
	default:
		return 5
	}
}

func (p ProducerHealth) optionalCheckNeedsReview() bool {
	return (p.Comparison != nil && !observationCurrent(*p.Comparison)) ||
		(p.FieldPresence != nil && (p.FieldPresence.Status != backend.EvidenceAssessed || p.FieldPresence.Verdict != "within_threshold"))
}

func (p ProducerHealth) needsReview() bool {
	return !p.Observation.ExpectedDowntime && (!observationCurrent(p.Observation) || p.optionalCheckNeedsReview())
}

// NeedsReview keeps confirmed recoveries visible for one report.
func (p ProducerInvestigation) NeedsReview() bool {
	return p.needsReview() || p.Recovery != nil
}

// ProducerReviewCount counts distinct feeds, excluding maintenance and closed cases.
func (r *Report) ProducerReviewCount() int {
	n := 0
	for _, p := range r.Producers {
		if p.needsReview() {
			n++
		}
	}
	return n
}

func producerAdvice(p ProducerHealth) (string, string) {
	primary, other := p.Observation, p.Comparison
	if primary.ExpectedDowntime {
		return "Maintenance is active. The feed measurement still applies.", "Repeat the check after maintenance before closing an earlier outage."
	}
	if primary.Status != backend.EvidenceAssessed || primary.FreshnessStatus == "unknown" {
		return "Feed health is unverified.", "Check read access and the configured identity fields, then repeat the measurement."
	}
	if other != nil {
		// The two maxima may come from different rows. Their difference
		// cannot establish a transit time or prove a collector failure.
		if other.Status != backend.EvidenceAssessed || other.FreshnessStatus == "unknown" ||
			other.Basis != backend.ProducerComparisonBasis(primary.Basis) {
			return "Only the configured clock could be checked.", "Review the comparison query before drawing conclusions about delivery."
		}
		event, arrival := primary, *other
		if primary.Basis == backend.FreshnessIngestionTime {
			event, arrival = arrival, event
		}
		switch {
		case observationCurrent(arrival) && !observationCurrent(event):
			return "Arrivals are recent. No recent event timestamp matched this feed.", "Check the collector queue, replays and device clock."
		case observationCurrent(event) && !observationCurrent(arrival):
			return "Event timestamps are current, but no recent arrival matched this feed.", "Check ingestion timestamps and source clock skew."
		case !observationCurrent(event) && !observationCurrent(arrival):
			return "Neither clock shows recent activity.", "Verify the sender's last successful delivery and the configured identity values."
		}
	}
	if !observationCurrent(primary) {
		if primary.Basis == backend.FreshnessIngestionTime {
			return "No recent arrival matched this feed.", "Verify the sender's last successful delivery and the configured identity values."
		}
		return "No recent event timestamp matched this feed.", "Compare arrival times before treating the sender as offline."
	}
	if f := p.FieldPresence; f != nil {
		switch f.Verdict {
		case "below_threshold":
			if f.Method == "indexed" {
				return "", "Compare a recent document with the field mapping. Check for ignored values and changes to the ingest pipeline."
			}
			return "", "Compare the raw event with the ingestion transform."
		case "insufficient_data":
			return "", "Wait for a larger sample before judging field coverage."
		case "unknown":
			return "", "Verify the field name, schema and read access before judging coverage."
		}
	}
	return "", ""
}
