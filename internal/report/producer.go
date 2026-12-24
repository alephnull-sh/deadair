package report

import (
	"sort"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/health"
	redactpkg "github.com/alephnull-sh/deadair/internal/redact"
)

type ProducerHealth struct {
	ID                  string               `json:"id"`
	Source              string               `json:"source"`
	Owner               string               `json:"owner,omitempty"`
	Runbook             string               `json:"runbook,omitempty"`
	MaxStaleSeconds     float64              `json:"max_stale_seconds"`
	Observation         SourceObservation    `json:"observation"`
	Comparison          *SourceObservation   `json:"comparison,omitempty"`
	FieldPresence       *FieldPresenceHealth `json:"field_presence,omitempty"`
	ConfirmedDetections []SourceConsumer     `json:"confirmed_detections,omitempty"`
	OtherTableConsumers []SourceConsumer     `json:"other_table_consumers,omitempty"`
}

// FieldPresenceHealth describes advisory aggregate evidence for a producer.
// Counts are meaningful when Status is assessed.
type FieldPresenceHealth struct {
	Field         string                 `json:"field"`
	MinEvents     int64                  `json:"min_events"`
	MinPercent    int                    `json:"min_percent"`
	Status        backend.EvidenceStatus `json:"status"`
	ObservedAt    time.Time              `json:"observed_at"`
	WindowSeconds float64                `json:"window_seconds"`
	Events        int64                  `json:"events"`
	WithValue     int64                  `json:"with_value"`
	Method        string                 `json:"method,omitempty"`
	Detail        string                 `json:"detail,omitempty"`
	Verdict       string                 `json:"verdict"`
}

func fieldPresenceHealth(p ProducerPolicy, item *backend.FieldPresenceEvidence, generatedAt time.Time) *FieldPresenceHealth {
	if p.FieldPresence == nil {
		return nil
	}
	out := &FieldPresenceHealth{
		Field: p.FieldPresence.Field, MinEvents: p.FieldPresence.MinEvents, MinPercent: p.FieldPresence.MinPercent,
		WindowSeconds: p.duration.Seconds(), Status: backend.EvidenceUnavailable, Verdict: "unknown",
	}
	if item == nil {
		out.Detail = "producer field presence measurement was not returned"
		return out
	}
	out.Detail = item.Detail
	if observed := item.ObservedAt.UTC(); observed.Year() >= 0 && observed.Year() <= 9999 {
		out.ObservedAt = observed
	}
	if item.Method == "indexed" || item.Method == "nonempty" {
		out.Method = item.Method
	}
	switch item.Status {
	case backend.EvidenceIncomplete, backend.EvidenceUnavailable, backend.EvidenceDisabled:
		out.Status = item.Status
		return out
	case backend.EvidenceAssessed:
		if out.ObservedAt.IsZero() || out.ObservedAt.After(generatedAt) || out.Method == "" || item.WithValue < 0 || item.Events < item.WithValue {
			out.Status = backend.EvidenceIncomplete
			out.Detail = "producer field presence measurement was malformed"
			return out
		}
	default:
		return out
	}
	out.Status = backend.EvidenceAssessed
	out.Events, out.WithValue = item.Events, item.WithValue
	if out.Events < out.MinEvents {
		out.Verdict = "insufficient_data"
		return out
	}
	// Compute ceil(events * percent / 100) without rounding a percentage or
	// overflowing when the event count is close to the int64 limit.
	percent := int64(out.MinPercent)
	minWithValue := out.Events/100*percent + (out.Events%100*percent+99)/100
	out.Verdict = "below_threshold"
	if out.WithValue >= minWithValue {
		out.Verdict = "within_threshold"
	}
	return out
}

func producerObservation(source string, basis backend.FreshnessBasis, item backend.FreshnessEvidence, check health.Check, generatedAt time.Time) SourceObservation {
	if item.Status == backend.EvidenceAssessed &&
		(item.ObservedAt.IsZero() || item.ObservedAt.After(generatedAt) ||
			item.LastEvent.After(item.ObservedAt.Add(backend.FreshnessClockSkew)) ||
			item.Method == "source-inventory" || len(item.Clocks) != 0) {
		item.Status = backend.EvidenceIncomplete
		item.Detail = "producer freshness measurement was malformed"
	}
	// This snapshot only describes events available as of the observation.
	check.Now = func() time.Time { return item.ObservedAt }
	return sourceObservation(backend.Source{Name: source}, basis, item, check)
}

func buildProducerHealth(r *Report, opts BuildOptions) []ProducerHealth {
	if opts.Policy == nil || r.Scope.Mode == "candidate" {
		return nil
	}
	evidence := make(map[string]backend.ProducerEvidence)
	for _, item := range opts.ProducerEvidence {
		evidence[item.ID] = item
	}
	out := make([]ProducerHealth, 0, len(opts.Policy.Producers))
	for _, p := range opts.Policy.Producers {
		item, ok := evidence[p.ID]
		if !ok || item.Source != p.Source {
			item = backend.ProducerEvidence{ID: p.ID, Source: p.Source, Freshness: backend.FreshnessEvidence{Status: backend.EvidenceUnavailable, Detail: "producer measurement was not returned"}}
		}
		check := opts.Check
		check.MaxStale = p.duration
		// Keep the observed condition during maintenance; suppression is
		// separate from evidence and cannot establish a recovery.
		check.Downtime = nil
		now := r.GeneratedAt
		observation := producerObservation(p.Source, p.Basis, item.Freshness, check, now)
		observation.ExpectedDowntime = opts.Check.InDowntime("producer:"+p.ID, now) || opts.Check.InDowntime(p.Source, now)
		entry := ProducerHealth{ID: p.ID, Source: p.Source, Owner: p.Owner, Runbook: p.Runbook,
			MaxStaleSeconds: p.duration.Seconds(), Observation: observation, FieldPresence: fieldPresenceHealth(p, item.FieldPresence, now)}
		if p.CompareClocks {
			comparison := backend.FreshnessEvidence{Status: backend.EvidenceUnavailable, Detail: "producer comparison measurement was not returned"}
			if item.Comparison != nil {
				comparison = *item.Comparison
			}
			opposite := producerObservation(p.Source, backend.ProducerComparisonBasis(p.Basis), comparison, check, now)
			if opposite.Status != backend.EvidenceAssessed {
				opposite.Status = backend.EvidenceUnavailable
			}
			opposite.ExpectedDowntime = observation.ExpectedDowntime
			entry.Comparison = &opposite
		}
		confirmed := make(map[string]bool)
		for _, id := range item.ConfirmedRules {
			confirmed[id] = true
		}
		for _, source := range r.SourceImpacts {
			if source.Source != p.Source {
				continue
			}
			for _, rule := range source.Detections {
				if confirmed[rule.RuleID] && rule.Status != "unassessed" {
					entry.ConfirmedDetections = append(entry.ConfirmedDetections, rule)
				} else {
					entry.OtherTableConsumers = append(entry.OtherTableConsumers, rule)
				}
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *Report) monitoringFindings() []Finding {
	var findings []Finding
	for _, p := range r.Producers {
		if p.Observation.Status != backend.EvidenceAssessed || (p.Observation.FreshnessStatus != "stale" && p.Observation.FreshnessStatus != "empty") {
			continue
		}
		findings = append(findings, Finding{ID: stableFindingID(r.TargetID, r.Instance, r.Backend, FindingProducerStale, "", "feed-quiet", p.Source, p.ID),
			Class: FindingProducerStale, Reason: "feed-quiet", Source: p.Source, Dependency: p.ID, Suppressed: p.Observation.ExpectedDowntime})
	}
	for _, pipeline := range r.SummaryRuleRuns {
		if pipeline.HealthStatus != "failed" && pipeline.HealthStatus != "late" {
			continue
		}
		findings = append(findings, Finding{ID: stableFindingID(r.TargetID, r.Instance, r.Backend, FindingSummaryPipeline, "", "pipeline-unhealthy", pipeline.Output.Name, pipeline.ID),
			Class: FindingSummaryPipeline, Reason: "pipeline-unhealthy", Source: pipeline.Output.Name, Dependency: pipeline.ID, Suppressed: pipeline.ExpectedDowntime})
	}
	return findings
}

func monitoringRecoveryConfirmed(r *Report, previous Finding) bool {
	if r.Scope.Mode == "candidate" || previous.LastSeen.IsZero() || previous.Source == "" || previous.Dependency == "" {
		return false
	}
	switch previous.Class {
	case FindingProducerStale:
		for _, p := range r.Producers {
			o := p.Observation
			// The matching configuration binds the policy's primary clock to
			// this producer ID. Comparison and inventory data are advisory.
			clock := o.Clock()
			if p.ID == previous.Dependency && p.Source == previous.Source && !o.ExpectedDowntime &&
				o.Status == backend.EvidenceAssessed && o.FreshnessStatus == "ok" && o.Method != "source-inventory" &&
				(clock == backend.FreshnessEventTime || r.Backend == "sentinel" && clock == backend.FreshnessIngestionTime) &&
				o.ObservedAt.After(previous.LastSeen) && !o.ObservedAt.After(r.GeneratedAt) &&
				o.LastEvent != nil && !o.LastEvent.IsZero() && !o.LastEvent.After(r.GeneratedAt) &&
				!o.LastEvent.After(o.ObservedAt.Add(backend.FreshnessClockSkew)) &&
				p.MaxStaleSeconds > 0 && o.ObservedAt.Sub(*o.LastEvent).Seconds() <= p.MaxStaleSeconds {
				return true
			}
		}
	case FindingSummaryPipeline:
		for _, p := range r.SummaryRuleRuns {
			if p.ID == previous.Dependency && p.Output.Name == previous.Source && !p.ExpectedDowntime &&
				p.Status == backend.EvidenceAssessed && p.HealthStatus == "ok" && p.RunStatus == "Succeeded" &&
				p.ObservedAt.After(previous.LastSeen) && !p.ObservedAt.After(r.GeneratedAt) &&
				p.RunAt != nil && p.RunAt.After(previous.LastSeen) && !p.RunAt.After(r.GeneratedAt) &&
				!p.RunAt.After(p.ObservedAt.Add(backend.FreshnessClockSkew)) &&
				(p.RuleModifiedAt == nil || !p.RuleModifiedAt.After(*p.RunAt)) {
				return true
			}
		}
	}
	return false
}

func (r *Report) redactProducers(redactor *redactpkg.Redactor) {
	for i := range r.Producers {
		p := &r.Producers[i]
		p.ID, p.Source = redactor.Value("dep", p.ID), redactor.Value("src", p.Source)
		if p.Owner != "" {
			p.Owner = redactor.Value("owner", p.Owner)
		}
		p.Runbook = ""
		if p.Observation.Detail != "" {
			p.Observation.Detail = "measurement detail withheld"
		}
		if p.Comparison != nil && p.Comparison.Detail != "" {
			p.Comparison.Detail = "measurement detail withheld"
		}
		if p.FieldPresence != nil {
			p.FieldPresence.Field = redactor.Value("field", p.FieldPresence.Field)
			if p.FieldPresence.Detail != "" {
				p.FieldPresence.Detail = "measurement detail withheld"
			}
		}
		for _, consumers := range [][]SourceConsumer{p.ConfirmedDetections, p.OtherTableConsumers} {
			for j := range consumers {
				d := &consumers[j]
				d.RuleID, d.Name, d.URL = redactor.Value("rule", d.RuleID), redactor.Value("rule", d.Name), ""
				if d.BackendObjectID != "" {
					d.BackendObjectID = redactor.Value("obj", d.BackendObjectID)
				}
			}
		}
	}
}

func summaryHealth(item backend.SummaryRuleRunEvidence) string {
	if item.RunAt.IsZero() || item.ObservedAt.IsZero() || item.RunAt.After(item.ObservedAt.Add(backend.FreshnessClockSkew)) ||
		item.RuleModifiedAt.After(item.RunAt) {
		return "unknown"
	}
	if item.Overdue {
		if item.Status == backend.EvidenceIncomplete && item.RunStatus == "Succeeded" {
			return "late"
		}
		return "unknown"
	}
	if item.Status != backend.EvidenceAssessed {
		return "unknown"
	}
	switch item.RunStatus {
	case "Succeeded":
		return "ok"
	case "Failed":
		return "failed"
	}
	return "unknown"
}
