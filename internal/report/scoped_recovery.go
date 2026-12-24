package report

import (
	"slices"
	"sort"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	redactpkg "github.com/alephnull-sh/deadair/internal/redact"
)

// ScopedRuleInput retains rule recovery evidence for a source outside the
// source listing. Saved reports use it to apply the same checks as state.
type ScopedRuleInput struct {
	Source    string               `json:"source"`
	Freshness []SourceObservation  `json:"freshness,omitempty"`
	IngestLag *IngestLagHealth     `json:"ingest_lag,omitempty"`
	Consumers []ScopedRuleConsumer `json:"consumers"`
}

type ScopedRuleConsumer struct {
	RuleID                 string                 `json:"rule_id"`
	Basis                  backend.FreshnessBasis `json:"basis"`
	ClockModifier          string                 `json:"clock_modifier,omitempty"`
	Status                 string                 `json:"status"`
	FilteredInput          bool                   `json:"filtered_input,omitempty"`
	IngestLagMarginSeconds *float64               `json:"ingest_lag_margin_seconds,omitempty"`
}

func reportIngestLag(lag backend.IngestLagEvidence) *IngestLagHealth {
	if lag.Status == "" {
		return nil
	}
	var observedAt *time.Time
	if !lag.ObservedAt.IsZero() {
		observed := lag.ObservedAt
		observedAt = &observed
	}
	return &IngestLagHealth{
		Status: lag.Status, Method: lag.Method, ObservedAt: observedAt,
		WindowSeconds: lag.Window.Seconds(), SampleCount: lag.SampleCount,
		P95Seconds: lag.P95.Seconds(), MaxSeconds: lag.Max.Seconds(), Detail: lag.Detail,
	}
}

func (r *Report) recordScopedRuleInput(impact SourceImpact) {
	input := ScopedRuleInput{
		Source: impact.Source, Freshness: slices.Clone(impact.Freshness), IngestLag: impact.IngestLag,
		Consumers: make([]ScopedRuleConsumer, 0, len(impact.Detections)),
	}
	for i := range input.Freshness {
		input.Freshness[i].Detail = ""
	}
	if input.IngestLag != nil {
		lag := *input.IngestLag
		lag.Detail = ""
		input.IngestLag = &lag
	}
	for _, consumer := range impact.Detections {
		input.Consumers = append(input.Consumers, ScopedRuleConsumer{
			RuleID: consumer.RuleID, Basis: consumer.Basis, ClockModifier: consumer.ClockModifier,
			Status: consumer.Status, IngestLagMarginSeconds: consumer.IngestLagMarginSeconds,
		})
	}
	r.ScopedRuleInputs = append(r.ScopedRuleInputs, input)
}

func (r *Report) finalizeScopedRuleInputs(predicates map[string]rulePredicate) {
	if len(r.ScopedRuleInputs) == 0 {
		return
	}
	retained := r.ScopedRuleInputs[:0]
	for _, input := range r.ScopedRuleInputs {
		proof := findingRecovery{report: r}
		impact := SourceImpact{Source: input.Source, Freshness: input.Freshness}
		eventTime := proof.freshClockObservation(&impact, backend.FreshnessEventTime)
		ingestionTime := proof.freshClockObservation(&impact, backend.FreshnessIngestionTime)
		fallbackTime := proof.freshClockObservation(&impact, backend.FreshnessIngestionFallback)
		validLag := validLagMeasurement(input.IngestLag, r.GeneratedAt)
		consumers := input.Consumers[:0]
		var retainFreshness, retainLag bool
		for _, item := range input.Consumers {
			item.FilteredInput = predicates[item.RuleID].source == input.Source
			consumer := item.sourceConsumer()
			var fresh bool
			if consumerCanRecover(consumer) {
				switch consumer.Clock() {
				case backend.FreshnessEventTime:
					fresh = !eventTime.IsZero()
				case backend.FreshnessIngestionTime:
					fresh = !ingestionTime.IsZero()
				case backend.FreshnessIngestionFallback:
					fresh = !fallbackTime.IsZero()
				}
			}
			_, comparableLag := lagConsumerMargin(consumer)
			lag := validLag && comparableLag
			if !lag {
				item.IngestLagMarginSeconds = nil
			}
			if fresh || lag || item.FilteredInput {
				consumers = append(consumers, item)
			}
			retainFreshness = retainFreshness || fresh
			retainLag = retainLag || lag
		}
		clear(input.Consumers[len(consumers):])
		if len(consumers) == 0 {
			continue
		}
		input.Consumers = consumers
		if !retainFreshness {
			input.Freshness = nil
		}
		if !retainLag {
			input.IngestLag = nil
		}
		sort.Slice(input.Consumers, func(i, j int) bool { return input.Consumers[i].RuleID < input.Consumers[j].RuleID })
		retained = append(retained, input)
	}
	clear(r.ScopedRuleInputs[len(retained):])
	if len(retained) == 0 {
		retained = nil
	}
	r.ScopedRuleInputs = retained
	sort.Slice(r.ScopedRuleInputs, func(i, j int) bool { return r.ScopedRuleInputs[i].Source < r.ScopedRuleInputs[j].Source })
}

func (consumer ScopedRuleConsumer) sourceConsumer() SourceConsumer {
	return SourceConsumer{
		RuleID: consumer.RuleID, Basis: consumer.Basis, ClockModifier: consumer.ClockModifier,
		Status: consumer.Status, FilteredInput: consumer.FilteredInput,
		IngestLagMarginSeconds: consumer.IngestLagMarginSeconds,
	}
}

func (r *Report) recoverySourceImpacts(yield func(*SourceImpact) bool) {
	for i := range r.SourceImpacts {
		if !yield(&r.SourceImpacts[i]) {
			return
		}
	}
	for _, input := range r.ScopedRuleInputs {
		impact := SourceImpact{
			Source: input.Source, Freshness: input.Freshness, IngestLag: input.IngestLag,
			Detections: make([]SourceConsumer, 0, len(input.Consumers)),
		}
		for _, consumer := range input.Consumers {
			impact.Detections = append(impact.Detections, consumer.sourceConsumer())
		}
		if !yield(&impact) {
			return
		}
	}
}

func (r *Report) redactScopedRuleInputs(redactor *redactpkg.Redactor) {
	for i := range r.ScopedRuleInputs {
		input := &r.ScopedRuleInputs[i]
		input.Source = redactor.Value("src", input.Source)
		if input.IngestLag != nil {
			input.IngestLag.Detail = ""
		}
		for j := range input.Freshness {
			input.Freshness[j].Detail = ""
		}
		for j := range input.Consumers {
			consumer := &input.Consumers[j]
			consumer.RuleID = redactor.Value("rule", consumer.RuleID)
		}
	}
}
