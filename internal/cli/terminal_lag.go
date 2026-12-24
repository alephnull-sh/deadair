package cli

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/alephnull-sh/deadair/internal/report"
)

const lagCheck = "Compare ingest delay with each rule's lookback and interval."

type lagIssue struct {
	summary string
	count   int
	source  string
}

func (lag lagIssue) inspectCommand(r *report.Report, path, instance string) string {
	if lag.source != "" {
		for _, source := range r.SourceImpacts {
			if source.Source == lag.source && len(source.Detections) > 0 {
				return inspectCommand(path, instance, "--source", lag.source)
			}
		}
	}
	return ""
}

func terminalLagIssue(r *report.Report) lagIssue {
	if r == nil {
		return lagIssue{}
	}
	ruleIDs := make(map[string]bool)
	sources := make(map[string]bool)
	allSourcesKnown := true
	var count int
	var p95, margin float64
	var sameP95, sameMargin bool
	for _, d := range r.ImpairedDetections {
		if !slices.Contains(d.Reasons, report.ReasonLagBlindWindow) {
			continue
		}
		window := sourceRuleWindow{lookback: d.LookbackSeconds, interval: d.IntervalSeconds}
		ruleMargin, hasMargin := window.lookback-window.interval, window.exceeded(d.P95LagSeconds)
		if count == 0 {
			p95, margin = d.P95LagSeconds, ruleMargin
			sameP95, sameMargin = true, hasMargin
		}
		sameP95 = sameP95 && d.P95LagSeconds == p95
		sameMargin = sameMargin && hasMargin && ruleMargin == margin
		if id := cmp.Or(d.RuleID, d.ID, d.BackendObjectID); id == "" || !ruleIDs[id] {
			count++
			ruleIDs[id] = true
		}
		allSourcesKnown = allSourcesKnown && len(d.LagSources) > 0
		for _, name := range d.LagSources {
			allSourcesKnown = allSourcesKnown && name != ""
			sources[name] = true
		}
	}
	if count == 0 {
		return lagIssue{}
	}
	summary := countLabel(count, "rule may miss late events", "rules may miss late events")
	if !allSourcesKnown {
		return lagIssue{summary: summary, count: count}
	}
	if len(sources) > 1 {
		return lagIssue{summary: summary + " · " + countLabel(len(sources), "source", "sources"), count: count}
	}
	if sameP95 && p95 > 0 && p95 <= maxLagDurationSeconds {
		delay := humanDuration(p95)
		summary += " · p95 " + delay
		if sameMargin {
			if limit := humanDuration(margin); limit != delay {
				summary += " vs " + limit + " window overlap"
			}
		}
	}
	result := lagIssue{summary: summary, count: count}
	for source := range sources {
		result.source = source
	}
	return result
}

const maxLagDurationSeconds = float64(math.MaxInt64) / float64(time.Second)
