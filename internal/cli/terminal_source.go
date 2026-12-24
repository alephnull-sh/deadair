package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func printTerminalSource(v terminalView, r *report.Report, s report.SourceImpact) {
	printTerminalSourceReaders(v, r, s, "")
}

func printTerminalSourceReaders(v terminalView, r *report.Report, s report.SourceImpact, expand string) {
	const readerLimit = 10
	totalReaders := len(s.Detections)
	if totalReaders <= readerLimit {
		expand = ""
	}
	withFeeds := expand != "" && slices.ContainsFunc(r.Producers, func(p report.ProducerHealth) bool {
		return p.Source == s.Source
	})
	lag := s.IngestLag
	lagAssessed := lag != nil && lag.Status == backend.EvidenceAssessed
	var p95 float64
	var windows []sourceRuleWindow
	if lagAssessed {
		p95 = lag.P95Seconds
		if lag.SampleCount > 0 {
			windows = sourceRuleWindows(r, s)
		}
	}
	status := sourceHealthText(s.Status)
	switch {
	case s.Status == "stale", s.Status == "empty", s.Status == "maintenance":
	case len(s.MissingFields) > 0:
		status = "missing fields"
	case s.Schema != nil && s.Schema.Status == "drift":
		status = "schema changed"
	case s.Volume != nil && s.Volume.Status == "low":
		status = "low volume"
	case slices.ContainsFunc(windows, func(w sourceRuleWindow) bool { return w.exceeded(p95) }):
		status = "delayed"
	}
	v.header(strings.ToUpper(status), observationColor(status), s.Source, terminalContext(r, scanTimeUTC(r)))
	if !withFeeds {
		fmt.Fprintln(v.w)
	}
	for _, o := range s.Freshness {
		printTerminalSourceClock(v, o)
	}
	if lagAssessed {
		v.line("Ingest delay", fmt.Sprintf("p95 %s · max %s (%s)", humanDuration(p95), humanDuration(lag.MaxSeconds),
			countLabel(lag.SampleCount, "paired event", "paired events")))
	} else if lag != nil && lag.Status != "" {
		v.line("Ingest delay", string(lag.Status))
	}
	if lag != nil && lag.Detail != "" {
		v.line("Evidence", lag.Detail)
	}
	shared := len(windows) > 0 && windows[0].valid() && !slices.ContainsFunc(windows, func(w sourceRuleWindow) bool {
		return w != windows[0]
	})
	if shared {
		v.line("Rule timing", windows[0].text())
	}
	if len(s.MissingFields) > 0 {
		v.line("Missing fields", strings.Join(s.MissingFields, ", "))
	}
	if volume := s.Volume; volume != nil && volume.Status == "low" {
		v.line("Volume", fmt.Sprintf("%.1f events/hour · baseline %.1f (%s)", volume.RatePerHour, volume.BaselineMean,
			countLabel(volume.SampleCount, "sample", "samples")))
	}
	if schema := s.Schema; schema != nil && schema.Status == "drift" {
		v.line("Schema", "Fields changed")
		if len(schema.Removed) > 0 {
			v.line("Removed", strings.Join(schema.Removed, ", "))
		}
		if len(schema.Added) > 0 {
			v.line("Added", strings.Join(schema.Added, ", "))
		}
		for _, field := range schema.TypeChanged {
			v.line("Changed type", field.Name+" ("+strings.Join(field.Before, ", ")+" → "+strings.Join(field.After, ", ")+")")
		}
	}
	if s.Owner != "" {
		v.line("Owner", s.Owner)
	}
	heading := countLabel(totalReaders, "enabled rule reads this source", "enabled rules read this source")
	sharedRisk := shared && windows[0].exceeded(p95)
	if sharedRisk && expand == "" {
		heading = countLabel(totalReaders, "rule may miss late events", "rules may miss late events")
	}
	v.section(heading, "")
	shown := totalReaders
	var ranked []int
	countedStatus := ""
	if expand != "" {
		shown = 4
		if withFeeds {
			shown = 2
		}
		groups := [...]struct {
			status, label, tone string
			count               int
			examples            []int
		}{
			{status: "cannot_fire", label: "Cannot fire", tone: toneFailure},
			{status: "impaired", label: "Reduced visibility", tone: toneWarning},
			{status: "unassessed", label: "Assessment incomplete", tone: toneWarning},
			{},
		}
		for i, rule := range s.Detections {
			group := &groups[len(groups)-1]
			for j := range groups[:len(groups)-1] {
				if rule.Status == groups[j].status {
					group = &groups[j]
					break
				}
			}
			group.count++
			if len(group.examples) < shown {
				group.examples = append(group.examples, i)
			}
		}
		for _, group := range groups {
			if group.label != "" && group.count > 0 {
				v.item(group.label, countLabel(group.count, "rule", "rules"), group.tone)
				if group.count == totalReaders {
					countedStatus = group.status
				}
			}
			ranked = append(ranked, group.examples[:min(len(group.examples), shown-len(ranked))]...)
		}
		if sharedRisk {
			v.item("Timing risk", countLabel(totalReaders, "rule may miss late events", "rules may miss late events"), toneWarning)
		}
	}
	for row := range shown {
		i := row
		if ranked != nil {
			i = ranked[row]
		}
		rule := s.Detections[i]
		var note, timing string
		if !shared && i < len(windows) && windows[i].present {
			window := windows[i]
			timing = window.text()
			if window.exceeded(p95) {
				note = " · may miss late events"
				timing += " · p95 delay exceeds the overlap"
			}
		}
		name := firstNonEmpty(rule.Name, rule.RuleID)
		if !(sharedRisk && rule.Status == "impaired") && rule.Status != "consumes_source" {
			if countedStatus == "" || rule.Status != countedStatus {
				name += " · " + consumerStatus(rule.Status)
			}
			name += note
		}
		v.line(firstNonEmpty(rule.Severity, "Rule"), name)
		if timing != "" {
			v.line("  Window", timing)
		}
	}
	if expand != "" {
		v.line("More", countLabel(totalReaders-shown, "additional rule", "additional rules"))
	}
	if !withFeeds && (s.FirstCheck != "" || expand != "") {
		fmt.Fprintln(v.w)
	}
	if s.FirstCheck != "" {
		check := s.FirstCheck
		if sharedRisk && status == "delayed" {
			check = "Check collector queues and the timestamps on late events."
		}
		v.item("Next", check, toneAction)
	}
	if expand != "" {
		v.inspectHint(expand)
	}
}

func sourceHealthText(status string) string {
	switch status {
	case "ok":
		return "current"
	case "", "unknown":
		return "freshness unknown"
	default:
		return status
	}
}

func printTerminalSourceClock(v terminalView, o report.SourceObservation) {
	status := sourceHealthText(o.FreshnessStatus)
	if o.Status == backend.EvidenceAssessed {
		label, reading := lastSeen(o)
		switch {
		case reading == o.FreshnessStatus || reading == "Unknown":
		case o.AgeLowerBound || o.FreshnessStatus == "empty":
			if max(o.WindowSeconds, o.AgeSeconds) > 0 {
				status += " · " + strings.ToLower(reading)
			}
		default:
			status += " · " + strings.ToLower(label) + " " + reading
		}
	} else {
		status = "freshness unknown"
		if o.Status != "" {
			status += " · " + string(o.Status)
		}
	}
	if o.ExpectedDowntime {
		status += " · alert suppressed for maintenance"
	}
	clock := firstNonEmpty(freshnessClockLabel(o.Clock()), "Timestamp")
	switch o.Clock() {
	case backend.FreshnessEventTime:
		clock = "Event time"
	case backend.FreshnessIngestionTime:
		clock = "Arrival time"
	}
	v.item(clock, status, sourceClockTone(o))
	if o.Detail != "" {
		v.line("Evidence", o.Detail)
	}
}

type sourceRuleWindow struct {
	lookback, interval float64
	present            bool
}

func (w sourceRuleWindow) valid() bool {
	return w.interval > 0 && w.lookback >= w.interval && w.lookback <= maxLagDurationSeconds
}

func (w sourceRuleWindow) text() string {
	if !w.valid() {
		return "Rule timing unavailable"
	}
	return fmt.Sprintf("%s lookback · runs every %s · %s overlap", humanDuration(w.lookback),
		humanDuration(w.interval), humanDuration(w.lookback-w.interval))
}

func (w sourceRuleWindow) exceeded(p95 float64) bool {
	return w.valid() && p95 > w.lookback-w.interval && p95 <= maxLagDurationSeconds
}

func sourceRuleWindows(r *report.Report, s report.SourceImpact) []sourceRuleWindow {
	byRule, byLegacyID := map[string]sourceRuleWindow{}, map[string]sourceRuleWindow{}
	record := func(index map[string]sourceRuleWindow, id string, window sourceRuleWindow) {
		if prev, exists := index[id]; exists && prev != window {
			window = sourceRuleWindow{present: true}
		}
		index[id] = window
	}
	for _, rule := range r.ImpairedDetections {
		if !slices.Contains(rule.Reasons, report.ReasonLagBlindWindow) || !slices.Contains(rule.LagSources, s.Source) {
			continue
		}
		w := sourceRuleWindow{lookback: rule.LookbackSeconds, interval: rule.IntervalSeconds, present: true}
		if rule.RuleID != "" {
			record(byRule, rule.RuleID, w)
		} else if id := firstNonEmpty(rule.ID, rule.BackendObjectID); id != "" {
			record(byLegacyID, id, w)
		}
	}
	windows := make([]sourceRuleWindow, len(s.Detections))
	for i, rule := range s.Detections {
		if rule.Clock() != "" && rule.Clock() != backend.FreshnessEventTime {
			continue
		}
		w, ok := byRule[rule.RuleID]
		if !ok {
			w = byLegacyID[firstNonEmpty(rule.BackendObjectID, rule.RuleID)]
		}
		windows[i] = w
	}
	return windows
}
