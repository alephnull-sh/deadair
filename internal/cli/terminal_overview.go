package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func terminalBackend(r *report.Report) string {
	name := r.Backend
	switch name {
	case "sentinel":
		name = "Sentinel"
	case "elastic":
		name = "Elastic"
	case "opensearch":
		name = "OpenSearch"
	}
	if r.Instance != "" && !strings.EqualFold(r.Instance, r.Backend) {
		name += " · " + r.Instance
	}
	return name
}

// Keep the same measurements and priority order on a live terminal and in a
// saved report. Detail commands can always show the full names and evidence.
func printTerminalOverview(w io.Writer, r *report.Report, savedPath, instance string) {
	renderOverview(w, r, savedPath, instance, false)
}

// A saved investigation can expand the ranked list. A live scan keeps it
// short and returns whether it already printed a command for the saved file.
func renderOverview(w io.Writer, r *report.Report, savedPath, instance string, live bool) bool {
	if shown, hinted := renderRankedOverview(w, r, savedPath, instance, live); shown {
		return hinted
	}
	v := newTerminalView(w)
	// The single-incident live scan already prints a saved-report hint.
	if live {
		savedPath = ""
	}
	feeds, more := visibleFeeds(r)
	exit := r.ExitCode()
	blockers, extra := activeBlockers(r, nil)
	issues := terminalIssues(r, feeds, blockers)
	var focus *report.ProducerInvestigation
	if len(feeds) > 0 {
		first := &feeds[0]
		// An outstanding check takes precedence over a confirmed recovery.
		recovered := first.Recovery != nil && !showFieldWarning(*first) &&
			(first.Comparison == nil || clockIsCurrent(*first.Comparison))
		if (exit == report.ExitHealthy && (!recovered || len(issues) == 0)) ||
			(exit == report.ExitFindings && first.Finding != nil && r.FindingGates(*first.Finding)) {
			focus, feeds = first, feeds[1:]
		}
	}

	gatedCount := r.EffectiveGatedFindings()
	title := countLabel(r.Summary.EnabledRules, "enabled rule", "enabled rules")
	switch {
	case focus != nil:
		title = feedHeadline(*focus)
		if n := gatedCount - 1; n > 0 {
			title += " · " + countLabel(n, "more blocker", "more blockers")
		}
	case r.Scope.Mode == "candidate":
		title = countLabel(r.Summary.EnabledRules, "candidate", "candidates")
	case exit == report.ExitFindings:
		if r.Policy != nil && gatedCount > 0 {
			title = countLabel(gatedCount, "blocking finding", "blocking findings")
		} else if n := len(r.DeadDetections); n > 0 {
			title = countLabel(n, "rule can't fire", "rules can't fire")
		} else if gatedCount > 0 {
			title = countLabel(gatedCount, "blocking finding", "blocking findings")
		}
	case exit == report.ExitHealthy && len(issues) > 0:
		title = "No blockers · " + title
	}
	label, style := scanBadge(exit)
	v.header(label, style, title, terminalContext(r, scanTimeUTC(r)))
	fmt.Fprintln(w)

	var next, cmd, owner string
	if focus != nil {
		printFeedEvidence(v, *focus, false)
		if rules := focus.ConfirmedDetections; len(rules) > 0 {
			name := firstNonEmpty(rules[0].Name, rules[0].RuleID)
			if n := len(rules) - 1; n > 0 {
				name += fmt.Sprintf(" (+%d more)", n)
			}
			v.line("Rule", name)
		}
		next, owner = focus.Check, focus.Owner
		cmd = inspectCommand(savedPath, instance, "--producer", focus.ID)
	}
	// Name every visible blocker before an advisory. Scope the action and
	// the command to the lead item, never to an unrelated advisory feed.
	for len(feeds) > 0 && feeds[0].Finding != nil && r.FindingGates(*feeds[0].Finding) {
		printOtherFeed(v, feeds[0])
		feeds = feeds[1:]
	}
	printBlockers(v, r, blockers, extra)
	if focus == nil {
		switch {
		case len(blockers) > 0:
			next, cmd = blockerAction(r, *blockers[0], savedPath, instance)
		case len(issues) > 0:
			main := issues[0]
			issues = issues[1:]
			if exit == report.ExitHealthy {
				v.heading("Nonblocking warnings", toneWarning, "")
			}
			if exit == report.ExitFindings && r.Policy == nil && len(r.DeadDetections) > 0 {
				d := r.DeadDetections[0]
				main.label = "Rule"
				main.detail = firstNonEmpty(d.Name, d.RuleID) + " · " + report.DeadReasonLabel(d.Reason)
				cmd = inspectCommand(savedPath, instance, "--rule", firstNonEmpty(d.RuleID, d.Name))
			} else if main.label == "Ingest delay" {
				cmd = terminalLagIssue(r).inspectCommand(r, savedPath, instance)
			}
			v.item(main.label, main.detail, main.tone)
			next = main.check
		}
		if len(feeds) == 0 {
			line := countLabel(r.Summary.Sources, "source", "sources")
			if n := len(r.Producers); n > 0 {
				line += " · " + countLabel(n, "expected feed", "expected feeds")
			}
			v.line("Scope", line)
		}
	}
	if next != "" || cmd != "" {
		fmt.Fprintln(w)
		if next != "" {
			if owner != "" {
				v.line("Owner", owner)
			}
			v.item("Next", next, toneAction)
		}
		if cmd != "" {
			v.item("Details", cmd, toneAction)
		}
	}

	if len(feeds)+len(issues)+more == 0 {
		return cmd != ""
	}
	fmt.Fprintln(w)
	if (focus != nil && exit == report.ExitHealthy) ||
		(exit == report.ExitFindings && r.Policy != nil && r.Summary.GatedFindings == 1 && focus != nil) {
		v.heading("Nonblocking warnings", toneWarning, "")
	} else if len(issues) > 0 || (len(feeds) > 0 && feeds[0].Recovery == nil) {
		v.heading("Also found", toneNeutral, "")
	}
	for _, feed := range feeds {
		printOtherFeed(v, feed)
	}
	if more > 0 {
		v.line("More", countLabel(more, "other feed", "other feeds")+" in the full report")
	}
	for _, issue := range issues {
		v.item(issue.label, issue.detail, issue.tone)
	}
	return cmd != ""
}

func renderRankedOverview(w io.Writer, r *report.Report, savedPath, instance string, live bool) (shown, hinted bool) {
	rows, other := rankedInputs(r)
	if len(rows) == 0 {
		return false, false
	}
	v := newSummaryView(w)
	hinted = printInputOverview(v, r, rows, other, savedPath, instance, live)
	if v.plain && !live && (len(r.ImpairedDetections) > 0 || len(r.VisibleUnmappedRules()) > 0 || len(r.RemoteRules) > 0) {
		if command := inspectCommand(savedPath, instance, "--all", ""); command != "" {
			v.item("More details", command, toneAction)
			hinted = true
		}
	}
	return true, hinted
}

func scanBadge(exit int) (string, string) {
	switch exit {
	case report.ExitFindings:
		return "FAIL", toneFailure
	case report.ExitError:
		return "INCOMPLETE", toneWarning
	default:
		return "PASS", toneGood
	}
}

func terminalContext(r *report.Report, when string) string {
	name := terminalBackend(r)
	if name == "" || when == "" {
		return firstNonEmpty(name, when)
	}
	return name + " · " + when
}

func visibleFeeds(r *report.Report) (shown []report.ProducerInvestigation, more int) {
	for _, p := range r.ProducerInvestigations() {
		if !p.NeedsReview() {
			continue
		}
		if len(shown) == 5 {
			more++
			continue
		}
		shown = append(shown, p)
	}
	return shown, more
}

func scanTimeUTC(r *report.Report) string {
	if r.GeneratedAt.IsZero() {
		return ""
	}
	return r.GeneratedAt.UTC().Format("2 Jan 2006 15:04 UTC")
}

func printTerminalFeedDetail(w io.Writer, r *report.Report, feed report.ProducerInvestigation) {
	v := newTerminalView(w)
	label, code := feedLabel(feed)
	title := feed.ID
	switch label {
	case "GATE":
		label, title = "FAIL", feedHeadline(feed)
	case "RECOVERED FEED":
		label = "RECOVERED"
	case "ADVISORY":
		title = feedHeadline(feed)
	}
	v.header(label, code, title, terminalContext(r, scanTimeUTC(r)))
	fmt.Fprintln(v.w)
	printFeedEvidence(v, feed, true)
	fmt.Fprintln(v.w)
	if feed.Owner != "" {
		v.line("Owner", feed.Owner)
	}
	if feed.Explanation != "" {
		v.line("Evidence", feed.Explanation)
	}
	if feed.Observation.Status != backend.EvidenceAssessed && feed.Observation.Detail != "" {
		v.line("Evidence", feed.Observation.Detail)
	}
	if field := feed.FieldPresence; field != nil {
		if field.WindowSeconds > 0 {
			info := "Last " + humanDuration(field.WindowSeconds)
			switch field.Method {
			case "indexed":
				info += " · documents with an indexed value"
			case "nonempty":
				info += " · events with a nonempty value"
			}
			if field.MinEvents > 0 && field.Verdict != "insufficient_data" {
				info += fmt.Sprintf(" · minimum sample %d", field.MinEvents)
			}
			v.line("Sample", info)
		}
		if field.Detail != "" {
			v.line("Evidence", field.Detail)
		}
	}
	if feed.Check != "" {
		v.item("Next", feed.Check, toneAction)
	}
	for _, rule := range feed.ConfirmedDetections {
		v.line("Rule filter", firstNonEmpty(rule.Name, rule.RuleID)+" · "+freshnessClockLabel(rule.Clock()))
	}
	if len(feed.ConfirmedDetections) == 0 {
		v.line("Rule filter", "No dependency on this feed was confirmed.")
	}
	if feed.Finding != nil {
		v.line("Finding", feed.Finding.ID)
	}
	if feed.Recovery != nil {
		v.line("Finding", feed.Recovery.ID)
	}
	if n := len(feed.OtherTableConsumers); n > 0 {
		v.section("Other source readers", countLabel(n, "rule", "rules")+" · feed dependency unconfirmed")
		for _, reader := range feed.OtherTableConsumers {
			v.line(reader.Severity, firstNonEmpty(reader.Name, reader.RuleID))
		}
	}
}

// Reuse the safe argument rules used for --json-out hints. An unfamiliar
// shell metacharacter should never become part of a suggested command.
func inspectCommand(path, instance, selector, id string) string {
	if path == "" {
		return ""
	}
	arg, ok := commandPath(path)
	if !ok {
		return ""
	}
	cmd := "deadair inspect"
	if instance != "" {
		name, ok := commandPath(instance)
		if !ok {
			return ""
		}
		cmd += " --instance " + name
	}
	if selector == "--all" {
		cmd += " --all"
	} else if selector != "" {
		value, ok := commandPath(id)
		if !ok {
			return ""
		}
		cmd += " " + selector + " " + value
	}
	if strings.HasPrefix(path, "-") {
		cmd += " --"
	}
	return cmd + " " + arg
}

func clockIsCurrent(o report.SourceObservation) bool {
	return o.Status == backend.EvidenceAssessed && o.FreshnessStatus == "ok"
}

func feedHeadline(p report.ProducerInvestigation) string {
	label, _ := feedLabel(p)
	switch label {
	case "ACCEPTED":
		return p.ID + " · risk accepted"
	case "MAINTENANCE":
		return p.ID + " · maintenance"
	case "RECOVERED FEED":
		return p.ID + " recovered"
	}
	if p.Observation.Status != backend.EvidenceAssessed || p.Observation.FreshnessStatus == "" || p.Observation.FreshnessStatus == "unknown" {
		return p.ID + " · freshness unknown"
	}
	if p.Observation.FreshnessStatus == "empty" || p.Observation.AgeLowerBound {
		if p.Observation.Clock() == backend.FreshnessIngestionTime {
			return p.ID + " · no arrivals in the window"
		}
		return p.ID + " · no events in the window"
	}
	if clockIsCurrent(p.Observation) {
		if p.Comparison != nil && !clockIsCurrent(*p.Comparison) {
			return p.ID + " · check " + freshnessEventLabel(p.Comparison.Clock()) + " time"
		}
		if p.FieldPresence != nil && p.NeedsReview() {
			return p.ID + " · field warning"
		}
		return p.ID + " is current"
	}
	switch p.Observation.Clock() {
	case backend.FreshnessEventTime:
		return p.ID + " · stale events"
	case backend.FreshnessIngestionTime:
		return p.ID + " · no recent arrivals"
	default:
		return p.ID + " · check timestamps"
	}
}

func withLimit(value string, seconds float64) string {
	if seconds <= 0 {
		return value
	}
	return value + " (limit " + humanDuration(seconds) + ")"
}

func lastSeen(o report.SourceObservation) (string, string) {
	label := "Last " + freshnessEventLabel(o.Clock())
	if o.Status != backend.EvidenceAssessed || o.FreshnessStatus == "unknown" || o.FreshnessStatus == "" {
		return label, "Unknown"
	}
	if o.AgeLowerBound || o.FreshnessStatus == "empty" {
		if window := max(o.WindowSeconds, o.AgeSeconds); window > 0 {
			return label, "None in " + humanDuration(window)
		}
		return label, "None observed"
	}
	if o.LastEvent == nil && o.AgeSeconds == 0 {
		return label, o.FreshnessStatus
	}
	return label, humanDuration(o.AgeSeconds) + " ago"
}

func printFeedEvidence(v terminalView, p report.ProducerInvestigation, detail bool) {
	o := p.Observation
	if detail || !clockIsCurrent(o) || p.Recovery != nil || (p.Comparison != nil && !clockIsCurrent(*p.Comparison)) {
		label, reading := lastSeen(o)
		_, primaryTone := feedStatus(p)
		if clockIsCurrent(o) {
			primaryTone = sourceClockTone(o)
		}
		v.item(label, withLimit(reading, p.MaxStaleSeconds), primaryTone)
		if other := p.Comparison; other != nil {
			comparison, value := lastSeen(*other)
			v.item(comparison, value, sourceClockTone(*other))
		}
	}
	if p.Table != nil && (detail || !clockIsCurrent(o)) {
		v.line("Whole source", p.Source+" · "+clockSummary(*p.Table))
	} else if p.Source != "" {
		v.line("Source", p.Source)
	}
	if showFieldWarning(p) {
		v.item("Advisory", fieldEvidence(*p.FieldPresence), toneWarning)
	} else if detail && p.FieldPresence != nil {
		style := toneWarning
		if f := p.FieldPresence; f.Status == backend.EvidenceAssessed && f.Verdict == "within_threshold" {
			style = toneGood
		}
		v.item("Field", fieldEvidence(*p.FieldPresence), style)
	}
}

func showFieldWarning(p report.ProducerInvestigation) bool {
	f := p.FieldPresence
	return f != nil && (f.Status != backend.EvidenceAssessed || f.Verdict != "within_threshold") &&
		(clockIsCurrent(p.Observation) || f.Verdict != "insufficient_data" || f.Events != 0)
}

func fieldEvidence(f report.FieldPresenceHealth) string {
	if f.Status != backend.EvidenceAssessed || f.Verdict == "" || f.Verdict == "unknown" {
		return f.Field + " could not be checked"
	}
	if f.Verdict == "insufficient_data" {
		return fmt.Sprintf("%s · sample too small (%d of %d needed)", f.Field, f.Events, f.MinEvents)
	}
	events := fmt.Sprintf("%d of %d", f.WithValue, f.Events)
	unit := "events"
	if f.Events == 1 {
		unit = "event"
	}
	text := events + " " + unit + " had a value for " + f.Field
	if f.Method == "indexed" {
		unit = "docs"
		if f.Events == 1 {
			unit = "doc"
		}
		text = f.Field + " indexed in " + events + " " + unit
	}
	if f.MinPercent > 0 {
		text += fmt.Sprintf(" (min %d%%)", f.MinPercent)
	}
	return text
}

func feedStatus(p report.ProducerInvestigation) (string, string) {
	label, style := feedLabel(p)
	switch label {
	case "GATE":
		label = "Blocker"
	case "RECOVERED FEED":
		label = "Recovered"
	default:
		label = label[:1] + strings.ToLower(label[1:])
	}
	return label, style
}

func printSourceFeed(v terminalView, p report.ProducerInvestigation) {
	label, style := feedStatus(p)
	detail := feedAge(p.ID, &p.Observation, p.MaxStaleSeconds)
	if o := p.Comparison; o != nil {
		detail += " · " + strings.ToLower(clockColumn(o.Clock())) + " " + clockReading(o)
	}
	v.item(label, detail, style)
	if showFieldWarning(p) {
		v.item("Field", fieldEvidence(*p.FieldPresence), toneWarning)
	}
	switch len(p.ConfirmedDetections) {
	case 0:
		if len(p.OtherTableConsumers) > 0 {
			v.line("Rule filter", "None confirmed for this feed.")
		}
	case 1:
		rule := p.ConfirmedDetections[0]
		v.line("Rule filter", firstNonEmpty(rule.Name, rule.RuleID))
	default:
		v.line("Rule filter", countLabel(len(p.ConfirmedDetections), "rule filters on this feed", "rules filter on this feed"))
	}
	if p.Check != "" {
		if p.Owner != "" {
			v.line("Owner", p.Owner)
		}
		v.item("Next", p.Check, toneAction)
	}
}

func printOtherFeed(v terminalView, p report.ProducerInvestigation) {
	if !clockIsCurrent(p.Observation) || p.Recovery != nil {
		label, style := feedStatus(p)
		v.item(label, p.ID+" · "+withLimit(clockSummary(p.Observation), p.MaxStaleSeconds), style)
	}
	if c := p.Comparison; c != nil && !clockIsCurrent(*c) {
		v.item(p.ID, clockSummary(*c)+" (advisory)", toneWarning)
	}
	if showFieldWarning(p) {
		v.item(p.ID, fieldEvidence(*p.FieldPresence), toneWarning)
	}
}
