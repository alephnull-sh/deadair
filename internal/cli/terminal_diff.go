package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func printTerminalDiff(w io.Writer, d *report.DiffResult, older, newer *report.Report, latestPath string) {
	v := newTerminalView(w)
	printComparisonHeader(v, d, older, newer)
	// An unchanged blocker has no row in the set of changes. Keep it ahead
	// of any improvements so the reader knows why the latest scan fails.
	persistent, extra := activeBlockers(newer, d)
	printBlockers(v, newer, persistent, extra)
	printTerminalChanges(v, d, older, newer)
	lag := terminalLagIssue(newer)
	remaining, gaps := terminalDiffRisks(d, newer, lag, persistent)
	blocked := newer.ExitCode() == report.ExitFindings || d.Regressions() > 0
	if blocked {
		printBlockedNext(v, d, newer, latestPath, persistent)
	}
	if len(remaining)+len(gaps) > 0 {
		fmt.Fprintln(w)
	}
	for _, issue := range remaining {
		v.item(issue.label, issue.detail, issue.tone)
	}
	if len(gaps) > 0 {
		v.item("Evidence", strings.Join(gaps, " · "), toneWarning)
	}
	if !blocked {
		printDiffNext(v, d, newer, latestPath, lag, gaps)
	}
}

func printComparisonHeader(v terminalView, d *report.DiffResult, older, newer *report.Report) {
	exit := newer.ExitCode()
	label, style := scanBadge(exit)
	active := newer.EffectiveGatedFindings()
	title := "Latest scan · no new failures"
	switch {
	case d.Regressions() > 0:
		title = countLabel(d.Regressions(), "new failure", "new failures")
		if exit == report.ExitHealthy {
			label, style = "FAIL", toneFailure
		}
		if active > 0 {
			title += " · " + countLabel(active, "active failure", "active failures")
		}
	case exit == report.ExitFindings:
		title = "Latest scan"
		if active > 0 {
			title += " · " + countLabel(active, "active failure", "active failures")
		}
	case exit == report.ExitHealthy && len(d.UnverifiedRecoveries) > 0:
		label, style = "UNVERIFIED", toneWarning
		title = "No new failures"
	case exit == report.ExitHealthy && older.ExitCode() == report.ExitFindings:
		title = "No blockers remain"
	}
	v.header(label, style, title, terminalContext(newer, diffScanSpan(older.GeneratedAt, newer.GeneratedAt)))
	if exit == report.ExitFindings && d.Regressions() == 0 {
		comparison := "No new failures"
		if !d.HasChanges() {
			comparison = "No changes · no new failures"
		}
		v.line("Comparison", comparison)
	} else if !d.HasChanges() {
		v.line("Comparison", "No changes")
	}
}

func printTerminalChanges(v terminalView, d *report.DiffResult, older, newer *report.Report) {
	// Show new failures ahead of recoveries even if many feeds improved.
	const rowLimit = 6
	shown := 0
	var more []string
	feedEvidence := make(map[string]report.ProducerRecoveryEvidence, len(d.ProducerRecoveries))
	for _, p := range d.ProducerRecoveries {
		feedEvidence[p.FindingID] = p
	}
	advisory := func(f report.Finding) bool { return !newer.NewFindingFailsGate(f) }
	for _, group := range []struct {
		findings                []report.Finding
		include                 func(report.Finding) bool
		label, code             string
		before, after, overflow string
		current                 bool // Findings from the later report have current measurements.
	}{
		{d.NewlyGatedFindings, nil, "New failure", toneFailure, "Nonblocking", "Blocking", "new blockers", true},
		{d.NewFindings, newer.NewFindingFailsGate, "New failure", toneFailure, "Absent", "Blocking", "new failures", true},
		{d.UnverifiedRecoveries, nil, "Unverified", toneWarning, "Open", "Unverified", "unverified recoveries", false},
		{d.NewFindings, advisory, "New finding", toneWarning, "Absent", "Open", "new findings", true},
		{d.RecoveredFindings, nil, "Recovered", toneGood, "Open", "Closed", "confirmed recoveries", false},
		{d.NoLongerGated, nil, "Nonblocking", toneWarning, "Blocking", "Open", "no longer blocking", true},
	} {
		hidden := 0
		for _, f := range group.findings {
			if group.include != nil && !group.include(f) {
				continue
			}
			if shown == rowLimit {
				hidden++
				continue
			}
			if shown == 0 {
				fmt.Fprintln(v.w)
			}
			shown++
			label, code, after := group.label, group.code, group.after
			nonblocking := group.current && !newer.NewFindingFailsGate(f)
			suppressed := nonblocking && (f.Suppressed || f.Accepted != nil && f.Accepted.Status == "active")
			if suppressed {
				if f.Suppressed {
					label, code, after = "Maintenance", toneNeutral, "Suppressed"
				} else {
					label, code, after = "Accepted", toneNeutral, "Accepted"
				}
			} else if nonblocking && f.Class == report.FindingUnused {
				code = toneNeutral
			}
			if f.Class != report.FindingProducerStale {
				v.item(label, diffFindingSubject(f)+" · "+report.FindingClassLabel(f.Class), code)
				continue
			}
			subject, check, before := diffFindingSubject(f), report.FindingClassLabel(f.Class), group.before
			var limit float64
			if p, ok := feedEvidence[f.ID]; ok {
				subject, check, limit = p.ID, clockColumn(p.Clock), p.MaxStaleSeconds
				if p.Confirmed {
					before, after = clockReading(p.Before), clockReading(p.After)
				} else if p.Before != nil {
					before = clockReading(p.Before)
				}
			} else if group.current {
				if p := diffProducer(newer, f); p != nil {
					subject, check = p.ID, clockColumn(p.Observation.Clock())
					if !suppressed {
						after, limit = clockReading(&p.Observation), p.MaxStaleSeconds
					}
					if previous := diffProducer(older, f); previous != nil &&
						previous.Observation.Clock() == p.Observation.Clock() && previous.MaxStaleSeconds == p.MaxStaleSeconds {
						before = clockReading(&previous.Observation)
					}
				}
			}
			v.item(label, subject+" · "+strings.ToLower(check)+" "+withLimit(before+" → "+after, limit), code)
		}
		if hidden > 0 {
			more = append(more, fmt.Sprintf("%d more %s", hidden, group.overflow))
		}
	}

	fields := d.FieldPresenceChanges
	if n := rowLimit - shown; len(fields) > n {
		more = append(more, countLabel(len(fields)-n, "more advisory field change", "more advisory field changes"))
		fields = fields[:n]
	}
	if len(fields) > 0 {
		printTerminalFieldChanges(v, fields)
	}
	var filtered []string
	hiddenFilters := 0
	for _, p := range d.FilteredActivityChanges {
		if p.RecoveredProducer != "" {
			continue
		}
		if len(filtered) == 2 {
			hiddenFilters++
			continue
		}
		filtered = append(filtered, "Advisory · "+ruleSourceLabel(p.After)+" · "+filteredTransition(p))
	}
	if hiddenFilters > 0 {
		more = append(more, countLabel(hiddenFilters, "more filter change", "more filter changes"))
	}

	if n := len(d.NewSources); n > 0 {
		more = append(more, countLabel(n, "source added", "sources added"))
	}
	if n := len(d.RemovedSources); n > 0 {
		more = append(more, countLabel(n, "source removed", "sources removed"))
	}

	for _, detail := range filtered {
		v.line("Filter", detail)
	}
	if len(more) > 0 {
		v.line("More", strings.Join(more, " · "))
	}
}

func printBlockedNext(v terminalView, d *report.DiffResult, r *report.Report, path string, persistent []*report.Finding) {
	var first *report.Finding
	switch {
	case len(d.NewlyGatedFindings) > 0:
		first = &d.NewlyGatedFindings[0]
	case d.Regressions() > 0:
		if i := slices.IndexFunc(d.NewFindings, r.NewFindingFailsGate); i >= 0 {
			first = &d.NewFindings[i]
		}
	case len(persistent) > 0:
		first = persistent[0]
	}
	next, cmd := "Inspect the latest scan for blocking findings.", ""
	if first != nil {
		next, cmd = blockerAction(r, *first, path, "")
	}
	if next != "" {
		v.item("Next", next, toneAction)
	}
	if cmd == "" {
		cmd = inspectCommand(path, "", "", "")
	}
	if cmd != "" {
		v.item("Details", cmd, toneAction)
	}
}

func printDiffNext(v terminalView, d *report.DiffResult, newer *report.Report, latestPath string, lag lagIssue, gaps []string) {
	next, cmd, hint := "", "", "Details"
	switch {
	case len(d.UnverifiedRecoveries) > 0:
		next = "Keep unverified cases open and rescan."
	case newer.ExitCode() == report.ExitError:
		next = "Resolve the missing evidence and rescan."
	case lag.count > 0:
		next = lagCheck
		hint, cmd = "See rules", lag.inspectCommand(newer, latestPath, "")
	case d.LatestOutstanding != nil && len(d.LatestOutstanding.ProducerChecks) > 0:
		next = "Check the feeds still open."
		cmd = inspectCommand(latestPath, "", "", "")
	case slices.Contains(gaps, "ingest lag incomplete"):
		next = "Check for recent events with both timestamps."
		if newer.Backend == "elastic" {
			next = "Check recent documents for @timestamp and event.ingested."
		}
	case slices.Contains(gaps, "ingest lag unavailable"):
		next = "Verify ingest delay from upstream timestamps."
	}
	if next != "" {
		v.item("Next", next, toneAction)
	}
	if cmd != "" {
		v.item(hint, cmd, toneAction)
	}
}

func printTerminalFieldChanges(v terminalView, fields []report.FieldPresenceChange) {
	lastHeading := ""
	for _, p := range fields {
		f := p.After
		label, code := "Unverified", toneWarning
		if f.Status == backend.EvidenceAssessed {
			switch f.Verdict {
			case "within_threshold":
				if f.Events >= f.MinEvents && f.Events > 0 && f.WithValue >= 0 && f.WithValue <= f.Events {
					label, code = "Target met", toneGood
				}
			case "below_threshold":
				label = "Below target"
			case "insufficient_data":
				label = "Small sample"
			}
		}
		heading := fieldColumn(f)
		if f.MinPercent > 0 {
			heading += fmt.Sprintf(" · minimum %d%%", f.MinPercent)
		}
		if heading != lastHeading {
			fmt.Fprintln(v.w)
			v.line("Advisory", heading)
			lastHeading = heading
		}
		change := p.Producer + " · " + fieldShare(p.Before) + " → " + fieldShare(f)
		if f.Verdict == "insufficient_data" {
			change += fmt.Sprintf(" (need %d)", f.MinEvents)
		}
		v.item(label, change, code)
	}
}

// Keep the denominator visible. A rounded percentage must never turn a
// below-target measurement into a passing one.
func fieldShare(f report.FieldPresenceHealth) string {
	value := fieldReading(f)
	if f.Status != backend.EvidenceAssessed || f.Verdict == "" || f.Verdict == "unknown" ||
		f.Events == 0 {
		return value
	}
	if f.Events < 0 || f.WithValue < 0 || f.WithValue > f.Events {
		return "Unverified"
	}
	if f.Verdict == "insufficient_data" {
		return "Small sample (" + value + ")"
	}
	percent := fmt.Sprintf("%.1f", 100*float64(f.WithValue)/float64(f.Events))
	percent = strings.TrimSuffix(percent, ".0") + "%"
	switch {
	case f.Verdict == "below_threshold" && percent == fmt.Sprintf("%d%%", f.MinPercent):
		percent = "<" + percent
	case percent == "0%" && f.WithValue > 0:
		percent = "<0.1%"
	case percent == "100%" && f.WithValue < f.Events:
		percent = ">99.9%"
	}
	return percent + " (" + value + ")"
}

func diffScanSpan(before, after time.Time) string {
	before, after = before.UTC(), after.UTC()
	layout := "15:04"
	switch {
	case before.Format("2006-01-02") != after.Format("2006-01-02"):
		layout = "2006-01-02 15:04"
	case before.Truncate(time.Second).Equal(after.Truncate(time.Second)) && !before.Equal(after):
		layout = "15:04:05.000"
		if before.Truncate(time.Millisecond).Equal(after.Truncate(time.Millisecond)) {
			layout = "15:04:05.999999999"
		}
	case before.Truncate(time.Minute).Equal(after.Truncate(time.Minute)):
		layout = "15:04:05"
	}
	format := func(t time.Time) string {
		if t.IsZero() {
			return "unknown"
		}
		return t.Format(layout)
	}
	return format(before) + " → " + format(after) + " UTC"
}

func diffFindingSubject(f report.Finding) string {
	if f.RuleName != "" {
		return f.RuleName
	}
	if subject := findingSubject(f); subject != "" {
		return subject
	}
	if f.RuleID != "" {
		return f.RuleID
	}
	return f.ID
}

func diffProducer(r *report.Report, f report.Finding) *report.ProducerHealth {
	var match *report.ProducerHealth
	for i := range r.Producers {
		p := &r.Producers[i]
		if p.ID != f.Dependency || p.Source != f.Source {
			continue
		}
		if match != nil {
			return nil
		}
		match = p
	}
	return match
}

func terminalDiffRisks(d *report.DiffResult, newer *report.Report, lag lagIssue, persistent []*report.Finding) (remaining []terminalIssue, gaps []string) {
	open := func(detail, tone string) {
		remaining = append(remaining, terminalIssue{label: "Still open", detail: detail, tone: tone})
	}
	if n := len(newer.DeadDetections); n > 0 {
		open(countLabel(n, "rule cannot fire", "rules cannot fire"), toneFailure)
	}
	if lag.count > 0 {
		open(lag.summary, toneWarning)
	}
	otherImpaired := 0
	for _, rule := range newer.ImpairedDetections {
		if len(rule.Reasons) != 1 || rule.Reasons[0] != report.ReasonLagBlindWindow {
			otherImpaired++
		}
	}
	if otherImpaired > 0 {
		open(countLabel(otherImpaired, "rule has reduced visibility", "rules have reduced visibility"), toneWarning)
	}
	if n := len(newer.VisibleUnmappedRules()) + len(newer.RemoteRules); n > 0 {
		gaps = append(gaps, countLabel(n, "unassessed input", "unassessed inputs"))
	}
	other := 0
	for _, f := range newer.Findings {
		switch f.Class {
		case report.FindingDead, report.FindingImpaired, report.FindingProducerStale, report.FindingUnused:
		default:
			if !f.Gates && !f.Suppressed {
				other++
			}
		}
	}
	if other > 0 {
		open(countLabel(other, "other open finding", "other open findings"), toneWarning)
	}
	if n := len(d.UnverifiedRecoveries); n > 0 {
		gaps = append(gaps, countLabel(n, "recovery unverified", "recoveries unverified"))
	}
	for _, a := range newer.Assessments {
		if a.Status == "" || a.Status == backend.EvidenceDisabled || hideAssessment(newer, a) {
			continue
		}
		name := strings.ReplaceAll(a.Name, "_", " ")
		if a.Name == report.AssessmentRequiredFields {
			// Keep rule checks distinct from the feed samples above.
			name = "rule-declared fields"
		}
		gaps = append(gaps, name+" "+string(a.Status))
	}
	if d.LatestOutstanding == nil {
		return remaining, gaps
	}
	var checks []terminalIssue
	for _, p := range d.LatestOutstanding.ProducerChecks {
		alreadyShown := slices.ContainsFunc(persistent, func(f *report.Finding) bool {
			return f.Class == report.FindingProducerStale && f.Dependency == p.ID && f.Source == p.Source
		})
		if o := p.PrimaryClock; o != nil && !alreadyShown && !newFeedShown(d.NewFindings, p) && !newFeedShown(d.NewlyGatedFindings, p) &&
			!newFeedShown(d.UnverifiedRecoveries, p) {
			checks = append(checks, terminalIssue{label: "Still open", detail: feedAge(p.ID, o, p.MaxStaleSeconds), tone: toneWarning})
		}
		if o := p.ComparisonClock; o != nil {
			checks = append(checks, terminalIssue{label: "Advisory", detail: p.ID + " · " + clockSummary(*o), tone: toneWarning})
		}
		if f := p.FieldPresence; f != nil && !fieldChangeShown(d.FieldPresenceChanges, p) {
			checks = append(checks, terminalIssue{label: "Advisory", detail: p.ID + " · " + fieldEvidence(*f), tone: toneWarning})
		}
	}
	if len(checks) > 2 {
		checks = append(checks[:2], terminalIssue{label: "More", detail: countLabel(len(checks)-2, "more open feed check", "more open feed checks"), tone: toneNeutral})
	}
	return append(checks, remaining...), gaps
}
