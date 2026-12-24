package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

// Keep the original investigation for individual failures, candidates and
// policies where an advisory rule could distract from the actual blocker.
func rankedInputs(r *report.Report) ([]terminalImpact, int) {
	if r.Redacted || r.Scope.Mode != "installed" || r.ExitCode() != report.ExitFindings || len(r.DeadDetections) < 2 ||
		r.Summary.EnabledRules < len(r.DeadDetections) || r.Summary.DeadDetections != len(r.DeadDetections) {
		return nil, 0
	}
	if r.Policy != nil {
		dead, gated := 0, 0
		for _, f := range r.Findings {
			if !f.Gates {
				continue
			}
			gated++
			switch f.Class {
			case report.FindingDead:
				dead++
			case report.FindingImpaired, report.FindingSourceDegraded, report.FindingProducerStale:
			default:
				return nil, 0
			}
		}
		if dead != len(r.DeadDetections) || gated != r.Summary.GatedFindings {
			return nil, 0
		}
	}
	rows, other := terminalImpacts(r)
	total := other
	for _, row := range rows {
		if row.Gated != row.Dead {
			return nil, 0
		}
		total += row.Dead
	}
	if total != len(r.DeadDetections) || total-other < 2 {
		return nil, 0
	}
	return rows, other
}

func printInputOverview(v terminalView, r *report.Report, rows []terminalImpact, other int, path, instance string, live bool) bool {
	s := r.Summary
	title := fmt.Sprintf("%d of %d rules can't fire", s.DeadDetections, s.EnabledRules)
	v.header("FAIL", toneFailure, title, terminalContext(r, scanTimeUTC(r)))
	scope := countLabel(s.Sources, "source", "sources")
	if n := s.DegradedSources; n != 0 {
		scope += fmt.Sprintf(" · %d stale or empty", n)
	}
	v.line("Scope", scope)
	if s.GatedFindings > 0 {
		printImpactGates(v, r)
	}
	fmt.Fprintln(v.w)

	// On a live scan, leave room for unresolved risks and a command. Opening
	// the saved report lists every affected input without every consumer.
	limit := len(rows)
	if live {
		limit = min(limit, 7)
		if v.width < 70 {
			limit = min(limit, 4)
			if s.GatedFindings > 0 {
				limit = min(limit, 2)
			}
		}
	}
	printImpactRows(v, rows[:limit])
	if n := len(rows) - limit; n > 0 {
		count := 0
		for _, row := range rows[limit:] {
			count += row.Dead
		}
		v.line("More", countLabel(n, "other input", "other inputs")+" · "+countLabel(count, "rule", "rules"))
	}
	if other > 0 {
		v.line("Other", countLabel(other, "rule outside these groups", "rules outside these groups"))
	}
	moreSources := printAdditionalSources(v, r, rows, live)
	feeds := slices.DeleteFunc(r.ProducerInvestigations(), func(p report.ProducerInvestigation) bool {
		return !p.NeedsReview()
	})
	printImpactRisks(v, r, feeds, live)
	fmt.Fprintln(v.w)
	lead := rows[0]
	check := "Verify the missing selector and the rule's index or table name."
	cmd := inspectCommand(path, instance, "--rule", lead.Example)
	if src := lead.Source; src != nil {
		if src.Owner != "" {
			v.line("Owner", src.Owner)
		}
		check = "Check the sender and collector for delivery errors."
		switch {
		case src.Status == "empty":
			check = "Check that the sender is configured for this source."
		case impactEvidence(src) == "Check clocks":
			check = "Compare event and arrival times for this source."
		}
		cmd = inspectCommand(path, instance, "--source", src.Source)
	}
	v.item("Next", check, toneAction)
	if live && (limit < len(rows) || len(feeds) > 0 || moreSources) {
		if expand := inspectCommand(path, instance, "", ""); expand != "" {
			label := "All inputs"
			if len(feeds) > 0 || moreSources {
				label = "Inspect"
			}
			v.item(label, expand, toneAction)
			return true
		}
	}
	if cmd != "" {
		v.inspectHint(cmd)
	}
	return cmd != ""
}

// Avoid passing formatted text through the column counter. The colored
// part is a finding count. Input names and configured severity are context.
func printImpactRows(v terminalView, rows []terminalImpact) {
	const name, top, reading = "Source or selector", "Top severity", "Evidence"
	nameWidth, countWidth, evidenceWidth := len(name), 5, len(reading)
	for _, row := range rows {
		nameWidth = max(nameWidth, terminalColumns(terminalText(row.Input)))
		countWidth = max(countWidth, len(strconv.Itoa(row.Dead)))
		evidenceWidth = max(evidenceWidth, terminalColumns(impactEvidence(row.Source)))
	}
	pad := func(s string, width int) string {
		return s + strings.Repeat(" ", max(0, width-terminalColumns(s)))
	}
	if countWidth+nameWidth+evidenceWidth+len(top)+8 > v.width {
		for _, row := range rows {
			label := countLabel(row.Dead, "rule", "rules")
			v.item(label, row.Input+" · "+impactEvidence(row.Source)+" · "+firstNonEmpty(row.Severity, "unknown"), toneFailure)
		}
		return
	}
	header := fmt.Sprintf("  %*s  %s  %s  %s", countWidth, "Rules", pad(name, nameWidth), pad(reading, evidenceWidth), top)
	fmt.Fprintln(v.w, applyColor(v.colors, toneNeutral, header))
	for _, row := range rows {
		input := pad(terminalText(row.Input), nameWidth)
		highest := terminalText(firstNonEmpty(row.Severity, "unknown"))
		if terminalColumns(highest) > len(top) {
			highest = "unknown"
		}
		if highest == "critical" {
			highest = applyColor(v.colors, toneNeutral, highest)
		}
		count := applyColor(v.colors, toneFailure, fmt.Sprintf("%*d", countWidth, row.Dead))
		fmt.Fprintf(v.w, "  %s  %s  %s  %s\n", count, input, pad(impactEvidence(row.Source), evidenceWidth), highest)
	}
}

func impactEvidence(s *report.SourceImpact) string {
	switch {
	case s == nil:
		return "No match"
	case s.Status == "empty":
		return "Empty"
	case len(s.Freshness) != 1:
		return "Check clocks"
	}
	o := s.Freshness[0]
	if o.Status != backend.EvidenceAssessed || o.FreshnessStatus != "stale" || o.ExpectedDowntime {
		return "Check clocks"
	}
	switch o.Clock() {
	case backend.FreshnessEventTime, backend.FreshnessIngestionTime:
		if o.LastEvent != nil || o.AgeSeconds > 0 || o.AgeLowerBound {
			return strings.TrimPrefix(clockSummary(o), "last ")
		}
	}
	return "Check clocks"
}

// Count gate findings separately from distinct rules. One rule can fail
// more than one check and a source can have independent feed requirements.
func printImpactGates(v terminalView, r *report.Report) {
	counts := make(map[string]int)
	for _, f := range r.Findings {
		if f.Gates {
			counts[f.Class]++
		}
	}
	var parts []string
	for _, c := range []struct {
		n    int
		kind string
	}{
		{counts[report.FindingDead] + counts[report.FindingImpaired], "rule"},
		{counts[report.FindingSourceDegraded], "source"},
		{counts[report.FindingProducerStale], "feed"},
	} {
		if c.n != 0 {
			parts = append(parts, countLabel(c.n, c.kind+" check", c.kind+" checks"))
		}
	}
	v.item(countLabel(r.Summary.GatedFindings, "blocker", "blockers"), strings.Join(parts, " · "), toneFailure)
}

func printAdditionalSources(v terminalView, r *report.Report, rows []terminalImpact, live bool) bool {
	// A source can be stale even when a rule has other usable inputs.
	// Report it separately so it never inflates the count of failed rules.
	affected := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.Source != nil {
			affected[row.Input] = true
		}
	}
	additional := sourceAttentionExcept(r, func(class, source string) bool {
		return class == report.FindingSourceDegraded && affected[source]
	})
	gates := make(map[string]bool)
	for _, f := range r.Findings {
		if f.Class == report.FindingSourceDegraded && f.Gates && !affected[f.Source] {
			gates[f.Source] = true
		}
	}
	slices.SortStableFunc(additional, func(a, b sourceAttention) int {
		if gates[a.name] == gates[b.name] {
			return 0
		}
		if gates[a.name] {
			return -1
		}
		return 1
	})
	for _, source := range additional {
		detail := source.name + " · " + strings.Join(source.reasons, ", ")
		if n := len(additional) - 1; live && n > 0 {
			detail += fmt.Sprintf(" (+%d more)", n)
		}
		if gates[source.name] {
			v.item("Blocked by", detail, toneFailure)
		} else {
			v.item("Also check", detail, toneWarning)
		}
		if live {
			break
		}
	}
	return len(additional) > 1
}

// A policy may fail a check even though the rule can still fire. Name
// examples in the saved report, one per reason, and count checks separately.
func printImpairedBlockers(v terminalView, r *report.Report) {
	var examples []*report.Finding
	count := 0
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Class != report.FindingImpaired || !f.Gates {
			continue
		}
		count++
		pos := slices.IndexFunc(examples, func(o *report.Finding) bool { return o.Reason == f.Reason })
		if pos >= 0 {
			prev := examples[pos]
			if terminalImpactSeverity(f.Severity) > terminalImpactSeverity(prev.Severity) ||
				(f.Severity == prev.Severity && f.RuleID < prev.RuleID) {
				examples[pos] = f
			}
		} else if len(examples) < 3 {
			examples = append(examples, f)
		}
	}
	slices.SortFunc(examples, func(a, b *report.Finding) int { return strings.Compare(a.Reason, b.Reason) })
	printBlockers(v, r, examples, count-len(examples))
}

func printImpactRisks(v terminalView, r *report.Report, feeds []report.ProducerInvestigation, live bool) {
	var risk, coverage []string
	missing, delayed, incompatible, other := 0, 0, 0, 0
	for _, rule := range r.ImpairedDetections {
		if slices.Contains(rule.Reasons, report.ReasonMissingFields) {
			missing++
		}
		if slices.Contains(rule.Reasons, report.ReasonLagBlindWindow) {
			delayed++
		}
		if slices.Contains(rule.Reasons, report.ReasonSourcePlanIncompatible) {
			incompatible++
		}
		if len(rule.Reasons) == 0 || slices.ContainsFunc(rule.Reasons, func(reason string) bool {
			return reason != report.ReasonMissingFields && reason != report.ReasonLagBlindWindow && reason != report.ReasonSourcePlanIncompatible
		}) {
			other++
		}
	}
	if delayed > 0 {
		risk = append(risk, fmt.Sprintf("%d may miss late events", delayed))
	}
	if missing > 0 {
		risk = append(risk, countLabel(missing, "lacks required fields", "lack required fields"))
	}
	if incompatible > 0 {
		risk = append(risk, countLabel(incompatible, "has an incompatible source", "have incompatible sources"))
	}
	if other > 0 {
		risk = append(risk, countLabel(other, "has other input issues", "have other input issues"))
	}
	add := func(n int, one, many string) {
		if n > 0 {
			coverage = append(coverage, countLabel(n, one, many))
		}
	}
	if len(r.PartialInputCoverage) != 0 {
		partial := make(map[string]bool)
		for _, p := range r.PartialInputCoverage {
			partial[canonicalRuleKey(p.RuleID, p.BackendObjectID, p.RuleName)] = true
		}
		add(len(partial), "rule missing some inputs", "rules missing some inputs")
	}
	add(len(r.VisibleUnmappedRules()), "unassessed rule", "unassessed rules")
	add(len(r.RemoteRules), "remote rule", "remote rules")
	inputGaps := len(coverage) > 0
	add(r.SentinelSignalCount(), "filter or job warning", "filter or job warnings")
	coverage = append(coverage, terminalCoverageGaps(r, inputGaps)...)
	if len(r.ImpairedDetections)+len(coverage)+len(feeds) == 0 {
		return
	}
	fmt.Fprintln(v.w)
	if live {
		gated := gatedFeedCount(r)
		if n := r.ProducerReviewCount() - gated; n > 0 {
			v.item("Feeds", countLabel(n, "nonblocking feed needs review", "nonblocking feeds need review"), toneWarning)
		}
		recovered := 0
		for _, p := range feeds {
			if p.Recovery != nil {
				recovered++
			}
		}
		if recovered > 0 {
			v.item("Recovered", countLabel(recovered, "feed", "feeds"), toneGood)
		}
	} else {
		for _, p := range feeds {
			printOtherFeed(v, p)
		}
	}
	if n := len(r.ImpairedDetections); n > 0 {
		if delayed == n && len(risk) == 1 {
			v.item("Ingest delay", terminalLagIssue(r).summary, toneWarning)
		} else {
			detail := strings.Join(risk, " · ")
			v.item(fmt.Sprintf("%d at risk", n), detail, toneWarning)
		}
	}
	if !live && r.Policy != nil {
		printImpairedBlockers(v, r)
	}
	if len(coverage) > 0 {
		v.item("Coverage", strings.Join(coverage, " · "), toneWarning)
	}
}
