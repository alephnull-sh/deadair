package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
	"github.com/alephnull-sh/deadair/internal/state"
)

type sourceAttention struct {
	name    string
	reasons []string
}

func candidateSources(r *report.Report) map[string]bool {
	if r == nil || r.Scope.Mode != "candidate" {
		return nil
	}
	allowed := make(map[string]bool)
	add := func(names ...string) {
		for _, n := range names {
			if n != "" {
				allowed[n] = true
			}
		}
	}
	for _, res := range r.InputResolutions {
		add(res.ResolvedSources...)
	}
	for _, d := range r.DeadDetections {
		add(d.Sources...)
	}
	for _, d := range r.ImpairedDetections {
		add(d.Sources...)
		add(d.LagSources...)
		add(d.IncompatibleSources...)
	}
	for _, fe := range r.RequiredFieldEvidence {
		for _, s := range fe.Sources {
			add(s.Source)
		}
	}
	for _, slice := range r.RuleSourceFreshness {
		add(slice.Source)
	}
	return allowed
}

func sourceAttentionItems(r *report.Report) []sourceAttention {
	return sourceAttentionExcept(r, nil)
}

// Omit only measurements already named in the terminal's blocker list.
func sourceAttentionExcept(r *report.Report, shown func(class, name string) bool) []sourceAttention {
	allowed := candidateSources(r)
	items := make([]sourceAttention, 0, r.Summary.DegradedSources+r.Summary.VolumeLowSources+r.Summary.SchemaDriftSources)
	for _, source := range r.Sources {
		if allowed != nil && !allowed[source.Name] {
			continue
		}
		var reasons []string
		if shown == nil || !shown(report.FindingSourceDegraded, source.Name) {
			switch source.Status {
			case "stale":
				reasons = append(reasons, "no recent events")
			case "empty":
				reasons = append(reasons, "no events in the measured window")
			}
		}
		if source.Volume != nil && source.Volume.Status == state.VolumeLow && (shown == nil || !shown(report.FindingVolumeLow, source.Name)) {
			reasons = append(reasons, "volume below baseline")
		}
		if source.Schema != nil && source.Schema.Status == state.SchemaDrift && (shown == nil || !shown(report.FindingSchemaDrift, source.Name)) {
			reasons = append(reasons, "field schema changed")
		}
		if len(reasons) > 0 {
			items = append(items, sourceAttention{name: source.Name, reasons: reasons})
		}
	}
	return items
}

func interactiveOutput(w io.Writer) bool {
	ci := os.Getenv("CI")
	if os.Getenv("TERM") == "dumb" || ci == "1" || strings.EqualFold(ci, "true") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func printVisualSummary(w io.Writer, r *report.Report) {
	s := r.Summary
	visibleUnmapped := r.VisibleUnmappedRules()
	printScanHeading(w, r)
	printFeedSummary(w, r)

	if len(r.DeadDetections) > 0 {
		if r.ExitCode() == report.ExitError {
			visualHeading(w, toneFailure, "Cannot fire", len(r.DeadDetections))
		}
		for i, d := range r.DeadDetections {
			if i >= 15 {
				visualMore(w, len(r.DeadDetections)-i)
				break
			}
			fmt.Fprintf(w, "  %s\n", color(w, "1", d.Name))
			printVisualFindingDetail(w, d.Severity, visualDeadEvidence(d)...)
		}
	}

	if len(r.ImpairedDetections) > 0 {
		if !strings.HasSuffix(terminalFindingHeadline(r), "reduced visibility") {
			visualHeading(w, toneWarning, "Reduced visibility", len(r.ImpairedDetections))
		}
		for i, d := range r.ImpairedDetections {
			if i >= 15 {
				visualMore(w, len(r.ImpairedDetections)-i)
				break
			}
			fmt.Fprintf(w, "  %s\n", color(w, "1", d.Name))
			printVisualFindingDetail(w, d.Severity, visualImpairmentEvidence(d)...)
		}
	}

	if len(r.SourceImpacts) > 0 || len(r.Producers) > 0 {
		printInvestigationSummary(w, r)
	}
	if sourceFindings := sourceAttentionItems(r); len(r.SourceImpacts) == 0 && len(sourceFindings) > 0 {
		visualHeading(w, "1", "Sources to investigate", 0)
		for i, item := range sourceFindings {
			if i >= 15 {
				visualMore(w, len(sourceFindings)-i)
				break
			}
			fmt.Fprintf(w, "  %s\n", color(w, "1", item.name))
			fmt.Fprintf(w, "  %s\n", color(w, "2", strings.Join(item.reasons, "  ·  ")))
		}
	}

	if len(r.PartialInputCoverage) > 0 {
		visualHeading(w, toneWarning, "Missing selectors", len(r.PartialInputCoverage))
		for i, coverage := range r.PartialInputCoverage {
			if i >= 10 {
				visualMore(w, len(r.PartialInputCoverage)-i)
				break
			}
			fmt.Fprintf(w, "  %s\n", color(w, "1", coverage.RuleName))
			dependency := coverage.Selector
			if dependency == "" {
				dependency = coverage.Expression
			}
			printVisualFindingDetail(w, coverage.Severity, "missing selector", dependency)
		}
	}

	if len(visibleUnmapped) > 0 || len(r.RemoteRules) > 0 {
		visualHeading(w, toneWarning, "Assessment incomplete", len(visibleUnmapped)+len(r.RemoteRules))
		shown := 0
		for _, rule := range visibleUnmapped {
			if shown >= 10 {
				break
			}
			shown++
			fmt.Fprintf(w, "  %s\n", color(w, "1", rule.Name))
			detail := []string{strings.ReplaceAll(string(rule.AssessmentStatus), "-", " ")}
			if rule.Detail != "" {
				detail = append(detail, rule.Detail)
			}
			printVisualFindingDetail(w, rule.Severity, detail...)
		}
		for _, rule := range r.RemoteRules {
			if shown >= 10 {
				break
			}
			shown++
			fmt.Fprintf(w, "  %s\n", color(w, "1", rule.Name))
			printVisualFindingDetail(w, rule.Severity, "remote dependency")
		}
		if remaining := len(visibleUnmapped) + len(r.RemoteRules) - shown; remaining > 0 {
			visualMore(w, remaining)
		}
	}

	printSentinelSignals(w, r, 10)

	if s.UnusedTelemetryAssessment == report.UnusedAssessmentUnavailable && !strings.EqualFold(r.Backend, "sentinel") {
		visualHeading(w, toneWarning, "Unused telemetry could not be assessed", 0)
		fmt.Fprintf(w, "  %s\n", color(w, "2", s.UnusedTelemetryExplanation()))
	} else if len(r.UnusedTelemetry) > 0 {
		visualHeading(w, "1", "Unused telemetry", len(r.UnusedTelemetry))
		for i, u := range r.UnusedTelemetry {
			if i >= 5 {
				visualMore(w, len(r.UnusedTelemetry)-i)
				break
			}
			fmt.Fprintf(w, "  %s\n", color(w, "1", u.Name))
			detail := humanBytes(u.SizeBytes)
			if u.DisabledConsumers > 0 {
				detail += "  ·  " + countLabel(u.DisabledConsumers, "disabled detection", "disabled detections")
			}
			fmt.Fprintf(w, "  %s\n", color(w, "2", detail))
		}
	}
	printScanDetails(w, r)
	printPlainGateStatus(w, r)
}

func printScanHeading(w io.Writer, r *report.Report) {
	context := []string{"deadair", terminalText(r.Backend)}
	if r.Instance != "" && !strings.EqualFold(r.Instance, r.Backend) {
		context = append(context, terminalText(r.Instance))
	}
	context = append(context, r.GeneratedAt.UTC().Format("2 Jan 2006, 15:04 UTC"))
	fmt.Fprintln(w, strings.Join(context, " · "))
	headline := terminalFindingHeadline(r)
	code := "1"
	if r.ExitCode() == report.ExitError {
		code = toneWarning
	} else if r.Summary.DeadDetections > 0 {
		code = toneFailure
	} else if headline == "Candidate passed" {
		code = toneGood
	} else if headline != "Scan complete" {
		code = toneWarning
	}
	fmt.Fprintf(w, "\n%s\n", color(w, code, headline))
}

func printScanDetails(w io.Writer, r *report.Report) {
	s := r.Summary
	ruleLabel := countLabel(s.EnabledRules, "enabled detection", "enabled detections")
	if r.Scope.Mode == "candidate" {
		ruleLabel = countLabel(s.EnabledRules, "candidate detection", "candidate detections")
	}
	fmt.Fprintf(w, "\nScanned %s · %s\n", ruleLabel, countLabel(s.Sources, "source", "sources"))
	counts := map[string]int{}
	for _, src := range r.Sources {
		counts[src.Status]++
	}
	var statuses []string
	for _, status := range []string{"ok", "stale", "empty", "unknown", "maintenance"} {
		if counts[status] > 0 {
			statuses = append(statuses, fmt.Sprintf("%d %s", counts[status], status))
		}
	}
	if len(statuses) > 0 {
		printParagraph(w, "  ", "Sources: "+strings.Join(statuses, ", "))
	}
	if len(r.InputResolutions) > 0 {
		x := humanInputResolution(r)
		var inputs []string
		for _, item := range []struct {
			count int
			label string
		}{{x.Resolved, "resolved"}, {x.Empty, "missing"}, {x.Incompatible, "incompatible"}, {x.Unsupported, "unsupported"}, {x.Unavailable, "unavailable"}, {x.Remote, "remote"}, {x.Ambiguous, "ambiguous"}} {
			if item.count > 0 {
				inputs = append(inputs, fmt.Sprintf("%d %s", item.count, item.label))
			}
		}
		if len(inputs) > 0 {
			printParagraph(w, "  ", "Inputs: "+strings.Join(inputs, ", "))
		}
	}
	if disabled := s.Rules - s.EnabledRules; disabled > 0 {
		fmt.Fprintf(w, "  %s excluded\n", countLabel(disabled, "disabled detection", "disabled detections"))
	}
	if r.Policy != nil {
		if r.Policy.AcceptedActive > 0 {
			fmt.Fprintf(w, "  %s\n", countLabel(r.Policy.AcceptedActive, "active acceptance", "active acceptances"))
		}
		if r.Policy.AcceptedExpired > 0 {
			fmt.Fprintf(w, "  %s\n", countLabel(r.Policy.AcceptedExpired, "expired acceptance", "expired acceptances"))
		}
	}
	if checks := unassessedChecks(r); len(checks) > 0 {
		fmt.Fprintln(w, color(w, toneWarning, "Check coverage"))
		for _, check := range checks {
			fmt.Fprintf(w, "  %s\n", check)
		}
	}
}

// Keep summary jobs visible ahead of advisory predicates. A failed summary
// can be gated even when the output table still contains recent records.
func printSentinelSignals(w io.Writer, r *report.Report, limit int) {
	filters, jobs := r.FilteredWarnings(), r.SummaryWarnings()
	count := len(filters) + len(jobs)
	if count == 0 {
		return
	}
	shown := 0
	if len(jobs) > 0 {
		visualHeading(w, toneWarning, "Sentinel signals", count)
		printParagraph(w, "  ", "Filtered activity is advisory. Summary findings follow the gate policy.")
		for _, job := range jobs {
			if shown == limit {
				break
			}
			printStyledParagraph(w, "  ", "Summary pipeline · "+summaryRuleLabel(job), "1")
			printParagraph(w, "    ", summaryRunDetail(r, job))
			shown++
		}
		printParagraph(w, "  ", "Check summary rule run history in Sentinel.")
	} else {
		visualHeading(w, toneWarning, "Filtered data · advisory", count)
	}
	for _, item := range filters {
		if shown == limit {
			break
		}
		printStyledParagraph(w, "  ", ruleSourceLabel(item), "1")
		printParagraph(w, "    ", filterObservation(item, ""))
		shown++
	}
	if shown < count {
		visualMore(w, count-shown)
	}
}

func filterObservation(slice report.RuleSourceFreshness, basis backend.FreshnessBasis) string {
	if clock := terminalFilterClock(slice.Method); clock != "" {
		basis = clock
	}
	note := ruleFreshnessNote(slice.Status, slice.FreshnessStatus, slice.AgeSeconds, slice.AgeLowerBound, slice.Detail, "matching "+freshnessEventLabel(basis))
	if basis != "" {
		return freshnessClockLabel(basis) + " · " + note
	}
	return note
}

func visualHeading(w io.Writer, code, label string, count int) {
	fmt.Fprintf(w, "\n%s", color(w, code, label))
	if count > 0 {
		fmt.Fprintf(w, "  %s", color(w, "2", fmt.Sprintf("%d", count)))
	}
	fmt.Fprintln(w)
}

func visualMore(w io.Writer, count int) {
	fmt.Fprintf(w, "  %s\n", color(w, "2", fmt.Sprintf("%d more in JSON", count)))
}

func printVisualFindingDetail(w io.Writer, severity string, evidence ...string) {
	printParagraph(w, "    ", "["+strings.ToLower(severity)+"] "+strings.Join(evidence, " · "))
}

func visualDeadEvidence(d report.DeadDetection) []string {
	parts := []string{report.DeadReasonLabel(d.Reason)}
	if d.Reason == report.ReasonDisconnected && len(d.Patterns) > 0 {
		parts = append(parts, strings.Join(d.Patterns, ", "))
	} else if len(d.Sources) > 0 {
		parts = append(parts, strings.Join(d.Sources, ", "))
	}
	return parts
}

func visualImpairmentEvidence(d report.ImpairedDetection) []string {
	var parts []string
	if len(d.MissingFields) > 0 {
		parts = append(parts, "missing "+strings.Join(d.MissingFields, ", "))
	}
	if len(d.LagSources) > 0 {
		parts = append(parts,
			fmt.Sprintf("p95 ingest delay %s (max %s) exceeds the rule's lookback margin in %s",
				humanDuration(d.P95LagSeconds), humanDuration(d.MaxLagSeconds), strings.Join(d.LagSources, ", ")))
	}
	if len(d.IncompatibleSources) > 0 {
		parts = append(parts, incompatibleSourceDetail(d.IncompatibleSources))
	}
	if len(parts) == 0 {
		for _, reason := range d.Reasons {
			parts = append(parts, report.ImpairedReasonLabel(reason))
		}
	}
	return parts
}

func unassessedChecks(r *report.Report) []string {
	var checks []string
	for _, assessment := range r.Assessments {
		if hideAssessment(r, assessment) {
			continue
		}
		checks = append(checks, strings.ReplaceAll(assessment.Name, "_", " ")+" "+string(assessment.Status))
	}
	return checks
}

func hideAssessment(r *report.Report, a report.RuntimeAssessment) bool {
	return a.Status == backend.EvidenceAssessed ||
		(a.Name == report.AssessmentCandidateParsing && a.Status == backend.EvidenceDisabled) ||
		expectedHiddenSentinelFusionResolution(r, a) || expectedPredicateFreshnessDisabled(a) ||
		expectedRequiredFieldsDisabled(a)
}

func expectedHiddenSentinelFusionResolution(r *report.Report, assessment report.RuntimeAssessment) bool {
	return assessment.Name == report.AssessmentSourceResolution &&
		assessment.Status == "incomplete" &&
		strings.EqualFold(r.Backend, "sentinel") &&
		r.Scope.Mode != "candidate" &&
		len(r.UnmappedRules) > 0 &&
		len(r.VisibleUnmappedRules()) == 0 &&
		len(r.RemoteRules) == 0
}

func expectedRequiredFieldsDisabled(assessment report.RuntimeAssessment) bool {
	if assessment.Name != report.AssessmentRequiredFields || assessment.Status != "disabled" {
		return false
	}
	return strings.Contains(strings.ToLower(assessment.Detail), "did not declare required fields")
}

func expectedPredicateFreshnessDisabled(assessment report.RuntimeAssessment) bool {
	if assessment.Name != report.AssessmentPredicateFreshness || assessment.Status != "disabled" {
		return false
	}
	detail := strings.ToLower(assessment.Detail)
	return strings.Contains(detail, "no enabled, fully resolved rule") ||
		strings.Contains(detail, "no eligible fully resolved rule")
}

func terminalFindingHeadline(r *report.Report) string {
	if r.ExitCode() == report.ExitError {
		return "Scan incomplete"
	}
	if r.Scope.Mode == "candidate" {
		switch {
		case r.Summary.DeadDetections > 0:
			return countLabel(r.Summary.DeadDetections, "candidate detection can't fire", "candidate detections can't fire")
		case r.Summary.ImpairedDetections > 0:
			return countLabel(r.Summary.ImpairedDetections, "candidate detection has reduced visibility", "candidate detections have reduced visibility")
		case r.ExitCode() == report.ExitFindings:
			return "Candidate failed the gate"
		default:
			return "Candidate passed"
		}
	}
	if gated := gatedFeedCount(r); gated > 0 {
		return countLabel(gated, "feed failed the freshness gate", "feeds failed the freshness gate")
	}
	if r.Summary.DeadDetections > 0 {
		return countLabel(r.Summary.DeadDetections, "detection can't fire", "detections can't fire")
	}
	if r.Summary.ImpairedDetections > 0 {
		return countLabel(r.Summary.ImpairedDetections, "detection has reduced visibility", "detections have reduced visibility")
	}
	if affected := r.ProducerReviewCount(); affected > 0 {
		return countLabel(affected, "feed needs review", "feeds need review")
	}
	if sources := sourceAttentionItems(r); len(sources) > 0 {
		return countLabel(len(sources), "source needs attention", "sources need attention")
	}
	if count := r.SentinelSignalCount(); count > 0 {
		return countLabel(count, "Sentinel signal needs review", "Sentinel signals need review")
	}
	return "Scan complete"
}

func countLabel(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func printUnverifiedRecoveries(w io.Writer, findings []report.Finding) {
	if len(findings) == 0 {
		return
	}
	visualHeading(w, toneWarning, "Recovery unverified", len(findings))
	for _, f := range findings {
		subject := findingSubject(f)
		if f.RuleName != "" && f.Source != "" {
			subject = terminalText(f.RuleName) + " · " + subject
		}
		if subject == "" {
			subject = terminalText(f.ID)
		}
		reason := report.FindingReasonLabel(f.Class, f.Reason)
		if f.Reason == report.ReasonMissingFields && f.Dependency != "" {
			reason += " (" + f.Dependency + ")"
		}
		printParagraph(w, "  ", subject+" · Previously reported · "+reason)
	}
	printParagraph(w, "  ", "Keep each case open until a scan confirms recovery.")
}

func printFieldChanges(w io.Writer, changes []report.FieldPresenceChange) {
	if len(changes) == 0 {
		return
	}
	visualHeading(w, toneWarning, "Field coverage · advisory", len(changes))
	for _, change := range changes {
		f := change.After
		printParagraph(w, "  ", change.Producer+" · "+f.Field+" · "+change.Source)
		note := "unverified"
		if f.Status == backend.EvidenceAssessed {
			switch f.Verdict {
			case "within_threshold":
				note = fmt.Sprintf("meets %d%% minimum", f.MinPercent)
			case "below_threshold":
				note = fmt.Sprintf("below %d%% minimum", f.MinPercent)
			case "insufficient_data":
				note = fmt.Sprintf("need at least %d samples", f.MinEvents)
			}
		}
		printParagraph(w, "    ", fmt.Sprintf("%s → %s in %s · %s", fieldSample(change.Before), fieldSample(f), report.FormatDuration(f.WindowSeconds), note))
	}
}

func fieldSample(f report.FieldPresenceHealth) string {
	if f.Status != backend.EvidenceAssessed || f.Verdict == "unknown" {
		return "unavailable"
	}
	if f.Events == 0 {
		return "no sample"
	}
	if f.Method == "indexed" {
		return fmt.Sprintf("%d/%d indexed", f.WithValue, f.Events)
	}
	return fmt.Sprintf("%d/%d with a value", f.WithValue, f.Events)
}

func printVisualDiff(w io.Writer, d *report.DiffResult) {
	if !d.HasChanges() {
		fmt.Fprintln(w, color(w, toneNeutral, "NO CHANGE"))
		return
	}

	if len(d.NewlyDead) > 0 {
		visualHeading(w, toneFailure, "NEWLY DEAD", len(d.NewlyDead))
		for _, x := range d.NewlyDead {
			fmt.Fprintf(w, "  %s\n", color(w, "1", x.Name))
			printVisualFindingDetail(w, x.Severity, visualDeadEvidence(x)...)
		}
	}
	if len(d.NewlyImpaired) > 0 {
		visualHeading(w, toneWarning, "NEWLY IMPAIRED", len(d.NewlyImpaired))
		for _, x := range d.NewlyImpaired {
			fmt.Fprintf(w, "  %s\n", color(w, "1", x.Name))
			printVisualFindingDetail(w, x.Severity, visualImpairmentEvidence(x)...)
		}
	}
	if len(d.NewlyDegraded) > 0 {
		visualHeading(w, toneWarning, "SOURCE DEGRADED", len(d.NewlyDegraded))
		for _, s := range d.NewlyDegraded {
			fmt.Fprintf(w, "  %s\n", color(w, "1", s.Name))
			fmt.Fprintf(w, "  %s\n", color(w, "2", s.Status))
		}
	}
	if len(d.NewlyUnused) > 0 {
		visualHeading(w, toneNeutral, "NEWLY UNUSED", len(d.NewlyUnused))
		for _, u := range d.NewlyUnused {
			fmt.Fprintf(w, "  %s\n", color(w, "1", u.Name))
			fmt.Fprintf(w, "  %s\n", color(w, "2", humanBytes(u.SizeBytes)))
		}
	}
	for _, finding := range d.NewFindings {
		switch finding.Class {
		case report.FindingProducerStale:
			printStyledParagraph(w, "", "FEED · "+findingSubject(finding)+" · freshness limit exceeded", toneWarning)
		case report.FindingVolumeLow, report.FindingSchemaDrift, report.FindingPartialInput, report.FindingSummaryPipeline:
			name := findingSubject(finding)
			visualHeading(w, toneWarning, strings.ToUpper(report.FindingClassLabel(finding.Class)), 1)
			fmt.Fprintf(w, "  %s\n", color(w, "1", name))
			fmt.Fprintf(w, "  %s\n", color(w, "2", report.FindingReasonLabel(finding.Class, finding.Reason)))
		}
	}
	printUnverifiedRecoveries(w, d.UnverifiedRecoveries)
	printFieldChanges(w, d.FieldPresenceChanges)
	printDiffFilteredActivity(w, d)
	if len(d.NewlyGatedFindings) > 0 {
		visualHeading(w, toneFailure, "NEWLY GATED", len(d.NewlyGatedFindings))
		for _, finding := range d.NewlyGatedFindings {
			name := findingSubject(finding)
			fmt.Fprintf(w, "  %s\n", color(w, "1", name))
			fmt.Fprintf(w, "  %s\n", color(w, "2", report.FindingReasonLabel(finding.Class, finding.Reason)+"  ·  "+report.FindingClassLabel(finding.Class)))
		}
	}

	recovered := len(d.RecoveredDead) + len(d.RecoveredImpaired) + len(d.RecoveredSources)
	if recovered > 0 {
		visualHeading(w, toneGood, "RECOVERED", recovered)
		for _, x := range d.RecoveredDead {
			fmt.Fprintf(w, "  %s\n", x.Name)
		}
		for _, x := range d.RecoveredImpaired {
			fmt.Fprintf(w, "  %s\n", x.Name)
		}
		for _, s := range d.RecoveredSources {
			fmt.Fprintf(w, "  %s\n", s.Name)
		}
	}
	for _, finding := range d.RecoveredFindings {
		switch finding.Class {
		case report.FindingProducerStale:
			fmt.Fprintf(w, "\n%s  %s\n", color(w, toneGood, "RECOVERED FEED"), findingSubject(finding))
			if proof := feedRecoveryEvidence(d, finding); proof != "" {
				printParagraph(w, "  ", proof)
			}
		case report.FindingVolumeLow, report.FindingSchemaDrift, report.FindingPartialInput, report.FindingSummaryPipeline:
			name := findingSubject(finding)
			fmt.Fprintf(w, "\n%s  %s — %s\n", color(w, toneGood, "RECOVERED"), name, report.FindingReasonLabel(finding.Class, finding.Reason))
		}
	}
	for _, finding := range d.NoLongerGated {
		name := findingSubject(finding)
		fmt.Fprintf(w, "\n%s  %s — %s\n", color(w, toneWarning, "NO LONGER GATED"), name, report.FindingReasonLabel(finding.Class, finding.Reason))
	}
	for _, n := range d.NewSources {
		fmt.Fprintf(w, "\n%s  %s\n", color(w, toneNeutral, "SOURCE ADDED"), n)
	}
	for _, n := range d.RemovedSources {
		fmt.Fprintf(w, "\n%s  %s\n", color(w, toneWarning, "SOURCE REMOVED"), n)
	}
}
