package report

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/securefile"
)

const (
	maxGitHubSummaryInputs   = 10
	maxGitHubSummaryFindings = 15
	maxGitHubCandidateRows   = 25
	maxGitHubErrorsPerStep   = 10
	maxGitHubWarningsPerStep = 10
)

// GitHubOptions configures GitHub Actions Markdown summaries, native
// annotations, and structured workflow outputs.
type GitHubOptions struct {
	// RuleSourceLocations maps logical rule IDs (matching Finding.RuleID) to
	// workspace-relative candidate file paths and verified 1-based line numbers.
	RuleSourceLocations map[string]RuleLocation
	// DiscloseCandidatePaths allows emitting workspace-relative candidate file
	// paths and line numbers even when Report.Redacted is true. Live SIEM names
	// in the report remain redacted.
	DiscloseCandidatePaths bool
	// ReportPath, SARIFPath, and HTMLPath are recorded in structured outputs
	// when the corresponding artifacts were written.
	ReportPath string
	SARIFPath  string
	HTMLPath   string
}

// GitHubSummaryMarkdown renders a safe, GFM-escaped Markdown summary suitable
// for $GITHUB_STEP_SUMMARY. All assessment interpretation (outcome, gating,
// blast-radius ranking, and feed state) is computed directly from the report.
func (r *Report) GitHubSummaryMarkdown(opts GitHubOptions) string {
	if r == nil {
		return "### ! deadair · Detection coverage\n\n**Incomplete** · No report was produced.\n"
	}
	var b strings.Builder
	outcome := r.Outcome()
	icon, label := outcomeDisplay(outcome)
	fmt.Fprintf(&b, "### %s deadair · Detection coverage\n\n", icon)

	if r.Scope.Mode == "candidate" {
		r.writeCandidateGitHubSummary(&b, label, opts)
	} else {
		r.writeInstalledGitHubSummary(&b, label)
	}
	return b.String()
}

// WriteGitHubSummary writes the rendered Markdown summary to path. When path
// matches $GITHUB_STEP_SUMMARY it appends safely to preserve prior step
// summaries; otherwise it writes atomically with 0600 permissions.
func (r *Report) WriteGitHubSummary(path string, opts GitHubOptions) error {
	content := []byte(r.GitHubSummaryMarkdown(opts))
	if envPath := os.Getenv("GITHUB_STEP_SUMMARY"); envPath != "" && filepath.Clean(path) == filepath.Clean(envPath) {
		return appendFile(path, content)
	}
	return securefile.Write(path, content)
}

// GitHubAnnotations returns GitHub Actions workflow annotation lines
// (::error / ::warning) with strict workflow-command escaping. Exact line
// numbers are included only when verified; findings without a verified line
// emit file-level or job-level annotations and never guess line 1.
func (r *Report) GitHubAnnotations(opts GitHubOptions) []string {
	if r == nil {
		return nil
	}
	allowPaths := !r.Redacted || opts.DiscloseCandidatePaths
	var errorsOut, warningsOut []string
	var overflowErrors, overflowWarnings int

	addError := func(line string) {
		if len(errorsOut) < maxGitHubErrorsPerStep {
			errorsOut = append(errorsOut, line)
		} else {
			overflowErrors++
		}
	}
	addWarning := func(line string) {
		if len(warningsOut) < maxGitHubWarningsPerStep {
			warningsOut = append(warningsOut, line)
		} else {
			overflowWarnings++
		}
	}

	// Emit candidate unverified rules first when incomplete evidence blocks.
	if r.Scope.Mode == "candidate" {
		for _, rule := range r.VisibleUnmappedRules() {
			id := firstNonEmptyString(rule.RuleID, rule.ID)
			path, line := candidateAnnotationLocation(id, Finding{Class: "unverified", RuleID: id}, allowPaths, opts)
			title := "deadair · Unverified"
			msg := formatUnverifiedMessage(rule, r.Redacted)
			addError(formatWorkflowAnnotation("error", path, line, title, msg))
		}
		for _, rule := range r.RemoteRules {
			id := firstNonEmptyString(rule.RuleID, rule.ID)
			path, line := candidateAnnotationLocation(id, Finding{Class: "unverified", RuleID: id}, allowPaths, opts)
			title := "deadair · Unverified"
			msg := formatRemoteMessage(rule, r.Redacted)
			addError(formatWorkflowAnnotation("error", path, line, title, msg))
		}
	}

	// Sort findings so gated blockers precede advisories and higher severities come first.
	ordered := append([]Finding(nil), r.Findings...)
	slices.SortStableFunc(ordered, func(a, b Finding) int {
		ag, bg := r.FindingGates(a), r.FindingGates(b)
		if ag != bg {
			if ag {
				return -1
			}
			return 1
		}
		if ar, br := rankedSeverityRank(a.Severity), rankedSeverityRank(b.Severity); ar != br {
			if ar > br {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	for _, f := range ordered {
		if f.Suppressed || (f.Accepted != nil && f.Accepted.Status == "active") {
			continue
		}
		gates := r.FindingGates(f)
		if !gates && f.Class != FindingImpaired && f.Class != FindingProducerStale && f.Class != FindingPartialInput {
			continue
		}
		path, line := candidateAnnotationLocation(f.RuleID, f, allowPaths, opts)
		title := "deadair · " + FindingClassLabel(f.Class)
		if f.Reason != "" {
			title = "deadair · " + FindingReasonLabel(f.Class, f.Reason)
		}
		msg := r.findingSummaryText(f)
		if gates {
			addError(formatWorkflowAnnotation("error", path, line, title, msg))
		} else {
			addWarning(formatWorkflowAnnotation("warning", path, line, title, msg))
		}
	}

	out := make([]string, 0, len(errorsOut)+len(warningsOut)+2)
	out = append(out, errorsOut...)
	if overflowErrors > 0 {
		out = append(out, formatWorkflowAnnotation("notice", "", 0, "deadair",
			fmt.Sprintf("%d additional blocking finding(s) omitted from annotations; see the job summary or JSON report.", overflowErrors)))
	}
	out = append(out, warningsOut...)
	if overflowWarnings > 0 {
		out = append(out, formatWorkflowAnnotation("notice", "", 0, "deadair",
			fmt.Sprintf("%d additional advisory finding(s) omitted from annotations; see the job summary or JSON report.", overflowWarnings)))
	}
	return out
}

// GitHubOutputEntry is one deterministic key-value pair for $GITHUB_OUTPUT.
type GitHubOutputEntry struct {
	Key   string
	Value string
}

// GitHubOutputs returns the structured CI metadata derived authoritatively from
// the report so Actions never re-implement evidence interpretation.
func (r *Report) GitHubOutputs(opts GitHubOptions) []GitHubOutputEntry {
	entries := []GitHubOutputEntry{
		{Key: "outcome", Value: r.Outcome()},
		{Key: "exit-code", Value: strconv.Itoa(r.ExitCode())},
		{Key: "dead-count", Value: strconv.Itoa(r.Summary.DeadDetections)},
		{Key: "impaired-count", Value: strconv.Itoa(r.Summary.ImpairedDetections)},
		{Key: "gated-findings", Value: strconv.Itoa(r.EffectiveGatedFindings())},
	}
	if opts.ReportPath != "" {
		entries = append(entries, GitHubOutputEntry{Key: "report-path", Value: opts.ReportPath})
	}
	if opts.SARIFPath != "" {
		entries = append(entries, GitHubOutputEntry{Key: "sarif-path", Value: opts.SARIFPath})
	}
	if opts.HTMLPath != "" {
		entries = append(entries, GitHubOutputEntry{Key: "html-path", Value: opts.HTMLPath})
	}
	return entries
}

// WriteGitHubOutputs formats and writes structured outputs in GitHub Actions
// GITHUB_OUTPUT format using randomized delimiters for multiline values.
func (r *Report) WriteGitHubOutputs(path string, opts GitHubOptions) error {
	var b strings.Builder
	for _, entry := range r.GitHubOutputs(opts) {
		if strings.ContainsAny(entry.Value, "\r\n") {
			delim := randomDelimiter()
			fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", entry.Key, delim, entry.Value, delim)
		} else {
			fmt.Fprintf(&b, "%s=%s\n", entry.Key, entry.Value)
		}
	}
	content := []byte(b.String())
	if envPath := os.Getenv("GITHUB_OUTPUT"); envPath != "" && filepath.Clean(path) == filepath.Clean(envPath) {
		return appendFile(path, content)
	}
	return securefile.Write(path, content)
}

func (r *Report) writeCandidateGitHubSummary(b *strings.Builder, label string, opts GitHubOptions) {
	allowPaths := !r.Redacted || opts.DiscloseCandidatePaths
	unmapped := r.VisibleUnmappedRules()
	blockedRules := make(map[string]bool)
	advisoryRules := make(map[string]bool)
	unverifiedRules := make(map[string]bool)
	for _, rule := range unmapped {
		unverifiedRules[firstNonEmptyString(rule.RuleID, rule.ID, rule.Name)] = true
	}
	for _, rule := range r.RemoteRules {
		unverifiedRules[firstNonEmptyString(rule.RuleID, rule.ID, rule.Name)] = true
	}
	for _, f := range r.Findings {
		if f.RuleID == "" || f.Suppressed || (f.Accepted != nil && f.Accepted.Status == "active") {
			continue
		}
		if r.FindingGates(f) {
			blockedRules[f.RuleID] = true
		} else {
			advisoryRules[f.RuleID] = true
		}
	}

	incompleteAssessments := r.incompleteCandidateAssessments()
	checked := r.Summary.EnabledRules
	if checked == 0 {
		checked = len(r.Scope.CandidateRuleIDs)
	}
	unverifiedCount := len(unverifiedRules)
	blockedCount := len(blockedRules)
	passedCount := 0
	if len(incompleteAssessments) == 0 {
		passedCount = checked - blockedCount - unverifiedCount
		if passedCount < 0 {
			passedCount = 0
		}
	}

	parts := []string{
		fmt.Sprintf("**%s**", label),
		pluralize(checked, "rule checked", "rules checked"),
	}
	if len(incompleteAssessments) == 0 {
		parts = append(parts, fmt.Sprintf("%d passed", passedCount))
	}
	if blockedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d blocked", blockedCount))
	}
	if unverifiedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d unverified", unverifiedCount))
	}
	if len(advisoryRules) > 0 {
		advisoryOnly := 0
		for id := range advisoryRules {
			if !blockedRules[id] && !unverifiedRules[id] {
				advisoryOnly++
			}
		}
		if advisoryOnly > 0 {
			parts = append(parts, fmt.Sprintf("%d advisory", advisoryOnly))
		}
	}
	fmt.Fprintf(b, "%s\n\n", strings.Join(parts, " · "))

	if r.Redacted {
		if opts.DiscloseCandidatePaths {
			fmt.Fprint(b, "_Evidence names are redacted. Repository-relative candidate paths are disclosed._\n\n")
		} else {
			fmt.Fprint(b, "_Evidence names and repository paths are redacted._\n\n")
		}
	}

	type candidateRow struct {
		priority int
		status   string
		target   string
		finding  string
		evidence string
	}
	var rows []candidateRow

	deadByRule := make(map[string]DeadDetection, len(r.DeadDetections))
	for _, d := range r.DeadDetections {
		deadByRule[logicalDetectionRuleID(d.ID, d.RuleID)] = d
	}

	for _, f := range r.Findings {
		status := r.findingGateLabel(f)
		prio := 2
		switch status {
		case "BLOCKED":
			prio = 0
		case "ADVISORY":
			prio = 2
		default:
			prio = 3
		}
		target := formatCandidateTarget(f.RuleID, f.RuleName, f, allowPaths, opts, r.Redacted)
		findingText := FindingClassLabel(f.Class)
		if f.Reason != "" {
			findingText = FindingReasonLabel(f.Class, f.Reason)
		}
		evidence := r.candidateFindingEvidence(f, deadByRule)
		rows = append(rows, candidateRow{
			priority: prio,
			status:   status,
			target:   target,
			finding:  escapeGFM(findingText),
			evidence: evidence,
		})
	}
	for _, rule := range unmapped {
		id := firstNonEmptyString(rule.RuleID, rule.ID)
		target := formatCandidateTarget(id, rule.Name, Finding{RuleID: id}, allowPaths, opts, r.Redacted)
		rows = append(rows, candidateRow{
			priority: 1,
			status:   "UNVERIFIED",
			target:   target,
			finding:  "Unverified input",
			evidence: escapeGFM(formatUnverifiedMessage(rule, r.Redacted)),
		})
	}
	for _, rule := range r.RemoteRules {
		id := firstNonEmptyString(rule.RuleID, rule.ID)
		target := formatCandidateTarget(id, rule.Name, Finding{RuleID: id}, allowPaths, opts, r.Redacted)
		rows = append(rows, candidateRow{
			priority: 1,
			status:   "UNVERIFIED",
			target:   target,
			finding:  "Remote dependency",
			evidence: escapeGFM(formatRemoteMessage(rule, r.Redacted)),
		})
	}

	slices.SortStableFunc(rows, func(a, b candidateRow) int {
		if a.priority != b.priority {
			if a.priority < b.priority {
				return -1
			}
			return 1
		}
		return strings.Compare(a.target, b.target)
	})

	if len(rows) > 0 {
		fmt.Fprintln(b, "| Status | Rule | Finding | Evidence |")
		fmt.Fprintln(b, "|---|---|---|---|")
		limit := min(len(rows), maxGitHubCandidateRows)
		for _, row := range rows[:limit] {
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", row.status, row.target, row.finding, row.evidence)
		}
		if len(rows) > limit {
			fmt.Fprintf(b, "\n_…and %d more item(s) in the JSON report._\n", len(rows)-limit)
		}
		fmt.Fprintln(b)
	}

	if len(incompleteAssessments) > 0 {
		fmt.Fprint(b, "#### Incomplete evidence\n\n")
		for _, a := range incompleteAssessments {
			detail := escapeGFM(a.Detail)
			if detail == "" || r.Redacted {
				detail = "required evidence could not be established; check backend read permissions"
			}
			fmt.Fprintf(b, "- **%s** (%s): %s\n", escapeGFM(assessmentLabel(a.Name)), escapeGFM(string(a.Status)), detail)
		}
		fmt.Fprintln(b)
	}
}

func (r *Report) writeInstalledGitHubSummary(b *strings.Builder, label string) {
	s := r.Summary
	gatedCount := r.EffectiveGatedFindings()
	parts := []string{
		fmt.Sprintf("**%s**", label),
		fmt.Sprintf("%d enabled", s.EnabledRules),
	}
	if s.DeadDetections > 0 {
		parts = append(parts, fmt.Sprintf("%d cannot fire", s.DeadDetections))
	}
	if s.ImpairedDetections > 0 {
		parts = append(parts, fmt.Sprintf("%d impaired", s.ImpairedDetections))
	}
	if gatedCount > 0 {
		parts = append(parts, pluralize(gatedCount, "gated finding", "gated findings"))
	} else if s.DeadDetections == 0 && s.ImpairedDetections == 0 {
		parts = append(parts, pluralize(s.Sources, "source", "sources"))
	}
	fmt.Fprintf(b, "%s\n\n", strings.Join(parts, " · "))

	if r.Redacted {
		fmt.Fprint(b, "_Evidence names are redacted._\n\n")
	}

	rows, other := r.RankedOverviewInputs()
	if len(rows) > 0 {
		fmt.Fprint(b, "#### Where to start\n\n")
		fmt.Fprintln(b, "| Affected | Source or selector | Evidence | Top severity |")
		fmt.Fprintln(b, "|---:|---|---|---|")
		limit := min(len(rows), maxGitHubSummaryInputs)
		for _, row := range rows[:limit] {
			sev := row.Severity
			if sev == "" {
				sev = "unknown"
			}
			fmt.Fprintf(b, "| %d | %s | %s | %s |\n",
				row.Dead,
				codeSpanGFM(row.Input),
				escapeGFM(rankedSourceEvidence(row.Source)),
				escapeGFM(sev),
			)
		}
		if len(rows) > limit {
			extraRules := 0
			for _, row := range rows[limit:] {
				extraRules += row.Dead
			}
			fmt.Fprintf(b, "\n_…and %s covering %s._\n",
				pluralize(len(rows)-limit, "more input", "more inputs"),
				pluralize(extraRules, "rule", "rules"))
		}
		if other > 0 {
			fmt.Fprintf(b, "\n_%s outside single-input groups._\n",
				pluralize(other, "Additional rule", "Additional rules"))
		}
		fmt.Fprintln(b)
	} else if len(r.Findings) > 0 {
		ordered := append([]Finding(nil), r.Findings...)
		slices.SortStableFunc(ordered, func(a, b Finding) int {
			ag, bg := r.FindingGates(a), r.FindingGates(b)
			if ag != bg {
				if ag {
					return -1
				}
				return 1
			}
			return strings.Compare(a.ID, b.ID)
		})
		fmt.Fprint(b, "#### Findings\n\n")
		fmt.Fprintln(b, "| Status | Subject | Finding | Gate |")
		fmt.Fprintln(b, "|---|---|---|---|")
		limit := min(len(ordered), maxGitHubSummaryFindings)
		for _, f := range ordered[:limit] {
			subject := firstNonEmptyString(f.RuleName, f.RuleID, f.Source, "-")
			detail := FindingClassLabel(f.Class)
			if f.Reason != "" {
				detail = FindingReasonLabel(f.Class, f.Reason)
			}
			if f.Dependency != "" {
				detail += " (" + f.Dependency + ")"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
				r.findingGateLabel(f),
				codeSpanGFM(subject),
				escapeGFM(detail),
				strings.ToLower(r.findingGateLabel(f)),
			)
		}
		if len(ordered) > limit {
			fmt.Fprintf(b, "\n_…and %d more finding(s) in the JSON report._\n", len(ordered)-limit)
		}
		fmt.Fprintln(b)
	}

	var reviewFeeds []ProducerInvestigation
	for _, p := range r.ProducerInvestigations() {
		if p.NeedsReview() {
			reviewFeeds = append(reviewFeeds, p)
		}
	}
	if len(reviewFeeds) > 0 {
		fmt.Fprint(b, "#### Expected feeds\n\n")
		fmt.Fprintln(b, "| Feed | Source | Status | Evidence |")
		fmt.Fprintln(b, "|---|---|---|---|")
		for _, p := range reviewFeeds {
			status, evidence := producerSummaryRow(p)
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
				codeSpanGFM(p.ID),
				codeSpanGFM(p.Source),
				escapeGFM(status),
				escapeGFM(evidence),
			)
		}
		fmt.Fprintln(b)
	}

	var notes []string
	if s.ImpairedDetections > 0 && len(rows) > 0 {
		notes = append(notes, fmt.Sprintf("%s have reduced visibility (ingest lag, missing fields, or incompatible source plans)",
			pluralize(s.ImpairedDetections, "rule", "rules")))
	}
	if s.PartialInputs > 0 {
		notes = append(notes, fmt.Sprintf("%s missing while combined rule inputs still resolve",
			pluralize(s.PartialInputs, "selector", "selectors")))
	}
	if unmapped := len(r.VisibleUnmappedRules()); unmapped > 0 {
		notes = append(notes, fmt.Sprintf("%s could not be assessed", pluralize(unmapped, "rule", "rules")))
	}
	if remote := len(r.RemoteRules); remote > 0 {
		notes = append(notes, fmt.Sprintf("%s reference remote dependencies", pluralize(remote, "rule", "rules")))
	}
	if s.UnusedTelemetryAssessment != UnusedAssessmentUnavailable &&
		s.UnusedTelemetryAssessment != UnusedAssessmentNotApplicable &&
		s.UnusedSources > 0 {
		notes = append(notes, fmt.Sprintf("%s with no enabled rule reading them", pluralize(s.UnusedSources, "unused source", "unused sources")))
	}
	if len(notes) > 0 {
		fmt.Fprint(b, "#### Coverage notes\n\n")
		for _, note := range notes {
			fmt.Fprintf(b, "- %s\n", escapeGFM(note))
		}
		fmt.Fprintln(b)
	}
}

func (r *Report) findingGateLabel(f Finding) string {
	switch {
	case f.Suppressed:
		return "SUPPRESSED"
	case f.Accepted != nil && f.Accepted.Status == "active":
		return "ACCEPTED"
	case r.FindingGates(f):
		return "BLOCKED"
	default:
		return "ADVISORY"
	}
}

func (r *Report) candidateFindingEvidence(f Finding, deadByRule map[string]DeadDetection) string {
	switch f.Class {
	case FindingDead:
		d, ok := deadByRule[f.RuleID]
		if f.Reason == ReasonDisconnected {
			if ok && len(d.Patterns) > 0 {
				return "Expected " + codeSpanGFM(strings.Join(d.Patterns, ", ")) + " · Observed no matching source"
			}
			return "No matching index, data stream, or table"
		}
		if f.Reason == ReasonStarved {
			if ok && len(d.Sources) > 0 {
				return "Matched " + codeSpanGFM(strings.Join(d.Sources, ", ")) + " (stale or empty)"
			}
			return "All matched sources are stale or empty"
		}
		if f.Reason == ReasonSourcePlanIncompatible {
			if ok && len(d.Sources) > 0 {
				return "Incompatible source plan on " + codeSpanGFM(strings.Join(d.Sources, ", "))
			}
			return "Source plan is incompatible with this rule type"
		}
	case FindingImpaired:
		switch f.Reason {
		case ReasonMissingFields:
			if f.Dependency != "" && f.Source != "" {
				return "Missing field " + codeSpanGFM(f.Dependency) + " on " + codeSpanGFM(f.Source)
			}
			if f.Dependency != "" {
				return "Missing field " + codeSpanGFM(f.Dependency)
			}
		case ReasonLagBlindWindow:
			if f.Source != "" {
				return "Ingest lag exceeds lookback overlap on " + codeSpanGFM(f.Source)
			}
			return "Ingest lag exceeds lookback overlap"
		case ReasonSourcePlanIncompatible:
			if f.Source != "" {
				return "Incompatible source plan on " + codeSpanGFM(f.Source)
			}
		}
	case FindingPartialInput:
		if f.Dependency != "" {
			return "Selector " + codeSpanGFM(f.Dependency) + " matched no sources"
		}
	}
	return escapeGFM(r.findingSummaryText(f))
}

func (r *Report) findingSummaryText(f Finding) string {
	var parts []string
	if f.RuleName != "" {
		parts = append(parts, f.RuleName+":")
	} else if f.RuleID != "" {
		parts = append(parts, f.RuleID+":")
	} else if f.Source != "" {
		parts = append(parts, f.Source+":")
	}
	detail := FindingClassLabel(f.Class)
	if f.Reason != "" {
		detail += " (" + FindingReasonLabel(f.Class, f.Reason) + ")"
	}
	parts = append(parts, detail)
	if f.Source != "" && f.Source != f.RuleName && f.Source != f.RuleID {
		parts = append(parts, "on "+f.Source)
	}
	if f.Dependency != "" {
		parts = append(parts, "["+f.Dependency+"]")
	}
	return strings.Join(parts, " ")
}

func (r *Report) incompleteCandidateAssessments() []RuntimeAssessment {
	resolvedSource := false
	for _, resolution := range r.InputResolutions {
		if !resolution.Diagnostic && resolution.Status == backend.ResolutionResolved && len(resolution.ResolvedSources) > 0 {
			resolvedSource = true
			break
		}
	}
	var out []RuntimeAssessment
	for _, a := range r.Assessments {
		switch a.Name {
		case AssessmentSourceResolution:
			if a.Status != backend.EvidenceAssessed {
				out = append(out, a)
			}
		case AssessmentSourceFreshness:
			if resolvedSource && (a.Status == backend.EvidenceIncomplete || a.Status == backend.EvidenceUnavailable) {
				out = append(out, a)
			}
		case AssessmentRequiredFields, AssessmentIngestLag:
			if a.Status == backend.EvidenceIncomplete {
				out = append(out, a)
			}
		}
	}
	return out
}

func formatCandidateTarget(ruleID, ruleName string, f Finding, allowPaths bool, opts GitHubOptions, redacted bool) string {
	if allowPaths && ruleID != "" {
		if loc, ok := opts.RuleSourceLocations[ruleID]; ok {
			if p := normalizeLocalPath(loc.Path); p != "" {
				ref := p
				if line := loc.LineForFinding(f); line > 0 {
					ref = fmt.Sprintf("%s:%d", p, line)
				}
				if !redacted && ruleName != "" && ruleName != p {
					return codeSpanGFM(ref) + " · " + escapeGFM(ruleName)
				}
				return codeSpanGFM(ref)
			}
		}
	}
	return codeSpanGFM(firstNonEmptyString(ruleName, ruleID, "-"))
}

func candidateAnnotationLocation(ruleID string, f Finding, allowPaths bool, opts GitHubOptions) (string, int) {
	if !allowPaths || ruleID == "" {
		return "", 0
	}
	loc, ok := opts.RuleSourceLocations[ruleID]
	if !ok {
		return "", 0
	}
	path := normalizeLocalPath(loc.Path)
	if path == "" {
		return "", 0
	}
	return path, loc.LineForFinding(f)
}

func normalizeLocalPath(p string) string {
	if !filepath.IsLocal(p) || strings.HasPrefix(p, "\\") || strings.Contains(p, "://") ||
		(len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\')) {
		return ""
	}
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if cleaned == "." || cleaned == "" {
		return ""
	}
	return cleaned
}

func formatWorkflowAnnotation(level, file string, line int, title, message string) string {
	var props []string
	if file != "" {
		props = append(props, "file="+escapeWorkflowProperty(file))
		if line > 0 {
			props = append(props, fmt.Sprintf("line=%d", line))
		}
	}
	if title != "" {
		props = append(props, "title="+escapeWorkflowProperty(title))
	}
	header := "::" + level
	if len(props) > 0 {
		header += " " + strings.Join(props, ",")
	}
	return header + "::" + escapeWorkflowMessage(message)
}

func formatUnverifiedMessage(rule RuleRef, redacted bool) string {
	if !redacted && rule.Detail != "" {
		return rule.Detail
	}
	if rule.AssessmentStatus != "" {
		return fmt.Sprintf("Input assessment %s; check rule syntax or backend read permissions.", rule.AssessmentStatus)
	}
	return "Required telemetry evidence could not be established; check backend read permissions."
}

func formatRemoteMessage(rule RuleRef, redacted bool) string {
	if !redacted && rule.Detail != "" {
		return rule.Detail
	}
	return "Remote dependency is unassessed; configure explicit remote workspace mappings if applicable."
}

func rankedSourceEvidence(s *SourceImpact) string {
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
	if o.AgeSeconds > 0 {
		prefix := "Stale · "
		if o.AgeLowerBound {
			prefix = "Stale · ≥"
		}
		return prefix + formatShortDuration(o.AgeSeconds)
	}
	return "Stale"
}

func producerSummaryRow(p ProducerInvestigation) (string, string) {
	status := "Advisory"
	switch {
	case p.Finding != nil && p.Finding.Gates:
		status = "Blocked"
	case p.Recovery != nil && !p.optionalCheckNeedsReview() && observationCurrent(p.Observation):
		status = "Recovered"
	case p.Observation.ExpectedDowntime:
		status = "Maintenance"
	}
	var parts []string
	if !observationCurrent(p.Observation) {
		switch {
		case p.Observation.Status != backend.EvidenceAssessed:
			parts = append(parts, "Freshness unknown")
		case p.Observation.FreshnessStatus == "empty" || p.Observation.AgeLowerBound:
			if p.MaxStaleSeconds > 0 {
				parts = append(parts, fmt.Sprintf("Silent · none in %s", formatShortDuration(p.MaxStaleSeconds)))
			} else {
				parts = append(parts, "Silent")
			}
		case p.Observation.AgeSeconds > 0:
			parts = append(parts, fmt.Sprintf("Delayed · %s old", formatShortDuration(p.Observation.AgeSeconds)))
		default:
			parts = append(parts, "Stale")
		}
	}
	if fp := p.FieldPresence; fp != nil && (fp.Status != backend.EvidenceAssessed || fp.Verdict != "within_threshold") {
		if fp.Status == backend.EvidenceAssessed && fp.Verdict == "below_threshold" {
			parts = append(parts, fmt.Sprintf("Field loss · %s %d/%d", fp.Field, fp.WithValue, fp.Events))
		} else {
			parts = append(parts, fmt.Sprintf("Field check · %s (%s)", fp.Field, fp.Verdict))
		}
	}
	if len(parts) == 0 && p.Recovery != nil {
		parts = append(parts, "Recovered")
	}
	if len(parts) == 0 {
		parts = append(parts, "Review recommended")
	}
	return status, strings.Join(parts, " · ")
}

func outcomeDisplay(outcome string) (icon, label string) {
	switch outcome {
	case OutcomePassed:
		return "✓", "Passed"
	case OutcomeBlocked:
		return "✗", "Blocked"
	default:
		return "!", "Incomplete"
	}
}

func assessmentLabel(name string) string {
	switch name {
	case AssessmentSourceResolution:
		return "Input resolution"
	case AssessmentSourceFreshness:
		return "Source freshness"
	case AssessmentRequiredFields:
		return "Required fields"
	case AssessmentIngestLag:
		return "Ingest lag"
	default:
		return name
	}
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func formatShortDuration(seconds float64) string {
	if seconds < 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return "0s"
	}
	total := int64(math.Round(seconds))
	if total < 60 {
		return fmt.Sprintf("%ds", total)
	}
	if total < 3600 {
		m, s := total/60, total%60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	if total < 86400 {
		h, m := total/3600, (total%3600)/60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	}
	d, h := total/86400, (total%86400)/3600
	if h == 0 {
		return fmt.Sprintf("%dd", d)
	}
	return fmt.Sprintf("%dd%dh", d, h)
}

// escapeGFM neutralizes Markdown, GFM table, and HTML syntax so untrusted
// rule/source strings can never break tables or inject links/HTML.
func escapeGFM(s string) string {
	cleaned := collapseControls(s)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\\', '|', '[', ']', '`', '*', '_', '~':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// codeSpanGFM formats s inside a safe GFM code span that cannot break out of
// backticks or Markdown table pipes.
func codeSpanGFM(s string) string {
	cleaned := collapseControls(s)
	if cleaned == "" {
		return "`-`"
	}
	if strings.Contains(cleaned, `\|`) {
		return escapeGFM(cleaned)
	}
	// GFM parses unescaped '|' inside table code spans as column separators.
	cleaned = strings.ReplaceAll(cleaned, "|", `\|`)
	maxRun, curRun := 0, 0
	for _, r := range cleaned {
		if r == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(cleaned, "`") || strings.HasSuffix(cleaned, "`") ||
		strings.HasPrefix(cleaned, " ") || strings.HasSuffix(cleaned, " ") {
		return fence + " " + cleaned + " " + fence
	}
	return fence + cleaned + fence
}

func collapseControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\t' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = (r == ' ')
	}
	return strings.TrimSpace(b.String())
}

func escapeWorkflowProperty(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '%':
			b.WriteString("%25")
		case r == '\r':
			b.WriteString("%0D")
		case r == '\n':
			b.WriteString("%0A")
		case r == ':':
			b.WriteString("%3A")
		case r == ',':
			b.WriteString("%2C")
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeWorkflowMessage(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '%':
			b.WriteString("%25")
		case r == '\r':
			b.WriteString("%0D")
		case r == '\n':
			b.WriteString("%0A")
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func randomDelimiter() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return "DEADAIR_EOF_" + hex.EncodeToString(buf[:])
}

func appendFile(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(content)
	return err
}
