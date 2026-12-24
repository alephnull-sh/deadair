package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

type terminalIssue struct {
	label, detail, check, tone string
}

// In the overview feeds get their own measurements. A comparison already
// shows new failures in the changes, but still needs to name persistent ones.
func activeBlockers(r *report.Report, diff *report.DiffResult) (shown []*report.Finding, more int) {
	if r.ExitCode() != report.ExitFindings || (diff == nil && r.Policy == nil && r.Scope.Mode != "candidate") {
		return nil, 0
	}
	var changed map[string]bool
	if diff != nil && diff.Regressions() > 0 {
		changed = make(map[string]bool)
		for _, group := range [][]report.Finding{diff.NewFindings, diff.NewlyGatedFindings} {
			for _, f := range group {
				changed[f.ID] = true
			}
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		if !r.NewFindingFailsGate(*f) || (diff == nil && f.Class == report.FindingProducerStale) || changed[f.ID] {
			continue
		}
		if len(shown) < 3 {
			shown = append(shown, f)
		} else {
			more++
		}
	}
	return shown, more
}

func printBlockers(v terminalView, r *report.Report, blockers []*report.Finding, more int) {
	for _, f := range blockers {
		detail, _ := blockingIssue(*f)
		if f.Class == report.FindingProducerStale {
			if p := diffProducer(r, *f); p != nil {
				detail = feedAge(p.ID, &p.Observation, p.MaxStaleSeconds)
			}
		}
		if f.Class == report.FindingSummaryPipeline && f.Dependency != "" {
			for _, job := range r.SummaryRuleRuns {
				if job.ID == f.Dependency {
					detail, _ = terminalSummaryJob([]report.SummaryRuleRun{job})
					break
				}
			}
		}
		v.item("Blocked by", detail, toneFailure)
	}
	if more > 0 {
		v.line("More", countLabel(more, "other blocker", "other blockers")+" in the full report")
	}
}

func feedAge(id string, o *report.SourceObservation, limit float64) string {
	return id + " · " + strings.ToLower(clockColumn(o.Clock())) + " " + withLimit(clockReading(o), limit)
}

func blockerAction(r *report.Report, f report.Finding, path, instance string) (next, cmd string) {
	_, next = blockingIssue(f)
	if f.Class == report.FindingSummaryPipeline {
		return next, inspectCommand(path, instance, "--all", "")
	}
	if f.Class == report.FindingProducerStale {
		for _, p := range r.ProducerInvestigations() {
			if p.ID == f.Dependency && p.Source == f.Source {
				return p.Check, inspectCommand(path, instance, "--producer", p.ID)
			}
		}
	} else if rule := firstNonEmpty(f.RuleID, f.RuleName); rule != "" {
		return next, inspectCommand(path, instance, "--rule", rule)
	}
	for _, source := range r.SourceImpacts {
		if source.Source == f.Source && f.Source != "" {
			return next, inspectCommand(path, instance, "--source", f.Source)
		}
	}
	return next, ""
}

// Collect before rendering so a primary finding and its next step stay together.
func terminalIssues(r *report.Report, feeds []report.ProducerInvestigation, blockers []*report.Finding) (issues []terminalIssue) {
	const limit = 5
	var more int
	// A rule or source can fail several checks. Remove only the subjects
	// already shown as blockers, never subtract the number of findings.
	shown := func(class, key string) bool {
		return key != "" && slices.ContainsFunc(blockers, func(f *report.Finding) bool {
			if f.Class != class {
				return false
			}
			switch class {
			case report.FindingDead:
				return key == firstNonEmpty(f.RuleID, f.RuleName)
			case report.FindingSummaryPipeline:
				return key == f.Dependency
			default:
				return key == f.Source
			}
		})
	}
	add := func(label, detail, check string, count int) {
		if count == 0 {
			return
		}

		if len(issues) == limit {
			more += count
			return
		}
		tone := toneWarning
		if label == "Can't fire" {
			tone = toneFailure
		}
		issues = append(issues, terminalIssue{label: label, detail: detail, check: check, tone: tone})
	}

	incomplete := r.ExitCode() == report.ExitError
	if incomplete {
		addCoverage(r, add)
	}

	var firstDead *report.DeadDetection
	var deadCount int
	for i := range r.DeadDetections {
		d := &r.DeadDetections[i]
		if !shown(report.FindingDead, firstNonEmpty(d.RuleID, d.Name)) {
			if firstDead == nil {
				firstDead = d
			}
			deadCount++
		}
	}
	if d := firstDead; d != nil {
		detail := firstIssueDetail(deadCount, "rules can't fire",
			d.Name+" · "+report.DeadReasonLabel(d.Reason))
		check := "Verify the rule's input selectors and source availability."
		if d.Reason == report.ReasonStarved {
			check = "Check the sender and collector for recent delivery errors."
		}
		add("Can't fire", detail, check, deadCount)
	}

	jobs := slices.DeleteFunc(r.SummaryWarnings(), func(job report.SummaryRuleRun) bool {
		return shown(report.FindingSummaryPipeline, job.ID)
	})
	jobDetail, confirmedJob := terminalSummaryJob(jobs)
	const jobCheck = "Check the summary rule's run history."
	if confirmedJob {
		add("Summary", jobDetail, jobCheck, len(jobs))
	}

	sources := sourceAttentionExcept(r, shown)
	if len(sources) > 0 {
		s := sources[0]
		detail := firstIssueDetail(len(sources), "sources need attention",
			s.name+" · "+strings.Join(s.reasons, ", "))
		check := "Check the source's recent delivery, volume and field mapping."
		for _, impact := range r.SourceImpacts {
			if impact.Source == s.name && impact.FirstCheck != "" {
				check = impact.FirstCheck
				break
			}
		}
		add("Sources", detail, check, len(sources))
	}

	var otherRules int
	var otherDetail string
	for _, d := range r.ImpairedDetections {
		for _, reason := range d.Reasons {
			if slices.ContainsFunc(blockers, func(f *report.Finding) bool {
				return f.Class == report.FindingImpaired && f.Reason == reason &&
					firstNonEmpty(f.RuleID, f.RuleName) == firstNonEmpty(d.RuleID, d.Name)
			}) {
				continue
			}
			if reason == report.ReasonLagBlindWindow || (reason == report.ReasonSelectorEmpty && len(r.PartialInputCoverage) > 0) {
				continue
			}
			otherRules++
			if otherDetail == "" {
				otherDetail = d.Name + " · " + report.ImpairedReasonLabel(reason)
				if reason == report.ReasonMissingFields && len(d.MissingFields) > 0 {
					otherDetail = d.Name + " · missing " + d.MissingFields[0]
					if extra := len(d.MissingFields) - 1; extra > 0 {
						otherDetail += fmt.Sprintf(" (+%d more)", extra)
					}
				}
			}
			break
		}
	}
	add("Visibility", firstIssueDetail(otherRules, "rules have reduced visibility", otherDetail),
		"Check the rule inputs and required fields.", otherRules)
	if lag := terminalLagIssue(r); lag.count > 0 {
		add("Ingest delay", lag.summary, lagCheck, lag.count)
	}

	if !incomplete {
		addCoverage(r, add)
	}

	if !confirmedJob {
		add("Summary", jobDetail, jobCheck, len(jobs))
	}

	for _, filter := range r.FilteredWarnings() {
		if terminalFilterCovered(filter, feeds) {
			continue
		}
		observation := report.SourceObservation{
			Basis: terminalFilterClock(filter.Method), Status: filter.Status, FreshnessStatus: filter.FreshnessStatus,
			LastEvent: filter.LastEvent, WindowSeconds: filter.WindowSeconds,
			AgeSeconds: filter.AgeSeconds, AgeLowerBound: filter.AgeLowerBound,
		}
		detail := "Advisory · " + firstNonEmpty(filter.RuleName, filter.RuleID) + " · " + clockSummary(observation)
		add("Filtered", detail, "Check recent events that match the rule filter.", 1)
	}

	if more > 0 {
		issues = append(issues, terminalIssue{label: "More", tone: toneNeutral, detail: countLabel(more, "additional item", "additional items") + " in the report"})
	}
	return issues
}

func addCoverage(r *report.Report, add func(label, detail, check string, count int)) {
	unmapped, remote, missing := r.VisibleUnmappedRules(), r.RemoteRules, r.PartialInputCoverage
	totalInputs := len(unmapped) + len(remote) + len(missing)
	if totalInputs > 0 {
		var parts []string
		var example string
		if len(missing) > 0 {
			parts = append(parts, countLabel(len(missing), "missing selector", "missing selectors"))
			example = missing[0].Selector
			if example == "" {
				example = missing[0].Expression
			}
		}
		if len(unmapped) > 0 {
			parts = append(parts, countLabel(len(unmapped), "unassessed rule", "unassessed rules"))
			if example == "" {
				example = unmapped[0].Name
			}
		}
		if len(remote) > 0 {
			parts = append(parts, countLabel(len(remote), "remote rule", "remote rules"))
			if example == "" {
				example = remote[0].Name
			}
		}
		if example != "" {
			parts = append(parts, example)
		}
		add("Inputs", strings.Join(parts, " · "), "Verify the missing selectors and access to the unresolved inputs.", totalInputs)
	}

	checks := terminalCoverageGaps(r, len(unmapped)+len(remote) > 0)
	coverage := strings.Join(checks[:min(3, len(checks))], " · ")
	if extra := len(checks) - 3; extra > 0 {
		coverage += fmt.Sprintf(" (+%d more)", extra)
	}
	add("Coverage", coverage, "Check read access and the scan's measurement settings.", len(checks))
}

// Use the gated finding itself. The first rule in a severity-sorted health
// summary may be advisory or have an active acceptance under this policy.
func blockingIssue(f report.Finding) (detail, check string) {
	detail = diffFindingSubject(f) + " · " + report.FindingReasonLabel(f.Class, f.Reason)
	if f.Dependency != "" && (f.Class == report.FindingImpaired || f.Class == report.FindingPartialInput) {
		detail += " · " + f.Dependency
	}
	switch f.Class {
	case report.FindingDead:
		if f.Reason == report.ReasonStarved {
			return detail, "Check the sender and collector for recent delivery errors."
		}
		return detail, "Verify the rule's input selectors and source availability."
	case report.FindingImpaired:
		switch f.Reason {
		case report.ReasonLagBlindWindow:
			// Keep the measured delay alongside the rule.
			return detail, lagCheck
		case report.ReasonSourcePlanIncompatible:
			return detail, "Check the table plan against the rule's query requirements."
		}
		return detail, "Compare the required fields with the source mapping."
	case report.FindingSummaryPipeline:
		return detail, "Check the summary rule's run history."
	case report.FindingPartialInput:
		return detail, "Verify the missing selectors and access to the unresolved inputs."
	case report.FindingUnused:
		return detail, "Check which rules should read this source."
	case report.FindingVolumeLow:
		return detail, "Compare the delivery rate with the expected baseline."
	case report.FindingSchemaDrift:
		return detail, "Review the changed field mapping and recent integration updates."
	default:
		return detail, "Check the sender and collector for recent delivery errors."
	}
}

func firstIssueDetail(count int, plural, detail string) string {
	if count <= 1 {
		return detail
	}
	return fmt.Sprintf("%d %s · %s", count, plural, detail)
}

func terminalSummaryJob(jobs []report.SummaryRuleRun) (detail string, confirmed bool) {
	if len(jobs) == 0 {
		return "", false
	}
	state := func(job report.SummaryRuleRun) string {
		switch {
		case job.HealthStatus == "late":
			return "late"
		case job.HealthStatus == "failed", job.HealthStatus == "" && job.Status == backend.EvidenceAssessed && strings.EqualFold(job.RunStatus, "Failed"):
			return "failed"
		default:
			return "unverified"
		}
	}
	index := slices.IndexFunc(jobs, func(job report.SummaryRuleRun) bool {
		return !job.ExpectedDowntime && state(job) != "unverified"
	})
	job := jobs[max(0, index)]
	status := state(job)
	if job.ExpectedDowntime {
		status += " (maintenance)"
	}
	return firstIssueDetail(len(jobs), "summary jobs", status+" · "+firstNonEmpty(summaryRuleLabel(job), job.ID)), index >= 0
}

func terminalCoverageGaps(r *report.Report, inputsShown bool) []string {
	var gaps []string
	freshnessShown := false
	for _, a := range r.Assessments {
		if a.Status == "" || hideAssessment(r, a) {
			continue
		}
		switch a.Name {
		case report.AssessmentSourceResolution:
			if inputsShown || (a.Status == backend.EvidenceDisabled && r.Summary.EnabledRules == 0) {
				continue
			}
		case report.AssessmentSourceFreshness:
			if a.Status == backend.EvidenceDisabled {
				continue
			}
		case report.AssessmentSchemaDrift:
			if !r.Scope.SchemaTracking || a.Status == backend.EvidenceDisabled {
				continue
			}
		case report.AssessmentRequiredFields:
			if a.Status == backend.EvidenceUnavailable && len(r.RequiredFieldEvidence) == 0 {
				continue
			}
		case report.AssessmentIngestLag:
			// Paired timestamp sampling is optional for installed scans.
			if r.Scope.Mode != "candidate" || a.Status != backend.EvidenceIncomplete {
				continue
			}
		}
		gaps = append(gaps, strings.ReplaceAll(a.Name, "_", " ")+" "+string(a.Status))
		freshnessShown = freshnessShown || a.Name == report.AssessmentSourceFreshness
	}
	if !freshnessShown {
		var unknown int
		var example string
		for _, s := range r.SourceImpacts {
			if s.Status == "unknown" && len(s.Detections) > 0 {
				unknown++
				example = firstNonEmpty(example, s.Source)
			}
		}
		if unknown != 0 {
			gaps = append(gaps, firstIssueDetail(unknown, "sources unverified", example+" freshness unverified"))
		}
	}
	return gaps
}

func terminalFilterClock(method string) backend.FreshnessBasis {
	switch method {
	case "bounded-predicate-max-event-time", "bounded-predicate-max-timegenerated":
		return backend.FreshnessEventTime
	case "bounded-predicate-max-ingestion-time":
		return backend.FreshnessIngestionTime
	default:
		return ""
	}
}

func terminalFilterCovered(filter report.RuleSourceFreshness, feeds []report.ProducerInvestigation) bool {
	clock := terminalFilterClock(filter.Method)
	if filter.Status != backend.EvidenceAssessed || filter.FreshnessStatus != "stale" ||
		clock == "" || filter.LastEvent == nil || filter.LastEvent.IsZero() {
		return false
	}
	matches := func(o report.SourceObservation) bool {
		return o.Status == backend.EvidenceAssessed && o.FreshnessStatus == "stale" && o.Clock() == clock &&
			o.LastEvent != nil && o.LastEvent.Equal(*filter.LastEvent) && !o.ExpectedDowntime
	}
	for _, feed := range feeds {
		if feed.Source != filter.Source || (!matches(feed.Observation) && (feed.Comparison == nil || !matches(*feed.Comparison))) {
			continue
		}
		for _, rule := range feed.ConfirmedDetections {
			if (filter.RuleID != "" && filter.RuleID == rule.RuleID) ||
				(filter.BackendObjectID != "" && filter.BackendObjectID == rule.BackendObjectID) {
				return true
			}
		}
	}
	return false
}
