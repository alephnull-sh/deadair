package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func gatedFeedCount(r *report.Report) int {
	count := 0
	for _, f := range r.Findings {
		if f.Class == report.FindingProducerStale && f.Gates {
			count++
		}
	}
	return count
}

func feedLabel(p report.ProducerInvestigation) (string, string) {
	switch {
	case p.Observation.ExpectedDowntime || (p.Finding != nil && p.Finding.Suppressed):
		return "MAINTENANCE", toneNeutral
	case p.Finding != nil && p.Finding.Accepted != nil && p.Finding.Accepted.Status == "active":
		return "ACCEPTED", toneNeutral
	case p.Finding != nil && p.Finding.Gates:
		return "GATE", toneFailure
	case p.Observation.Status != backend.EvidenceAssessed || p.Observation.FreshnessStatus == "unknown":
		return "UNVERIFIED", toneWarning
	case p.Recovery != nil:
		return "RECOVERED FEED", toneGood
	case p.NeedsReview():
		return "ADVISORY", toneWarning
	default:
		return "CURRENT", toneGood
	}
}

func clockSummary(o report.SourceObservation) string {
	name := freshnessEventLabel(o.Clock())
	if o.Status != backend.EvidenceAssessed || o.FreshnessStatus == "unknown" {
		return name + " time unknown"
	}
	if o.AgeLowerBound || o.FreshnessStatus == "empty" {
		return "no " + name + " in " + humanDuration(max(o.WindowSeconds, o.AgeSeconds))
	}
	if o.LastEvent == nil && o.AgeSeconds == 0 {
		return name + " time " + o.FreshnessStatus
	}
	return "last " + name + " " + humanDuration(o.AgeSeconds) + " ago"
}

// The same compact evidence appears in live scans and saved investigations.
// A rule view already identifies its filter, so it need not repeat the name.
func printFeedBrief(w io.Writer, p report.ProducerInvestigation, showRules bool) {
	printInvestigationFeed(terminalView{w: w, colors: supportsColor(w)}, p, showRules)
}

func printInvestigationFeed(v terminalView, p report.ProducerInvestigation, showRules bool) {
	paragraph := func(value string) { printInvestigationParagraph(v, value) }
	label, style := feedLabel(p)
	printInvestigationHeading(v, label, style, " · ", p.ID+" · "+p.Source, "")
	clock := clockSummary(p.Observation) + " (limit " + humanDuration(p.MaxStaleSeconds) + ")"
	if p.Comparison != nil {
		clock += " · " + clockSummary(*p.Comparison)
	}
	paragraph(clock)
	if t := p.Table; t != nil && t.FreshnessStatus != p.Observation.FreshnessStatus {
		paragraph("Whole source · " + clockSummary(*t))
	}
	if f := p.FieldPresence; f != nil && (f.Verdict != "within_threshold" || !showRules) {
		paragraph(f.FieldSummary())
	}
	if showRules {
		switch len(p.ConfirmedDetections) {
		case 0:
			if len(p.OtherTableConsumers) > 0 {
				paragraph("No rule filter confirmed for this feed.")
			}
		case 1:
			paragraph("Rule filter · " + p.ConfirmedDetections[0].Name)
		default:
			paragraph(countLabel(len(p.ConfirmedDetections), "rule filters on this feed", "rules filter on this feed"))
		}
	}
	if p.Check != "" {
		check := p.Check
		if p.Owner != "" {
			check = p.Owner + " · " + check
		}
		paragraph(check)
	}
}

func printFeedSummary(w io.Writer, r *report.Report) {
	shown, more := 0, 0
	for _, p := range r.ProducerInvestigations() {
		if !p.NeedsReview() {
			continue
		}
		if shown >= 5 && (p.Finding == nil || !p.Finding.Gates) {
			more++
			continue
		}
		printFeedBrief(w, p, true)
		shown++
	}
	if more > 0 {
		fmt.Fprintf(w, "  %s in the full report\n", countLabel(more, "more feed", "more feeds"))
	}
}

func printRuleFeeds(v terminalView, rule *ruleInspection, feeds []report.ProducerInvestigation) {
	for _, p := range feeds {
		for _, consumer := range p.ConfirmedDetections {
			if (rule.ruleID != "" && consumer.RuleID == rule.ruleID) ||
				(rule.objectID != "" && consumer.BackendObjectID == rule.objectID) {
				printInvestigationFeed(v, p, false)
				break
			}
		}
	}
}

// A successful diff can still contain risk from the previous scan.
func outstandingSummary(r *report.Report, includeGate bool) string {
	var parts []string
	if includeGate {
		if n := r.EffectiveGatedFindings(); n > 0 {
			parts = append(parts, countLabel(n, "gated finding", "gated findings"))
		}
	}
	if n := len(r.DeadDetections); n > 0 {
		parts = append(parts, countLabel(n, "rule cannot fire", "rules cannot fire"))
	}
	if n := len(r.ImpairedDetections); n > 0 {
		lagOnly := true
		for _, d := range r.ImpairedDetections {
			if len(d.Reasons) != 1 || d.Reasons[0] != report.ReasonLagBlindWindow {
				lagOnly = false
				break
			}
		}
		if lagOnly {
			parts = append(parts, countLabel(n, "rule may miss late events", "rules may miss late events"))
		} else {
			parts = append(parts, countLabel(n, "rule has reduced visibility", "rules have reduced visibility"))
		}
	}
	if n := len(r.VisibleUnmappedRules()) + len(r.RemoteRules); n > 0 {
		parts = append(parts, countLabel(n, "unassessed input", "unassessed inputs"))
	}
	return strings.Join(parts, " · ")
}

func printSavedOverview(w io.Writer, r *report.Report) {
	label := "Gate passed"
	switch r.ExitCode() {
	case report.ExitFindings:
		label = "Gate failed"
		if n := r.EffectiveGatedFindings(); n > 0 {
			label += " on " + countLabel(n, "finding", "findings")
		}
	case report.ExitError:
		label = "Scan incomplete"
	}
	if pending := outstandingSummary(r, false); pending != "" {
		label += " · " + pending
	}
	printParagraph(w, "", label)
	printFeedSummary(w, r)
	printInvestigationSummary(w, r)
	printSentinelSignals(w, r, 5)
	if inputs := append(r.VisibleUnmappedRules(), r.RemoteRules...); len(inputs) > 0 {
		printUnassessedInputs(w, inputs, 5)
	}
	if len(r.DeadDetections) > 0 {
		visualHeading(w, toneFailure, "Cannot fire", len(r.DeadDetections))
		for i, d := range r.DeadDetections {
			if i == 5 {
				break
			}
			printParagraph(w, "  ", d.Name+" · "+report.DeadReasonLabel(d.Reason))
		}
	}
	fmt.Fprintf(w, "\n%s · %s\n", countLabel(len(r.SourceImpacts), "source", "sources"), countLabel(len(r.Producers), "expected feed", "expected feeds"))
	fmt.Fprintln(w, "Details · --producer ID, --source NAME, --rule NAME or --all")
}

func printUnassessedInputs(w io.Writer, inputs []report.RuleRef, limit int) {
	visualHeading(w, toneWarning, "Unassessed inputs", len(inputs))
	for _, rule := range inputs[:min(len(inputs), limit)] {
		name := firstNonEmpty(rule.Name, firstNonEmpty(rule.RuleID, rule.ID))
		detail := firstNonEmpty(rule.Detail, firstNonEmpty(string(rule.AssessmentStatus), "remote dependency"))
		printParagraph(w, "  ", name+" · "+detail)
	}
}

// The overview and comparison tables share the same units and missing data labels.
func clockColumn(basis backend.FreshnessBasis) string {
	switch basis {
	case backend.FreshnessEventTime:
		return "Event age"
	case backend.FreshnessIngestionTime:
		return "Arrival age"
	case backend.FreshnessIngestionFallback:
		return "Override age"
	default:
		return "Clock age"
	}
}

func clockReading(o *report.SourceObservation) string {
	if o == nil || o.Status != backend.EvidenceAssessed || o.FreshnessStatus == "" || o.FreshnessStatus == "unknown" {
		return "Unverified"
	}
	if o.AgeLowerBound || o.FreshnessStatus == "empty" {
		if age := max(o.AgeSeconds, o.WindowSeconds); age > 0 {
			return "≥" + humanDuration(age)
		}
		return "Empty"
	}
	if o.LastEvent == nil && o.AgeSeconds == 0 {
		return o.FreshnessStatus
	}
	return humanDuration(o.AgeSeconds)
}

func fieldColumn(f report.FieldPresenceHealth) string {
	if f.Method == "indexed" || f.Method == "nonempty" {
		return f.Field + " " + f.Method
	}
	return f.Field + " coverage"
}

func fieldReading(f report.FieldPresenceHealth) string {
	if f.Status != backend.EvidenceAssessed || f.Verdict == "" || f.Verdict == "unknown" {
		return "Unverified"
	}
	if f.Events == 0 {
		return "No sample"
	}
	return fmt.Sprintf("%d/%d", f.WithValue, f.Events)
}
