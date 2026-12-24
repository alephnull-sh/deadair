package cli

import (
	"io"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/report"
)

func feedRecoveryEvidence(d *report.DiffResult, finding report.Finding) string {
	for _, p := range d.ProducerRecoveries {
		if !p.Confirmed || p.FindingID != finding.ID || p.After == nil {
			continue
		}
		evidence := clockSummary(*p.After)
		if p.Before != nil {
			evidence = clockSummary(*p.Before) + " → " + evidence
		}
		if p.MaxStaleSeconds > 0 {
			evidence += " · limit " + humanDuration(p.MaxStaleSeconds)
		}
		return evidence
	}
	return ""
}

func printDiffFilteredActivity(w io.Writer, d *report.DiffResult) {
	for _, change := range d.FilteredActivityChanges {
		if change.RecoveredProducer != "" {
			continue
		}
		printParagraph(w, "", "Filtered data · advisory · "+ruleSourceLabel(change.After))
		printParagraph(w, "  ", filteredTransition(change))
	}
}

func filteredTransition(change report.FilteredActivityChange) string {
	detail := freshnessClockLabel(change.Clock) + " · " +
		filteredActivityState(change.Before.FreshnessStatus) + " → " + filteredActivityState(change.After.FreshnessStatus)
	if !change.IdenticalPredicate {
		detail += " · filter identity unverified"
	}
	return detail
}

func filteredActivityState(status string) string {
	switch health.Status(status) {
	case health.StatusOK:
		return "current"
	case health.StatusEmpty:
		return "no matching data"
	default:
		return status
	}
}

func printDiffOutstandingChecks(w io.Writer, d *report.DiffResult) {
	if d.LatestOutstanding == nil {
		return
	}
	shown := false
	for _, p := range d.LatestOutstanding.ProducerChecks {
		var details []string
		if p.PrimaryClock != nil && !newFeedShown(d.NewFindings, p) {
			details = append(details, outstandingClock(*p.PrimaryClock, "primary clock", p.MaxStaleSeconds))
		}
		if p.ComparisonClock != nil {
			details = append(details, outstandingClock(*p.ComparisonClock, "comparison clock", p.MaxStaleSeconds))
		}
		if p.FieldPresence != nil && !fieldChangeShown(d.FieldPresenceChanges, p) {
			details = append(details, p.FieldPresence.Field+" ("+strings.ToLower(p.FieldPresence.FieldStatus())+")")
		}
		if len(details) == 0 {
			continue
		}
		if !shown {
			printParagraph(w, "", "Expected feed checks still open")
			shown = true
		}
		printParagraph(w, "  ", p.ID+" · "+strings.Join(details, " · "))
	}
}

func outstandingClock(o report.SourceObservation, fallback string, threshold float64) string {
	clock := fallback
	if basis := o.Clock(); basis == backend.FreshnessEventTime || basis == backend.FreshnessIngestionTime {
		clock = freshnessClockLabel(basis)
	}
	if o.Status != backend.EvidenceAssessed || o.FreshnessStatus == string(health.StatusUnknown) {
		return clock + " unverified"
	}
	evidence := clock + " · " + clockSummary(o)
	if threshold > 0 {
		evidence += " (limit " + humanDuration(threshold) + ")"
	}
	return evidence
}

func newFeedShown(findings []report.Finding, p report.OutstandingProducerChecks) bool {
	for _, f := range findings {
		if f.Class == report.FindingProducerStale && f.Dependency == p.ID && f.Source == p.Source {
			return true
		}
	}
	return false
}

func fieldChangeShown(changes []report.FieldPresenceChange, p report.OutstandingProducerChecks) bool {
	for _, change := range changes {
		if change.Producer == p.ID && change.Source == p.Source && change.After.Field == p.FieldPresence.Field {
			return true
		}
	}
	return false
}
