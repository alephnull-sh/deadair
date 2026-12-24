package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// FieldSummary describes the quantity each backend actually measures.
// An indexed value can be an empty string, unlike the Sentinel count.
func (p FieldPresenceHealth) FieldSummary() string {
	if p.Status != backend.EvidenceAssessed || p.Verdict == "unknown" {
		return p.Field + " could not be checked."
	}
	unit, verb := "events", "had a value in"
	if p.Method == "indexed" {
		unit, verb = "documents", "was indexed in"
	}
	if p.Events == 1 {
		unit = strings.TrimSuffix(unit, "s")
	}
	sample := fmt.Sprintf("%s %s %d of %d %s in %s.", p.Field, verb, p.WithValue, p.Events, unit, FormatDuration(p.WindowSeconds))
	switch p.Verdict {
	case "insufficient_data":
		if p.Events == 0 {
			sample = fmt.Sprintf("No matching %s in %s to check %s.", unit, FormatDuration(p.WindowSeconds), p.Field)
		}
		return fmt.Sprintf("%s Need at least %d to assess coverage.", sample, p.MinEvents)
	case "below_threshold":
		return fmt.Sprintf("%s Below the %d%% minimum.", sample, p.MinPercent)
	case "within_threshold":
		return fmt.Sprintf("%s Meets the %d%% minimum.", sample, p.MinPercent)
	default:
		return p.Field + " could not be checked."
	}
}

func (p FieldPresenceHealth) FieldStatus() string {
	if p.Status == backend.EvidenceAssessed {
		switch p.Verdict {
		case "within_threshold":
			return "Field meets threshold"
		case "below_threshold":
			return "Field below threshold"
		case "insufficient_data":
			return "Sample too small"
		}
	}
	return "Field unverified"
}

// FormatDuration keeps the unit on whole values such as 10m and 30s.
func FormatDuration(seconds float64) string {
	if seconds <= 0 {
		return "0s"
	}
	if seconds < 1 {
		return "<1s"
	}
	d := time.Duration(seconds) * time.Second
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	if d < time.Hour && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	if d%time.Minute == 0 {
		return strings.TrimSuffix(d.String(), "0s")
	}
	return d.String()
}

// FilteredWarnings separates quiet or unmeasured rule filters from source failures.
func (r *Report) FilteredWarnings() []RuleSourceFreshness {
	var items []RuleSourceFreshness
	for _, item := range r.RuleSourceFreshness {
		if item.FreshnessStatus == "ok" || item.FreshnessStatus == "maintenance" {
			continue
		}
		items = append(items, item)
	}
	return items
}

// SummaryWarnings lists failed, overdue or unconfirmed summary jobs.
func (r *Report) SummaryWarnings() []SummaryRuleRun {
	var items []SummaryRuleRun
	for _, item := range r.SummaryRuleRuns {
		if item.HealthStatus == "ok" || (item.HealthStatus == "" && item.Status == "assessed" && strings.EqualFold(item.RunStatus, "Succeeded")) {
			continue
		}
		items = append(items, item)
	}
	return items
}

// SentinelSignalCount includes advisory filter checks and summary jobs.
func (r *Report) SentinelSignalCount() int {
	return len(r.FilteredWarnings()) + len(r.SummaryWarnings())
}
