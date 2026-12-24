package cli

import "github.com/alephnull-sh/deadair/internal/report"

type terminalImpact = report.RankedInput

func terminalImpacts(r *report.Report) (rows []terminalImpact, ungrouped int) {
	return r.RankedDeadInputs()
}

func terminalImpactSeverity(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
