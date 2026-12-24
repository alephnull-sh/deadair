package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalImpactUsesConfirmedDeadInputs(t *testing.T) {
	r := report.Report{
		Backend: "sentinel",
		Sources: []report.SourceHealth{{Name: "Present_CL"}},
		SourceImpacts: []report.SourceImpact{
			{Source: "Old_CL", Detections: []report.SourceConsumer{
				{RuleID: "r1", Status: "cannot_fire"}, {RuleID: "healthy", Status: "consumes_source"},
			}},
			{Source: "Present_CL", Detections: []report.SourceConsumer{{RuleID: "r1", Status: "cannot_fire"}}},
		},
		DeadDetections: []report.DeadDetection{
			{RuleID: "r1", Name: "Repeated name", Severity: "low", Reason: report.ReasonStarved, Sources: []string{"Old_CL"}},
			{RuleID: "r2", Name: "Repeated name", Severity: "high", Reason: report.ReasonStarved, Sources: []string{"Old_CL"}},
			{RuleID: "r3", ID: "storage-r3", Severity: "medium", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL", "Present_CL"}},
			{RuleID: "r4", Severity: "low", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL"}},
			{RuleID: "r5", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL", "Other_CL"}},
			{RuleID: "r6", Reason: report.ReasonDisconnected, Patterns: []string{"Missing*", "Present_CL"}},
			{RuleID: "r7", Reason: report.ReasonStarved, Sources: []string{"Old_CL", "Present_CL"}},
			{RuleID: "r8", Reason: report.ReasonStarved, Sources: []string{"NotInReport_CL"}},
			{RuleID: "r9", Reason: report.ReasonSourcePlanIncompatible, Sources: []string{"Old_CL"}},
			{RuleID: "r10", Reason: report.ReasonDisconnected, Patterns: []string{"Present_CL"}},
			{RuleID: "r11", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL", ""}},
		},
		InputResolutions: []backend.InputResolution{
			terminalTableDiagnostic("storage-r3", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("storage-r3", "Present_CL", backend.ResolutionResolved),
			terminalTableDiagnostic("r4", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("r5", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("r5", "Other_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("r6", "Missing*", backend.ResolutionEmpty),
			terminalTableDiagnostic("r6", "Present_CL", backend.ResolutionResolved),
			terminalTableDiagnostic("r10", "Present_CL", backend.ResolutionResolved),
			terminalTableDiagnostic("r11", "Missing_CL", backend.ResolutionEmpty),
		},
	}
	rows, ungrouped := terminalImpacts(&r)
	want := []terminalImpact{
		{Input: "Old_CL", Source: &r.SourceImpacts[0], Severity: "high", Dead: 2, Example: "r2", Gated: 2},
		{Input: "Missing_CL", Severity: "medium", Dead: 2, Example: "r3", Gated: 2},
	}
	if !slices.Equal(rows, want) || ungrouped != 7 {
		t.Fatalf("rows = %+v, ungrouped = %d, want %+v and 7", rows, ungrouped, want)
	}
}

func TestTerminalImpactDeduplicatesLogicalRules(t *testing.T) {
	r := report.Report{
		Backend: "elastic",
		DeadDetections: []report.DeadDetection{
			{RuleID: "logical", ID: "old", Name: "Same name", Severity: "low", Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
			{RuleID: "logical", ID: "new", Name: "Same name", Severity: "HIGH", Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
			{ID: "old", Name: "Same name", Severity: "medium", Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
			{RuleID: "different", Name: "Same name", Severity: "low", Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
			{RuleID: "conflict", Reason: report.ReasonDisconnected, Patterns: []string{"older-*"}},
			{RuleID: "conflict", Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
			{RuleID: "multiple", Reason: report.ReasonDisconnected, Patterns: []string{"known-*", "retired-*"}},
			{Name: "Name-only legacy rule", Severity: "low", Reason: report.ReasonDisconnected, Patterns: []string{"removed"}},
			{Name: "Name-only legacy rule", Severity: "medium", Reason: report.ReasonDisconnected, Patterns: []string{"removed"}},
			{Reason: report.ReasonDisconnected, Patterns: []string{"retired-*"}},
		},
	}
	rows, ungrouped := terminalImpacts(&r)
	want := []terminalImpact{
		{Input: "retired-*", Severity: "high", Dead: 2, Example: "logical", Gated: 2},
		{Input: "removed", Severity: "medium", Dead: 1, Example: "Name-only legacy rule", Gated: 1},
	}
	if !slices.Equal(rows, want) || ungrouped != 3 {
		t.Fatalf("rows = %+v, ungrouped = %d, want %+v and 3", rows, ungrouped, want)
	}

	slices.Reverse(r.DeadDetections)
	reversed, reversedUngrouped := terminalImpacts(&r)
	if !slices.Equal(reversed, rows) || reversedUngrouped != ungrouped {
		t.Fatalf("reordering rules changed impact to %+v with %d ungrouped", reversed, reversedUngrouped)
	}
}

func TestTerminalImpactCountsPolicyBlockersAndSortsSeverityTies(t *testing.T) {
	r := report.Report{Policy: &report.PolicySummary{Version: 1}}
	addDead := func(id, input, severity string) {
		r.DeadDetections = append(r.DeadDetections, report.DeadDetection{
			RuleID: id, Reason: report.ReasonDisconnected, Patterns: []string{input}, Severity: severity,
		})
	}
	addDead("b1", "beta", "medium")
	addDead("b2", "beta", "critical")
	addDead("a1", "alpha", "high")
	addDead("a2", "alpha", "critical")
	addDead("z1", "zeta", "low")
	addDead("u1", "ungated", "critical")
	addDead("u2", "ungated", "medium")
	addDead("u3", "ungated", "medium")
	addDead("u4", "ungated", "medium")
	addDead("p1", "priority", "critical")
	addDead("p0", "priority", "critical")
	addDead("s1", "secondary", "high")
	addDead("s2", "secondary", "high")
	recovered := time.Unix(42, 0)
	r.Findings = []report.Finding{
		{Class: report.FindingDead, RuleID: "b1", Gates: true},
		{Class: report.FindingDead, RuleID: "b1", Gates: true},
		{Class: report.FindingDead, RuleID: "a1", Gates: true},
		{Class: report.FindingDead, RuleID: "z1", Gates: true},
		{Class: report.FindingDead, RuleID: "u1", Gates: true, Suppressed: true},
		{Class: report.FindingDead, RuleID: "u2", Gates: true, RecoveredAt: &recovered},
		{Class: report.FindingDead, RuleID: "u3", Gates: true, Accepted: &report.FindingAcceptance{Status: "active"}},
		{Class: report.FindingDead, RuleID: "u4", Gates: false},
		{Class: report.FindingImpaired, RuleID: "p1", Gates: true},
		{Class: report.FindingDead, RuleID: "absent", Gates: true},
	}
	rows, ungrouped := terminalImpacts(&r)
	want := []terminalImpact{
		{Input: "ungated", Severity: "critical", Dead: 4, Example: "u1"},
		{Input: "alpha", Severity: "critical", Dead: 2, Example: "a2", Gated: 1},
		{Input: "beta", Severity: "critical", Dead: 2, Example: "b2", Gated: 1},
		{Input: "priority", Severity: "critical", Dead: 2, Example: "p0"},
		{Input: "secondary", Severity: "high", Dead: 2, Example: "s1"},
		{Input: "zeta", Severity: "low", Dead: 1, Example: "z1", Gated: 1},
	}
	if !slices.Equal(rows, want) || ungrouped != 0 {
		t.Fatalf("rows = %+v, ungrouped = %d, want %+v and 0", rows, ungrouped, want)
	}
}

func TestTerminalImpactSentinelRequiresUnambiguousRuleDiagnostics(t *testing.T) {
	r := report.Report{
		Backend: "sentinel",
		Sources: []report.SourceHealth{{Name: "Present_CL"}},
		DeadDetections: []report.DeadDetection{
			{RuleID: "join", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL", "Present_CL"}},
			{RuleID: "remote", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL"}},
			{RuleID: "watchlist", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL"}},
			{RuleID: "no-diagnostic", Reason: report.ReasonDisconnected, Patterns: []string{"Missing_CL"}},
		},
		InputResolutions: []backend.InputResolution{
			terminalTableDiagnostic("join", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("remote", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("remote", "workspace(\"remote\").Events_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("watchlist", "Missing_CL", backend.ResolutionEmpty),
			terminalTableDiagnostic("another-rule", "Missing_CL", backend.ResolutionEmpty),
			{RuleID: "no-diagnostic", Expression: "Missing_CL", Status: backend.ResolutionEmpty},
		},
		DependencyEvidence: []report.DependencyEvidence{
			{RuleID: "watchlist", Dependency: backend.DependencyRef{Kind: "sentinel_watchlist"}, Status: backend.ResolutionEmpty},
		},
	}
	rows, ungrouped := terminalImpacts(&r)
	if len(rows) != 0 || ungrouped != 4 {
		t.Fatalf("rows = %+v, ungrouped = %d, want no rows and 4 ungrouped", rows, ungrouped)
	}
}

func terminalTableDiagnostic(ruleID, table string, status backend.ResolutionStatus) backend.InputResolution {
	result := backend.InputResolution{
		RuleID: ruleID, Selector: table, SelectorKind: "log_analytics_table", Diagnostic: true, Status: status,
	}
	if status == backend.ResolutionResolved {
		result.ResolvedSources = []string{table}
	}
	return result
}
