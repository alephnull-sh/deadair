package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalRoleFeedLabels(t *testing.T) {
	for _, tc := range []struct {
		label, style, freshness string
		evidence                backend.EvidenceStatus
		finding, recovery       *report.Finding
	}{
		{"CURRENT", "32;1", "ok", backend.EvidenceAssessed, nil, nil},
		{"RECOVERED FEED", "32;1", "ok", backend.EvidenceAssessed, nil, &report.Finding{}},
		{"GATE", "31;1", "stale", backend.EvidenceAssessed, &report.Finding{Gates: true}, nil},
		{"ADVISORY", "33;1", "stale", backend.EvidenceAssessed, nil, nil},
		{"UNVERIFIED", "33;1", "unknown", backend.EvidenceIncomplete, nil, nil},
		{"MAINTENANCE", "1", "stale", backend.EvidenceAssessed, &report.Finding{Suppressed: true}, nil},
		{"ACCEPTED", "1", "stale", backend.EvidenceAssessed,
			&report.Finding{Accepted: &report.FindingAcceptance{Status: "active"}}, nil},
	} {
		p := report.ProducerInvestigation{Finding: tc.finding, Recovery: tc.recovery}
		p.Observation = report.SourceObservation{Status: tc.evidence, FreshnessStatus: tc.freshness}
		if label, style := feedLabel(p); label != tc.label || style != tc.style {
			t.Errorf("feedLabel = (%q, %q), want (%q, %q)", label, style, tc.label, tc.style)
		}
	}
}

func TestTerminalRoleSourceClockEvidence(t *testing.T) {
	for _, tc := range []struct {
		freshness, text, style string
		evidence               backend.EvidenceStatus
		maintenance            bool
	}{
		{"ok", "current", "32;1", backend.EvidenceAssessed, false},
		{"stale", "stale", "33;1", backend.EvidenceAssessed, false},
		{"empty", "empty", "33;1", backend.EvidenceAssessed, false},
		{"ok", "freshness unknown · incomplete", "33;1", backend.EvidenceIncomplete, false},
		{"maintenance", "maintenance · alert suppressed for maintenance", "1", backend.EvidenceAssessed, true},
	} {
		o := report.SourceObservation{Basis: backend.FreshnessEventTime, FreshnessStatus: tc.freshness,
			Status: tc.evidence, ExpectedDowntime: tc.maintenance, Detail: "Saved reading"}
		styled := checkTerminalRoleText(t, func(v terminalView) { printTerminalSourceClock(v, o) })
		checkTerminalRoleStyle(t, styled, "Event time", tc.style)
		checkTerminalRoleStyle(t, styled, "Evidence", "1")
		checkTerminalDiffText(t, terminalRoleStyles.ReplaceAllString(styled, ""), tc.text, "Saved reading")
	}
}

func TestTerminalRoleDiffStates(t *testing.T) {
	d := &report.DiffResult{
		NewlyGatedFindings:   []report.Finding{{RuleName: "New gate", Class: report.FindingImpaired, Gates: true}},
		UnverifiedRecoveries: []report.Finding{{RuleName: "Missing evidence", Class: report.FindingImpaired}},
		NewFindings: []report.Finding{
			{RuleName: "Planned work", Class: report.FindingImpaired, Suppressed: true},
			{RuleName: "Accepted risk", Class: report.FindingImpaired, Accepted: &report.FindingAcceptance{Status: "active"}},
		},
		RecoveredFindings: []report.Finding{{RuleName: "Verified fix", Class: report.FindingImpaired}},
		NoLongerGated:     []report.Finding{{RuleName: "Open issue", Class: report.FindingImpaired}},
	}
	r := &report.Report{Policy: &report.PolicySummary{}}
	styled := checkTerminalRoleText(t, func(v terminalView) {
		printTerminalChanges(v, d, r, r)
		printBlockedNext(v, d, r, "after.json", nil)
	})
	for label, style := range map[string]string{
		"New failure": "31;1", "Unverified": "33;1", "Nonblocking": "33;1", "Recovered": "32;1",
		"Maintenance": "1", "Accepted": "1", "Next": "36;1", "Details": "36;1",
	} {
		checkTerminalRoleStyle(t, styled, label, style)
	}
}

func TestTerminalRoleDiffAdvisories(t *testing.T) {
	met := report.FieldPresenceHealth{Status: backend.EvidenceAssessed, Verdict: "within_threshold",
		Field: "source.ip", Events: 10, WithValue: 9, MinPercent: 90, MinEvents: 10}
	below := met
	below.WithValue, below.Verdict = 8, "below_threshold"
	d := &report.DiffResult{
		NewFindings: []report.Finding{{Source: "Inventory only", Class: report.FindingUnused}},
		FieldPresenceChanges: []report.FieldPresenceChange{
			{Producer: "Egress", Before: below, After: met},
			{Producer: "Ingress", Before: met, After: below},
		},
	}
	r := &report.Report{
		DeadDetections:     []report.DeadDetection{{}},
		ImpairedDetections: []report.ImpairedDetection{{}},
	}
	styled := checkTerminalRoleText(t, func(v terminalView) { printTerminalChanges(v, d, r, r) })
	checkTerminalRoleStyle(t, styled, "New finding", "1")
	checkTerminalRoleStyle(t, styled, "Advisory", "1")
	checkTerminalRoleStyle(t, styled, "Target met", "32;1")
	checkTerminalRoleStyle(t, styled, "Below target", "33;1")
	remaining, _ := terminalDiffRisks(d, r, lagIssue{}, nil)
	if len(remaining) != 2 || remaining[0].tone != "31;1" || remaining[1].tone != "33;1" {
		t.Errorf("expected distinct roles for confirmed inability and reduced visibility, got %+v", remaining)
	}
}

var terminalRoleStyles = regexp.MustCompile("\x1b\\[[0-9;]+m")

func checkTerminalRoleText(t *testing.T, render func(terminalView)) string {
	t.Helper()
	var styled, plain bytes.Buffer
	render(terminalView{w: &styled, width: 46, colors: true})
	render(terminalView{w: &plain, width: 46})
	if got := terminalRoleStyles.ReplaceAllString(styled.String(), ""); got != plain.String() {
		t.Fatalf("styling changed terminal text or wrapping:\nstyled %q\nplain  %q", got, plain.String())
	}
	return styled.String()
}

func checkTerminalRoleStyle(t *testing.T, output, label, style string) {
	t.Helper()
	if want := "\x1b[" + style + "m" + label + "\x1b[0m"; !strings.Contains(output, want) {
		t.Errorf("expected label %q with style %s in %q", label, style, output)
	}
}
