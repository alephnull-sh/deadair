package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalRankedLiveAndSaved(t *testing.T) {
	r := rankedTestReport()
	r.ImpairedDetections = []report.ImpairedDetection{
		{RuleID: "mixed-risk", Reasons: []string{report.ReasonLagBlindWindow, report.ReasonMissingFields}},
		{RuleID: "late-risk", Reasons: []string{report.ReasonLagBlindWindow}},
		{RuleID: "source-risk", Reasons: []string{report.ReasonSourcePlanIncompatible}},
	}
	r.Summary.ImpairedDetections = len(r.ImpairedDetections)
	r.Sources = append(r.Sources, report.SourceHealth{Name: "logs-aux", Status: "stale"})
	r.Summary.Sources++
	r.Summary.DegradedSources++
	addRecoveredRankedTestFeed(r)

	rows, other := rankedInputs(r)
	if len(rows) != 9 || other != 0 {
		t.Fatalf("rankedInputs returned %d rows and %d ungrouped rules, want 9 and 0", len(rows), other)
	}
	for i, row := range rows {
		if row.Dead != 9-i || row.Input != fmt.Sprintf("logs-%02d", 9-i) {
			t.Fatalf("row %d is %+v, want input and count ranked from largest to smallest", i, row)
		}
	}

	var plain, styled bytes.Buffer
	const path, instance = "-ranked scan.json", "Lab east"
	for _, v := range []terminalView{{w: &plain, width: 79}, {w: &styled, width: 79, colors: true}} {
		if !printInputOverview(v, r, rows, other, path, instance, true) {
			t.Fatal("live overview omitted the saved inspection command")
		}
	}
	output := plain.String()
	checkTerminalDiffText(t, output, "[ FAIL ]", "45 of 100 rules can't fire", "Check clocks",
		"2 other inputs · 3 rules", "3 at risk", "2 may miss late events", "required fields", "incompatible source",
		"logs-aux · no recent events", "Recovered 1 feed", `deadair inspect --instance "Lab east" -- "-ranked scan.json"`)
	for i, row := range rows {
		pos := strings.Index(output, row.Input)
		if (i < 7) != (pos >= 0) {
			t.Errorf("live overview visibility of %s at rank %d was incorrect:\n%s", row.Input, i+1, output)
		}
		if i > 0 && i < 7 && pos <= strings.Index(output, rows[i-1].Input) {
			t.Errorf("%s was out of order:\n%s", row.Input, output)
		}
	}
	if strings.Contains(output, "event 1h ago") || strings.Contains(output, "arrival 1m ago") || strings.Contains(output, "\x1b[") {
		t.Errorf("plain overview selected a single age for mixed clocks or included ANSI styling:\n%s", output)
	}
	for _, line := range strings.Split(output, "\n") {
		if terminalColumns(line) > 79 {
			t.Errorf("line exceeds the 80-column terminal: %q", line)
		}
	}
	for label, style := range map[string]string{
		"  FAIL  ": "31;1;7", "Also check": "33;1", "3 at risk": "33;1",
		"Recovered": "32;1", "Next": "36;1", "critical": "1",
	} {
		checkTerminalRoleStyle(t, styled.String(), label, style)
	}
	if redCount := regexp.MustCompile(`\x1b\[31;1m *9\x1b\[0m +logs-09`); !redCount.MatchString(styled.String()) {
		t.Errorf("failure count or source name used the wrong styling:\n%s", &styled)
	}
	styledText := terminalRoleStyles.ReplaceAllString(styled.String(), "")
	if styledText = strings.Replace(styledText, "  FAIL  ", "[ FAIL ]", 1); styledText != output {
		t.Errorf("styling changed the text or layout:\nstyled %q\nplain  %q", styledText, output)
	}

	t.Setenv("COLUMNS", "80")
	t.Setenv("NO_COLOR", "1")
	t.Chdir(t.TempDir())
	r.Instance = instance
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	plain.Reset()
	if code := Run([]string{"inspect", "--instance", instance, "--", path}, &plain, &stderr); code != report.ExitHealthy {
		t.Fatalf("inspect saved overview: exit %d, stderr %s", code, &stderr)
	}
	checkTerminalDiffText(t, plain.String(), "[ FAIL ]", "logs-02", "logs-01", "logs-aux · no recent events",
		"Recovered gateway-west · last event 1m ago", `deadair inspect --instance "Lab east" --source logs-09 -- "-ranked scan.json"`)
	if strings.Contains(plain.String(), "other inputs") {
		t.Errorf("saved overview still truncated the ranked inputs:\n%s", &plain)
	}
	plain.Reset()
	args := []string{"inspect", "--instance", instance, "--source", "logs-01", "--", path}
	if got := Run(args, &plain, &stderr); got != report.ExitHealthy {
		t.Fatalf("inspect an input hidden on the live screen: exit %d, stderr %s", got, &stderr)
	}
	checkTerminalDiffText(t, plain.String(), "logs-01")
}

func TestPlainRankedOverviewKeepsLongSourceWhole(t *testing.T) {
	t.Setenv("COLUMNS", "36")
	name := "logs-" + strings.Repeat("x", 145)
	r := &report.Report{
		Backend:       "elastic",
		Scope:         report.ScanScope{Mode: "installed"},
		Summary:       report.Summary{EnabledRules: 2, DeadDetections: 2, Sources: 1},
		SourceImpacts: []report.SourceImpact{{Source: name, Status: "empty"}},
		DeadDetections: []report.DeadDetection{
			{RuleID: "first", Reason: report.ReasonStarved, Sources: []string{name}},
			{RuleID: "second", Reason: report.ReasonStarved, Sources: []string{name}},
		},
	}
	var out bytes.Buffer
	if !printSummary(&out, r, "scan.json", false) {
		t.Fatal("plain live overview omitted the source command")
	}
	checkTerminalDiffText(t, out.String(), "2 rules "+name+" · Empty", "deadair inspect --source "+name+" scan.json")
}

func TestTerminalRankedFallsBackForPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ranked bool
		change func(*report.Report)
	}{
		{"all dead rules gate", true, func(_ *report.Report) {}},
		{"one dead rule is advisory", false, func(r *report.Report) {
			r.Findings[0].Gates = false
			r.Summary.GatedFindings--
		}},
		{"schema drift also gates", false, func(r *report.Report) {
			r.Findings = append(r.Findings, report.Finding{
				Class: report.FindingSchemaDrift, Source: "schema-source", Gates: true,
			})
			r.Summary.GatedFindings++
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rankedTestReport()
			r.Policy = &report.PolicySummary{Version: 1}
			for _, dead := range r.DeadDetections {
				r.Findings = append(r.Findings, report.Finding{Class: report.FindingDead, RuleID: dead.RuleID, Gates: true})
			}
			r.Summary.GatedFindings = len(r.Findings)
			tc.change(r)
			rows, _ := rankedInputs(r)
			if (len(rows) > 0) != tc.ranked {
				t.Errorf("rankedInputs returned %d rows, want ranked mode = %t", len(rows), tc.ranked)
			}
			if !tc.ranked {
				var out, plain bytes.Buffer
				hinted := printSummary(&out, r, "scan.json", false)
				printPlainSummary(&plain, r)
				if hinted || out.String() != plain.String() {
					t.Fatalf("ineligible live report changed its plain summary:\n%s", &out)
				}
			}
		})
	}
}

func TestTerminalRankedOmitsUnsafeCommands(t *testing.T) {
	r := rankedTestReport()
	rows, other := rankedInputs(r)
	for _, tc := range []struct{ path, instance string }{
		{"scan$HOME.json", ""},
		{"scan.json", "west&lab"},
	} {
		var out bytes.Buffer
		if printInputOverview(terminalView{w: &out, width: 79}, r, rows, other, tc.path, tc.instance, true) ||
			strings.Contains(out.String(), "deadair inspect") {
			t.Errorf("overview offered an unsafe command for %q and %q:\n%s", tc.path, tc.instance, &out)
		}
	}
}

func TestTerminalRankedFeedEvidenceRoles(t *testing.T) {
	for _, tc := range []struct {
		name, verdict, label, style, evidence string
		status                                backend.EvidenceStatus
		withValue                             int64
	}{
		{"meets threshold", "within_threshold", "Field", "32;1", "9 of 10 events", backend.EvidenceAssessed, 9},
		{"below threshold", "below_threshold", "Advisory", "33;1", "8 of 10 events", backend.EvidenceAssessed, 8},
		{"unresolved", "unknown", "Advisory", "33;1", "source.ip could not be checked", backend.EvidenceIncomplete, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feed := report.ProducerInvestigation{ProducerHealth: report.ProducerHealth{
				Observation: report.SourceObservation{
					Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok",
				},
				FieldPresence: &report.FieldPresenceHealth{
					Field: "source.ip", Status: tc.status, Verdict: tc.verdict, WithValue: tc.withValue, Events: 10,
					MinEvents: 10, MinPercent: 90,
				},
			}}
			styled := checkTerminalRoleText(t, func(v terminalView) { printFeedEvidence(v, feed, true) })
			checkTerminalRoleStyle(t, styled, tc.label, tc.style)
			checkTerminalDiffText(t, terminalRoleStyles.ReplaceAllString(styled, ""), tc.evidence)
		})
	}
}

func rankedTestReport() *report.Report {
	r := &report.Report{
		SchemaVersion: report.ReportSchemaVersion, Backend: "elastic",
		Scope:   report.ScanScope{Mode: "installed"},
		Summary: report.Summary{EnabledRules: 100, Sources: 9, DegradedSources: 9},
	}
	for i := 1; i <= 9; i++ {
		input := fmt.Sprintf("logs-%02d", i)
		source := report.SourceImpact{Source: input, Status: "empty"}
		severity := "high"
		if i == 9 {
			severity = "critical"
			source.Status = "stale"
			source.Freshness = []report.SourceObservation{
				{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "stale", AgeSeconds: 3600},
				{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 60},
			}
		}
		r.Sources = append(r.Sources, report.SourceHealth{Name: input, Status: source.Status})
		r.SourceImpacts = append(r.SourceImpacts, source)
		for j := range i {
			id := fmt.Sprintf("rule-%02d-%02d", i, j)
			r.DeadDetections = append(r.DeadDetections, report.DeadDetection{
				RuleID: id, Name: id, Reason: report.ReasonStarved, Severity: severity, Sources: []string{input},
			})
		}
	}
	r.Summary.DeadDetections = len(r.DeadDetections)
	return r
}

func addRecoveredRankedTestFeed(r *report.Report) {
	current := report.SourceObservation{
		Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 60,
	}
	recoveredAt := time.Unix(100, 0)
	r.Producers = append(r.Producers, report.ProducerHealth{ID: "gateway-west", Source: "logs-09", Observation: current})
	r.RecoveredFindings = append(r.RecoveredFindings, report.Finding{
		Class: report.FindingProducerStale, Source: "logs-09", Dependency: "gateway-west", RecoveredAt: &recoveredAt,
	})
}

func TestTerminalRankedPolicyNamesIndependentFailures(t *testing.T) {
	r := rankedTestReport()
	r.Policy = &report.PolicySummary{Version: 1}
	r.DeadDetections = append(r.DeadDetections, report.DeadDetection{
		RuleID: "plan", Severity: "high", Reason: report.ReasonSourcePlanIncompatible, Sources: []string{"incompatible-plan"},
	})
	r.Summary.DeadDetections++
	for _, dead := range r.DeadDetections {
		r.Findings = append(r.Findings, report.Finding{Class: report.FindingDead, RuleID: dead.RuleID, Gates: true})
	}
	r.Sources = append(r.Sources, report.SourceHealth{Name: "advisory", Status: "stale"}, report.SourceHealth{Name: "gate", Status: "stale"})
	r.Summary.Sources += 2
	r.Summary.DegradedSources += 2
	r.ImpairedDetections = []report.ImpairedDetection{
		{RuleID: "priority", Reasons: []string{report.ReasonMissingFields, report.ReasonLagBlindWindow}},
		{RuleID: "less", Reasons: []string{report.ReasonMissingFields}},
	}
	r.Summary.ImpairedDetections = 2
	r.Findings = append(r.Findings,
		report.Finding{Class: report.FindingSourceDegraded, Source: "gate", Gates: true},
		report.Finding{Class: report.FindingImpaired, RuleID: "less", RuleName: "Other name", Severity: "medium", Reason: report.ReasonMissingFields, Dependency: "user.id", Gates: true},
		report.Finding{Class: report.FindingImpaired, RuleID: "priority", RuleName: "Missing address", Severity: "high", Reason: report.ReasonMissingFields, Dependency: "source.ip", Gates: true},
		report.Finding{Class: report.FindingImpaired, RuleID: "priority", RuleName: "Missing address", Severity: "high", Reason: report.ReasonLagBlindWindow, Gates: true},
	)
	r.Summary.GatedFindings = len(r.Findings)
	rows, other := rankedInputs(r)
	if len(rows) != 9 || other != 1 {
		t.Fatalf("ranked inputs: %v other = %d", rows, other)
	}
	for _, live := range []bool{true, false} {
		var buf bytes.Buffer
		printInputOverview(terminalView{w: &buf, width: 79, colors: true}, r, rows, other, "scan.json", "", live)
		got := terminalRoleStyles.ReplaceAllString(buf.String(), "")
		checkTerminalRoleStyle(t, buf.String(), "Blocked by", toneFailure)
		checkTerminalDiffText(t, got, "50 blockers", "49 rule checks", "1 source check", "2 at risk", "Blocked by gate · no recent events", "1 rule outside these groups")
		if !live {
			checkTerminalDiffText(t, got, "advisory · no recent events", "Missing address", "source.ip", "1 other blocker")
			if strings.Contains(got, "Other name") {
				t.Fatalf("lost higher-priority example: %s", got)
			}
		}
	}
}
