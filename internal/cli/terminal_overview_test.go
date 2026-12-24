package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalOverviewFocusesOnFieldAdvisory(t *testing.T) {
	event := report.SourceObservation{
		Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 120,
	}
	arrival := report.SourceObservation{
		Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 60,
	}
	feed := report.ProducerHealth{
		ID: "edge-west", Source: "FirewallEvents", MaxStaleSeconds: 900,
		Observation: event, Comparison: &arrival,
		FieldPresence: &report.FieldPresenceHealth{
			Field: "SourceIP", Method: "nonempty", Status: backend.EvidenceAssessed,
			Verdict: "below_threshold", WithValue: 13, Events: 20, MinEvents: 10, MinPercent: 80, WindowSeconds: 900,
		},
	}
	r := &report.Report{Backend: "sentinel", Producers: []report.ProducerHealth{
		{ID: "edge-backup", Source: feed.Source, Observation: event},
		feed,
	}}

	t.Setenv("COLUMNS", "32")
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	printTerminalOverview(&out, r, "", "")
	summary := strings.Join(strings.Fields(out.String()), " ")
	for _, want := range []string{"[ PASS ]", "edge-west", "SourceIP", "13 of 20 events", "min 80%"} {
		if strings.Count(summary, want) != 1 {
			t.Errorf("expected one occurrence of %q in:\n%s", want, summary)
		}
	}
	for _, omit := range []string{"Last event", "Last arrival", "edge-backup", "\x1b["} {
		if strings.Contains(summary, omit) {
			t.Errorf("unexpected %q in:\n%s", omit, summary)
		}
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if terminalColumns(line) > 31 {
			t.Errorf("line exceeds the 32-column terminal: %q", line)
		}
	}

	t.Setenv("COLUMNS", "80")
	out.Reset()
	printTerminalFeedDetail(&out, r, r.ProducerInvestigations()[0])
	detail := out.String()
	for _, want := range []string{"Last event", "Last arrival", "2m", "1m", "SourceIP", "13 of 20 events", "80%", "nonempty", "minimum sample 10"} {
		if strings.Count(detail, want) != 1 {
			t.Errorf("expected one occurrence of %q in:\n%s", want, detail)
		}
	}
	if !strings.Contains(detail, "Last 15m") {
		t.Errorf("missing field sample window in:\n%s", detail)
	}
}

func TestInspectCommandQuotesOperandsAndSkipsUnsafeHints(t *testing.T) {
	for _, tc := range []struct {
		name, path, instance, feed, want string
	}{
		{"spaces", "reports/site scan.json", "west soc", "edge west", `deadair inspect --instance "west soc" --producer "edge west" "reports/site scan.json"`},
		{"leading dash", "-scan.json", "", "edge-west", "deadair inspect --producer edge-west -- -scan.json"},
		{"no saved path", "", "", "edge-west", ""},
		{"no feed", "scan.json", "", "", ""},
		{"unsafe path", "scan$.json", "", "edge-west", ""},
		{"unsafe instance", "scan.json", "west&soc", "edge-west", ""},
		{"unsafe feed", "scan.json", "", "edge\nwest", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := inspectCommand(tc.path, tc.instance, "--producer", tc.feed); got != tc.want {
				t.Errorf("inspectCommand() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOverviewLeadsWithReasonForScanExit(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Run("a policy blocks the missing field, not the dead rule or feed", func(t *testing.T) {
		r, _ := loadTerminalDiffFixture(t, "sentinel")
		for i := range r.Findings {
			r.Findings[i].Gates = false
		}
		r.Findings = append(r.Findings, report.Finding{
			RuleID: "rule-1", RuleName: "Endpoint service change", Class: report.FindingImpaired,
			Reason: report.ReasonMissingFields, Dependency: "process.name", Gates: true,
		})
		r.DeadDetections = []report.DeadDetection{{Name: "Advisory rule", Reason: report.ReasonDisconnected}}
		r.Summary.GatedFindings = 1
		var out bytes.Buffer
		printTerminalOverview(&out, r, "scan.json", "")
		checkTerminalDiffText(t, out.String(), "[ FAIL ]", "Blocked by Endpoint service change",
			"process.name", "Next Compare the required fields", "deadair inspect --rule rule-1 scan.json")
		if strings.Index(out.String(), "Blocked by") > strings.Index(out.String(), "london-edge") || strings.Contains(out.String(), "Network operations") {
			t.Fatalf("associated the blocker with an advisory feed:\n%s", out.String())
		}
	})
	t.Run("an accepted rule precedes a gating rule of the same class", func(t *testing.T) {
		r := &report.Report{Backend: "elastic", Policy: &report.PolicySummary{}, Summary: report.Summary{GatedFindings: 1},
			DeadDetections: []report.DeadDetection{{Name: "Accepted", Reason: report.ReasonDisconnected}, {Name: "Missing logs", Reason: report.ReasonStarved}},
			Findings: []report.Finding{
				{RuleName: "Accepted", Class: report.FindingDead, Accepted: &report.FindingAcceptance{Status: "active"}},
				{RuleName: "Missing logs", Class: report.FindingDead, Reason: report.ReasonStarved, Gates: true},
			}}
		var out bytes.Buffer
		printTerminalOverview(&out, r, "saved.json", "")
		checkTerminalDiffText(t, out.String(), "Blocked by Missing logs", "Next Check the sender", `--rule "Missing logs" saved.json`)
	})
	t.Run("incomplete candidate with a confirmed finding", func(t *testing.T) {
		r := &report.Report{Backend: "elastic", Scope: report.ScanScope{Mode: "candidate"},
			Summary:        report.Summary{DeadDetections: 1, EnabledRules: 2},
			DeadDetections: []report.DeadDetection{{Name: "Missing", Reason: report.ReasonDisconnected}},
			Assessments:    []report.RuntimeAssessment{{Name: report.AssessmentRequiredFields, Status: backend.EvidenceIncomplete}}}
		var out bytes.Buffer
		printTerminalOverview(&out, r, "scan.json", "")
		checkTerminalDiffText(t, out.String(), "[ INCOMPLETE ]", "Coverage required fields incomplete", "Next Check read access")
		if strings.Index(out.String(), "Coverage") > strings.Index(out.String(), "Can't fire") {
			t.Fatalf("incomplete assessment was not first:\n%s", out.String())
		}
	})
}

func TestInspectSavedOverviewWithNoMappedSources(t *testing.T) {
	for _, tc := range []struct {
		name, mode, want string
		unmapped         []report.RuleRef
		summary          report.Summary
	}{
		{name: "empty", mode: "installed", want: "Gate passed"},
		{name: "unmapped", mode: "candidate", want: "Scan incomplete",
			unmapped: []report.RuleRef{{Name: "Unresolved rule", AssessmentStatus: backend.ResolutionUnavailable}},
			summary:  report.Summary{EnabledRules: 1, UnmappedRules: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := report.Report{
				SchemaVersion: report.ReportSchemaVersion, Backend: "sentinel",
				Scope: report.ScanScope{Mode: tc.mode}, Summary: tc.summary, UnmappedRules: tc.unmapped,
			}
			data, err := json.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "scan.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var out, errors bytes.Buffer
			if code := Run([]string{"inspect", path}, &out, &errors); code != report.ExitHealthy || errors.Len() != 0 {
				t.Fatalf("inspect exit = %d, stderr = %q", code, errors.String())
			}
			for _, want := range []string{tc.want, "0 sources"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in:\n%s", want, &out)
				}
			}
			if len(tc.unmapped) > 0 && !strings.Contains(out.String(), tc.unmapped[0].Name) {
				t.Errorf("unmapped rule missing from:\n%s", &out)
			}
		})
	}
}

func TestTerminalOverviewOrdersTheIncidentAndNextStep(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Setenv("NO_COLOR", "1")
	before, after := loadTerminalDiffFixture(t, "sentinel")
	var out bytes.Buffer
	printTerminalOverview(&out, before, "sentinel/before.json", "")
	got := strings.Join(strings.Fields(out.String()), " ")
	ordered := []string{
		"[ FAIL ] london-edge · stale events", "Last event 1h0m25s ago (limit 15m)",
		"Last arrival 1m48s ago", "Whole source CommonSecurityLog · last event 4m25s ago",
		"Rule Outbound denies by source IP in London", "Owner Network operations",
		"Next Check the collector", "deadair inspect --producer london-edge sentinel/before.json",
		"Nonblocking warnings", "dublin-edge 0 of 20 events had a value for SourceIP (min 80%)",
		"3 rules may miss late events",
	}
	for _, want := range ordered {
		_, tail, ok := strings.Cut(got, want)
		if !ok {
			t.Fatalf("missing or misplaced %q in:\n%s", want, &out)
		}
		got = tail
	}
	if strings.Count(out.String(), "\n") > 14 || strings.Count(out.String(), "1h0m25s") != 1 {
		t.Fatalf("expected a concise overview without duplicate signals:\n%s", &out)
	}
	out.Reset()
	printTerminalOverview(&out, after, "sentinel/after.json", "")
	checkTerminalDiffText(t, out.String(), "[ PASS ]", "Nonblocking warnings", "3 rules may miss late events",
		"deadair inspect --source CommonSecurityLog sentinel/after.json", "Recovered london-edge")
	if strings.Contains(out.String(), "--producer") || strings.Index(out.String(), "Ingest delay") > strings.Index(out.String(), "Recovered") {
		t.Fatalf("a recovery took priority over the outstanding risk:\n%s", &out)
	}
}

func TestTerminalOverviewRespectsTheConfiguredClock(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, _ := loadTerminalDiffFixture(t, "sentinel")
	p := diffProducer(before, report.Finding{Source: "CommonSecurityLog", Dependency: "london-edge"})
	p.Observation.Basis, p.Comparison.Basis = backend.FreshnessIngestionTime, backend.FreshnessEventTime
	var out bytes.Buffer
	printTerminalOverview(&out, before, "scan.json", "")
	checkTerminalDiffText(t, out.String(), "london-edge · no recent arrivals", "Last arrival 1h0m25s ago (limit 15m)", "Last event 1m48s ago")
	if strings.Contains(out.String(), "Last event 1m48s ago (limit") {
		t.Fatalf("applied the limit to the comparison clock:\n%s", &out)
	}
	p.Comparison.Status = backend.EvidenceUnavailable
	out.Reset()
	printTerminalOverview(&out, before, "scan.json", "")
	checkTerminalDiffText(t, out.String(), "Last event Unknown")
	if strings.Contains(out.String(), "Last event 1m48s ago") {
		t.Fatalf("rendered a value for unavailable evidence:\n%s", &out)
	}
}

func TestTerminalOverviewNamesMixedBlockersAndKeepsOtherSubjects(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, _ := loadTerminalDiffFixture(t, "sentinel")
	before.Findings = append(before.Findings,
		report.Finding{ID: "schema", Class: report.FindingSchemaDrift, Source: "Endpoint", Gates: true},
		report.Finding{ID: "volume", Class: report.FindingVolumeLow, Source: "Endpoint", Gates: true})
	before.Summary.GatedFindings = 3
	before.Sources = append(before.Sources, report.SourceHealth{Name: "OtherSource", Status: "stale"})
	var out bytes.Buffer
	printTerminalOverview(&out, before, "scan.json", "")
	checkTerminalDiffText(t, out.String(), "[ FAIL ] london-edge", "2 more blockers", "OtherSource · no recent events",
		"deadair inspect --producer london-edge scan.json")
	if strings.Count(out.String(), "Blocked by") != 2 || strings.Count(out.String(), "Endpoint") != 2 ||
		strings.LastIndex(out.String(), "Blocked by") > strings.Index(out.String(), "dublin-edge") {
		t.Fatalf("expected both remaining blockers ahead of advisory findings:\n%s", &out)
	}
}

func TestTerminalSummaryFailureUsesJobEvidence(t *testing.T) {
	r := &report.Report{Backend: "sentinel", Policy: &report.PolicySummary{}, Summary: report.Summary{GatedFindings: 1},
		SummaryRuleRuns: []report.SummaryRuleRun{{ID: "night", HealthStatus: "late",
			Rule: backend.DependencyRef{Name: "Nightly rollup"}, Output: backend.DependencyRef{Name: "Audit_CL"}}},
		Findings: []report.Finding{{Class: report.FindingSummaryPipeline, Source: "Audit_CL", Dependency: "night", Gates: true}}}
	var out bytes.Buffer
	printTerminalOverview(&out, r, "saved file.json", "lab")
	checkTerminalDiffText(t, out.String(), "Blocked by late · Nightly rollup → Audit_CL", `deadair inspect --instance lab --all "saved file.json"`)
	if strings.Contains(out.String(), "--source") || strings.Count(out.String(), "Nightly rollup") != 1 {
		t.Fatalf("summary failure should lead to the saved job run:\n%s", &out)
	}
}

func TestTerminalFeedHeadlineDoesNotInventAnOutage(t *testing.T) {
	feed := report.ProducerInvestigation{ProducerHealth: report.ProducerHealth{ID: "gateway"}}
	o := &feed.Observation
	o.Status, o.Basis, o.FreshnessStatus = backend.EvidenceAssessed, backend.FreshnessEventTime, "empty"
	check := func(want string) {
		t.Helper()
		if got := feedHeadline(feed); got != want {
			t.Fatalf("headline = %q, want %q", got, want)
		}
	}
	check("gateway · no events in the window")
	o.Basis = backend.FreshnessIngestionTime
	check("gateway · no arrivals in the window")
	o.Status = backend.EvidenceUnavailable
	check("gateway · freshness unknown")
	o.ExpectedDowntime = true
	check("gateway · maintenance")
	o.ExpectedDowntime = false
	feed.Finding = &report.Finding{Accepted: &report.FindingAcceptance{Status: "active"}}
	check("gateway · risk accepted")
	feed.Finding = nil
	o.Status, o.FreshnessStatus = backend.EvidenceAssessed, "ok"
	check("gateway is current")
	feed.Comparison = &report.SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceUnavailable}
	check("gateway · check event time")
	feed.Comparison = nil
	feed.Recovery = &report.Finding{ID: "confirmed"}
	check("gateway recovered")
}
