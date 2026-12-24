package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	redactpkg "github.com/alephnull-sh/deadair/internal/redact"
)

func TestGitHubSummaryCandidateAndGFMSecurity(t *testing.T) {
	r := &Report{
		SchemaVersion: ReportSchemaVersion,
		GeneratedAt:   time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Backend:       "elastic",
		Scope:         ScanScope{Mode: "candidate", CandidateRuleIDs: []string{"r1", "r2", "r3"}},
		Summary: Summary{
			EnabledRules:   3,
			DeadDetections: 1,
			UnmappedRules:  1,
		},
		DeadDetections: []DeadDetection{{
			ID:       "r1",
			RuleID:   "r1",
			Name:     `Encoded | PowerShell \| <img src=x onerror=1> [click](https://evil.example)`,
			Reason:   ReasonDisconnected,
			Severity: "high",
			Patterns: []string{"logs-windows.sysmon_operational-*"},
		}},
		UnmappedRules: []RuleRef{{
			ID:               "r2",
			RuleID:           "r2",
			Name:             "Suspicious Signin",
			AssessmentStatus: backend.ResolutionUnavailable,
			Detail:           "SigninLogs freshness could not be established.\n::add-mask::secret",
		}},
		Findings: []Finding{{
			ID:       "finding-1",
			Class:    FindingDead,
			Reason:   ReasonDisconnected,
			RuleID:   "r1",
			RuleName: `Encoded | PowerShell \| <img src=x onerror=1> [click](https://evil.example)`,
			Severity: "high",
			Gates:    true,
		}},
	}
	locs := map[string]RuleLocation{
		"r1": {Path: "detections/windows/encoded-powershell.yml", InputLine: 14},
		"r2": {Path: "detections/azure/suspicious-signin.yml", RuleLine: 0},
	}

	md := r.GitHubSummaryMarkdown(GitHubOptions{
		RuleSourceLocations:    locs,
		DiscloseCandidatePaths: true,
	})
	for _, want := range []string{
		"### ! deadair · Detection coverage",
		"**Incomplete** · 3 rules checked · 1 passed · 1 blocked · 1 unverified",
		"`detections/windows/encoded-powershell.yml:14`",
		"`detections/azure/suspicious-signin.yml`",
		"| BLOCKED |",
		"| UNVERIFIED |",
		"Expected `logs-windows.sysmon_operational-*`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("candidate summary missing %q:\n%s", want, md)
		}
	}
	for _, forbidden := range []string{"<img", "[click](https://evil.example)", "suspicious-signin.yml:1`", "\n::add-mask::"} {
		if strings.Contains(md, forbidden) {
			t.Fatalf("candidate summary contained unsafe/misleading substring %q:\n%s", forbidden, md)
		}
	}
	// Verify every table row has the exact same column count (no pipe breakout).
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| ") {
			unescaped := strings.ReplaceAll(strings.ReplaceAll(line, `\\`, ""), `\|`, "")
			if strings.Count(unescaped, "|") != 5 {
				t.Fatalf("table row broke GFM column boundaries: %q", line)
			}
		}
	}

	// Verify redacted mode with independent path disclosure keeps repo paths while
	// redacting all SIEM names and rule names.
	redactor := redactpkg.Default()
	r.RedactWith(redactor)
	redactedLocs := map[string]RuleLocation{
		redactor.Value("rule", "r1"): locs["r1"],
		redactor.Value("rule", "r2"): locs["r2"],
	}
	redactedWithPaths := r.GitHubSummaryMarkdown(GitHubOptions{
		RuleSourceLocations:    redactedLocs,
		DiscloseCandidatePaths: true,
	})
	if !strings.Contains(redactedWithPaths, "`detections/windows/encoded-powershell.yml:14`") {
		t.Fatalf("redacted summary with DiscloseCandidatePaths omitted candidate path:\n%s", redactedWithPaths)
	}
	for _, leak := range []string{"logs-windows.sysmon_operational-*", "SigninLogs", "Encoded"} {
		if strings.Contains(redactedWithPaths, leak) {
			t.Fatalf("redacted summary leaked %q:\n%s", leak, redactedWithPaths)
		}
	}

	redactedNoPaths := r.GitHubSummaryMarkdown(GitHubOptions{
		RuleSourceLocations:    redactedLocs,
		DiscloseCandidatePaths: false,
	})
	if strings.Contains(redactedNoPaths, "detections/windows/encoded-powershell.yml") {
		t.Fatalf("redacted summary without DiscloseCandidatePaths leaked candidate path:\n%s", redactedNoPaths)
	}
}

func TestGitHubAnnotationsPrecisionAndEscaping(t *testing.T) {
	r := &Report{
		Backend: "elastic",
		Scope:   ScanScope{Mode: "candidate", CandidateRuleIDs: []string{"exact", "file-only", "adv"}},
		Findings: []Finding{
			{
				ID:       "f-exact",
				Class:    FindingDead,
				Reason:   ReasonDisconnected,
				RuleID:   "exact",
				RuleName: "Rule: 100%, line\nbreak",
				Severity: "high",
				Gates:    true,
			},
			{
				ID:       "f-file",
				Class:    FindingDead,
				Reason:   ReasonStarved,
				RuleID:   "file-only",
				RuleName: "File Only Rule",
				Severity: "medium",
				Gates:    true,
			},
			{
				ID:         "f-adv",
				Class:      FindingImpaired,
				Reason:     ReasonMissingFields,
				RuleID:     "adv",
				RuleName:   "Advisory Field",
				Dependency: "process.command_line",
				Gates:      false,
			},
		},
		Policy: &PolicySummary{Version: 1, GateClasses: []string{FindingDead}},
	}
	locs := map[string]RuleLocation{
		"exact":     {Path: "detections/win100%,a.json", InputLine: 23},
		"file-only": {Path: "detections/no-line.json"},
		"adv":       {Path: "detections/fields.json", InputLine: 10, FieldsLine: 31},
	}

	lines := r.GitHubAnnotations(GitHubOptions{
		RuleSourceLocations:    locs,
		DiscloseCandidatePaths: true,
	})
	if len(lines) != 3 {
		t.Fatalf("annotations = %#v, want 3 lines", lines)
	}
	if !strings.HasPrefix(lines[0], "::error file=detections/win100%25%2Ca.json,line=23,title=") {
		t.Errorf("exact annotation = %q", lines[0])
	}
	if strings.Contains(lines[0], "\n") || !strings.Contains(lines[0], "100%25, line%0Abreak") {
		t.Errorf("annotation message not workflow-escaped: %q", lines[0])
	}
	if got := escapeWorkflowProperty("a:b,c%d\re\nf"); got != "a%3Ab%2Cc%25d%0De%0Af" {
		t.Errorf("escapeWorkflowProperty() = %q, want a%%3Ab%%2Cc%%25d%%0De%%0Af", got)
	}
	// File-only finding MUST NOT emit line=1.
	if !strings.HasPrefix(lines[1], "::error file=detections/no-line.json,title=") || strings.Contains(lines[1], ",line=") {
		t.Errorf("file-only annotation emitted misleading line: %q", lines[1])
	}
	// Missing-fields finding should anchor to FieldsLine (31), not InputLine (10).
	if !strings.HasPrefix(lines[2], "::warning file=detections/fields.json,line=31,title=") {
		t.Errorf("missing-fields annotation did not anchor to FieldsLine=31: %q", lines[2])
	}
}

func TestWriteGitHubOutputsAndSummaryAppendToEnvFiles(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "github_output")
	sumFile := filepath.Join(dir, "step_summary")
	if err := os.WriteFile(outFile, []byte("prior=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sumFile, []byte("## Existing step\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_OUTPUT", outFile)
	t.Setenv("GITHUB_STEP_SUMMARY", sumFile)

	r := &Report{
		Backend: "sentinel",
		Scope:   ScanScope{Mode: "installed"},
		Summary: Summary{EnabledRules: 10, Sources: 2, DeadDetections: 1, ImpairedDetections: 2},
		Findings: []Finding{
			{ID: "f1", Class: FindingDead, RuleID: "r1", RuleName: "R1", Gates: true},
			{ID: "f2", Class: FindingImpaired, RuleID: "r2", RuleName: "R2", Gates: true},
		},
	}
	opts := GitHubOptions{ReportPath: "/tmp/report.json", SARIFPath: "/tmp/out.sarif"}
	if err := r.WriteGitHubOutputs(outFile, opts); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteGitHubSummary(sumFile, opts); err != nil {
		t.Fatal(err)
	}

	gotOut, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"prior=1\n",
		"outcome=blocked\n",
		"exit-code=1\n",
		"dead-count=1\n",
		"impaired-count=2\n",
		"gated-findings=2\n",
		"report-path=/tmp/report.json\n",
		"sarif-path=/tmp/out.sarif\n",
	} {
		if !strings.Contains(string(gotOut), want) {
			t.Fatalf("GITHUB_OUTPUT missing %q:\n%s", want, gotOut)
		}
	}

	gotSum, err := os.ReadFile(sumFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotSum), "## Existing step") || !strings.Contains(string(gotSum), "### ✗ deadair · Detection coverage") {
		t.Fatalf("GITHUB_STEP_SUMMARY did not append cleanly:\n%s", gotSum)
	}
}
