package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	redactpkg "github.com/alephnull-sh/deadair/internal/redact"
)

func TestScaleReportGateBackwardCompatibility(t *testing.T) {
	data, err := os.ReadFile("../../docs/examples/scale/scan.json")
	if err != nil {
		t.Fatalf("reading scale example: %v", err)
	}
	var legacy Report
	if err := json.Unmarshal(data, &legacy); err != nil {
		t.Fatalf("unmarshaling scale example: %v", err)
	}
	if legacy.Policy != nil {
		t.Fatalf("expected scale example to have no custom policy")
	}

	// Build a v1.1-style report with identical telemetry and persisted Gates flags.
	var current Report
	if err := json.Unmarshal(data, &current); err != nil {
		t.Fatal(err)
	}
	current.Summary.GatedFindings = 0
	for i := range current.Findings {
		current.Findings[i].Gates = current.FindingGates(current.Findings[i])
		if current.Findings[i].Gates {
			current.Summary.GatedFindings++
		}
	}

	if got := legacy.EffectiveGatedFindings(); got != 269 {
		t.Fatalf("legacy EffectiveGatedFindings() = %d, want 269", got)
	}
	if got := current.EffectiveGatedFindings(); got != 269 || current.Summary.GatedFindings != 269 {
		t.Fatalf("current gated counts = %d / %d, want 269", got, current.Summary.GatedFindings)
	}
	if legacy.Outcome() != OutcomeBlocked || current.Outcome() != OutcomeBlocked {
		t.Fatalf("outcomes = %q / %q, want %q", legacy.Outcome(), current.Outcome(), OutcomeBlocked)
	}

	// Backward compatibility criterion: identical telemetry must produce 0 regressions
	// across original vs original, original vs v1.1, and v1.1 vs v1.1.
	for _, pair := range []struct {
		name         string
		older, newer *Report
	}{
		{"legacy vs legacy", &legacy, &legacy},
		{"legacy vs current", &legacy, &current},
		{"current vs current", &current, &current},
	} {
		t.Run(pair.name, func(t *testing.T) {
			diff, err := Diff(pair.older, pair.newer)
			if err != nil {
				t.Fatalf("Diff failed: %v", err)
			}
			if diff.Regressions() != 0 || len(diff.NewlyGatedFindings) != 0 || len(diff.NoLongerGated) != 0 {
				t.Fatalf("false gate regressions: regressions=%d newly_gated=%d no_longer_gated=%d",
					diff.Regressions(), len(diff.NewlyGatedFindings), len(diff.NoLongerGated))
			}
		})
	}

	// Real regression on top of a legacy v1.0.0 baseline must still be caught.
	withRegression := current
	withRegression.Findings = append(append([]Finding(nil), current.Findings...), Finding{
		ID:       "finding-brand-new-dead",
		Class:    FindingDead,
		Reason:   ReasonDisconnected,
		RuleID:   "new-dead-rule",
		RuleName: "New Dead Rule",
		Severity: "high",
		Gates:    true,
	})
	diff, err := Diff(&legacy, &withRegression)
	if err != nil {
		t.Fatalf("Diff with real regression failed: %v", err)
	}
	if diff.Regressions() != 1 || len(diff.NewFindings) != 1 {
		t.Fatalf("real regression diff = %+v, want 1 regression", diff)
	}

	// SARIF on legacy v1.0.0 report must emit error + gates=true for dead detections.
	sarifBytes, err := legacy.SARIFBytes(SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var sarif sarifLog
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatal(err)
	}
	deadErrors := 0
	for _, res := range sarif.Runs[0].Results {
		if strings.HasPrefix(res.RuleID, "deadair/dead-detection/") {
			if res.Level != "error" || res.Properties["gates"] != true {
				t.Fatalf("legacy dead SARIF result = %+v, want error with gates=true", res)
			}
			deadErrors++
		}
	}
	if deadErrors != 235 {
		t.Fatalf("legacy dead SARIF errors = %d, want 235", deadErrors)
	}

	// GitHub summary on legacy 500-rule report must show ranked Where to start,
	// Sysmon first with 200 affected, and never mislabel blockers as info.
	md := legacy.GitHubSummaryMarkdown(GitHubOptions{})
	for _, want := range []string{
		"### ✗ deadair · Detection coverage",
		"**Blocked** · 500 enabled · 235 cannot fire · 29 impaired · 269 gated findings",
		"#### Where to start",
		"| 200 | `logs-windows.sysmon_operational-use1` |",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("scale GitHub summary missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "| info |") {
		t.Fatalf("scale GitHub summary mislabeled findings as info:\n%s", md)
	}

	// Redacted copy must still rank the 200 Sysmon failures under a single pseudonym
	// without leaking raw source or rule names.
	var redacted Report
	if err := json.Unmarshal(data, &redacted); err != nil {
		t.Fatal(err)
	}
	redacted.RedactWith(redactpkg.Default())
	rows, ungrouped := redacted.RankedOverviewInputs()
	if len(rows) != 7 || ungrouped != 0 || rows[0].Dead != 200 || !strings.HasPrefix(rows[0].Input, "src-") {
		t.Fatalf("redacted RankedOverviewInputs = (%d rows, %d ungrouped, lead=%+v), want 7 rows with 200 on src-*",
			len(rows), ungrouped, rows)
	}
	redactedMD := redacted.GitHubSummaryMarkdown(GitHubOptions{})
	if !strings.Contains(redactedMD, "#### Where to start") || !strings.Contains(redactedMD, "| 200 | `src-") {
		t.Fatalf("redacted GitHub summary missing ranked group:\n%s", redactedMD)
	}
	for _, leak := range []string{"sysmon", "logs-windows", "auditd"} {
		if strings.Contains(strings.ToLower(redactedMD), leak) {
			t.Fatalf("redacted GitHub summary leaked %q:\n%s", leak, redactedMD)
		}
	}
}

func TestSentinelBeforeGitHubSummaryShowsExpectedFeeds(t *testing.T) {
	data, err := os.ReadFile("../../docs/examples/sentinel/before.json")
	if err != nil {
		t.Fatalf("reading sentinel example: %v", err)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	md := r.GitHubSummaryMarkdown(GitHubOptions{})
	for _, want := range []string{
		"#### Expected feeds",
		"`london-edge`",
		"| Blocked |",
		"`dublin-edge`",
		"Field loss · SourceIP 0/20",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("sentinel GitHub summary missing %q:\n%s", want, md)
		}
	}
}
