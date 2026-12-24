package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalDiffSavedExamples(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	for _, example := range []struct {
		name string
		want []string
	}{
		{"sentinel", []string{
			"Recovered london-edge · event age 1h0m25s → 2m10s (limit 15m)",
			"Advisory SourceIP nonempty · minimum 80%", "Target met dublin-edge · 0% (0/20) → 80% (80/100)",
			"Still open 3 rules may miss late events", "p95 59m12s vs 25m window overlap",
			"See rules deadair inspect --source CommonSecurityLog after.json"}},
		{"elastic", []string{"Recovered pack-ws-017 · event age", "(limit 30m)",
			"Advisory process.command_line indexed · minimum 90%",
			"Target met dispatch-ws-023 · 25% (5/20) → 100% (20/20)",
			"Target met pack-ws-017 · No sample → 100% (20/20)", "ingest lag incomplete", "Check recent documents for @timestamp and event.ingested."}},
		{"opensearch", []string{"Recovered pack-ws-017 · event age", "(limit 30m)",
			"Advisory process.command_line indexed · minimum 90%",
			"Target met dispatch-ws-023 · 25% (5/20) → 100% (20/20)",
			"Target met pack-ws-017 · No sample → 100% (20/20)", "rule-declared fields unavailable", "ingest lag unavailable"}},
	} {
		t.Run(example.name, func(t *testing.T) {
			before, after := loadTerminalDiffFixture(t, example.name)
			output := renderTerminalDiff(t, before, after)
			checkTerminalDiffText(t, output, append(example.want,
				diffScanSpan(before.GeneratedAt, after.GeneratedAt),
				"[ PASS ]", "No blockers remain", "Next")...)
			if strings.Index(output, "Recovered") > strings.Index(output, "Target met") {
				t.Fatalf("freshness recovery should precede advisory changes:\n%s", output)
			}
			lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
			if len(lines) > 12 {
				t.Errorf("got %d lines, want at most 12:\n%s", len(lines), output)
			}
			for _, line := range lines {
				if n := terminalColumns(line); n > 80 {
					t.Errorf("line uses %d columns: %q", n, line)
				}
			}
			t.Log("\n" + output)
		})
	}
}

func TestDiffScanSpanKeepsDistinctScansReadable(t *testing.T) {
	start := time.Date(2026, 1, 30, 14, 20, 21, 123000000, time.FixedZone("lab", 3600))
	for _, check := range []struct {
		delta time.Duration
		want  string
	}{
		{time.Millisecond, "13:20:21.123 → 13:20:21.124 UTC"},
		{time.Second, "13:20:21 → 13:20:22 UTC"},
		{time.Minute, "13:20 → 13:21 UTC"},
		{24 * time.Hour, "2026-01-30 13:20 → 2026-01-31 13:20 UTC"},
	} {
		if got := diffScanSpan(start, start.Add(check.delta)); got != check.want {
			t.Errorf("elapsed %v: got %q, want %q", check.delta, got, check.want)
		}
	}
}

func TestTerminalDiffShowsWhichFilterChanged(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, after := loadTerminalDiffFixture(t, "sentinel")
	filter := report.FilteredActivityChange{
		Before: report.RuleSourceFreshness{FreshnessStatus: "stale"},
		After:  report.RuleSourceFreshness{RuleName: "DNS query", Source: "DnsEvents", FreshnessStatus: "ok"},
		Clock:  backend.FreshnessEventTime,
	}
	var out bytes.Buffer
	d := &report.DiffResult{FilteredActivityChanges: []report.FilteredActivityChange{filter}}
	printTerminalDiff(&out, d, before, after, "after.json")
	checkTerminalDiffText(t, out.String(), "Filter Advisory · DNS query → DnsEvents · event time · stale → current", "filter identity unverified")
	out.Reset()
	d.FilteredActivityChanges[0].RecoveredProducer = "dns"
	printTerminalDiff(&out, d, before, after, "after.json")
	if strings.Contains(out.String(), "DNS query") {
		t.Fatal("repeated the producer recovery as a separate filter change")
	}
}

func TestNarrowDiffKeepsIdentifiersAndAgesWhole(t *testing.T) {
	for _, tc := range []struct {
		name, columns string
		want          []string
	}{
		{"elastic", "70", []string{"dispatch-ws-023", "process.command_line"}},
		{"sentinel", "50", []string{"london-edge", "dublin-edge", "1h0m25s", "2m10s"}},
	} {
		t.Setenv("COLUMNS", tc.columns)
		before, after := loadTerminalDiffFixture(t, tc.name)
		out := renderTerminalDiff(t, before, after)
		for _, word := range tc.want {
			if !strings.Contains(out, word) {
				t.Errorf("split %q at %s columns:\n%s", word, tc.columns, out)
			}
		}
	}
}

func TestTerminalDiffKeepsOpenGatesAndUnverifiedRecoveriesVisible(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, after := loadTerminalDiffFixture(t, "sentinel")
	t.Run("unchanged active gate", func(t *testing.T) {
		output := renderTerminalDiff(t, before, before)
		checkTerminalDiffText(t, output, "[ FAIL ]", "1 active failure", "no new failures", "No changes",
			"Blocked by london-edge · event age 1h0m25s (limit 15m)", "Next Check the collector",
			"deadair inspect --producer london-edge after.json")
		if strings.Index(output, "london-edge") > strings.Index(output, "dublin-edge") || strings.Count(output, "1h0m25s") != 1 {
			t.Fatalf("the blocker should be first and shown once:\n%s", output)
		}
	})
	t.Run("recovery evidence unavailable", func(t *testing.T) {
		london := diffProducer(after, report.Finding{Dependency: "london-edge", Source: "CommonSecurityLog"})
		london.Observation.Status = backend.EvidenceUnavailable
		output := renderTerminalDiff(t, before, after)
		checkTerminalDiffText(t, output, "[ UNVERIFIED ]", "london-edge · event age 1h0m25s → Unverified",
			"1 recovery unverified", "Keep unverified cases open and rescan.")
		if strings.Contains(output, "Recovered") || strings.Contains(output, "[ PASS ]") {
			t.Errorf("unverified recovery is presented as fixed:\n%s", output)
		}
	})
}

func TestTerminalDiffFieldThresholdStaysAdvisory(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	for _, tc := range []struct {
		name, verdict, row string
		status             backend.EvidenceStatus
		value              int64
	}{
		{"below", "below_threshold", "Below target dublin-edge · 100% (20/20) → 0% (0/100)", backend.EvidenceAssessed, 0},
		{"unknown", "unknown", "Unverified dublin-edge · 100% (20/20) → Unverified", backend.EvidenceUnavailable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := loadTerminalDiffFixture(t, "sentinel")
			feed := report.Finding{Dependency: "dublin-edge", Source: "CommonSecurityLog"}
			old, next := diffProducer(before, feed).FieldPresence, diffProducer(after, feed).FieldPresence
			old.Verdict, old.WithValue = "within_threshold", 20
			next.Verdict, next.Status, next.WithValue = tc.verdict, tc.status, tc.value
			output := renderTerminalDiff(t, before, after)
			checkTerminalDiffText(t, output, tc.row, "[ PASS ]", "Advisory SourceIP nonempty · minimum 80%")
		})
	}
}

func TestTerminalDiffShowsNonFeedChanges(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, after := loadTerminalDiffFixture(t, "elastic")
	after.Findings = append(after.Findings, report.Finding{
		ID: "schema-change", Class: report.FindingSchemaDrift, Source: "sysmon", Gates: true,
	})
	after.Summary.GatedFindings++
	after.Sources = append(after.Sources, report.SourceHealth{Name: "new-audit"})
	output := renderTerminalDiff(t, before, after)
	checkTerminalDiffText(t, output, "[ FAIL ]", "1 new failure",
		"New failure sysmon · schema changed", "1 source added",
		"1 active failure", "Review the changed field mapping and recent integration updates.")
}

func TestTerminalDiffNeverHidesNewGateBehindRepairs(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, after := loadTerminalDiffFixture(t, "sentinel")
	d, err := report.Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.ProducerRecoveries) != 1 {
		t.Fatal("expected a single feed recovery")
	}
	recovery := d.ProducerRecoveries[0]
	for i := range 6 {
		id := fmt.Sprintf("other-%d", i)
		recovery.FindingID, recovery.ID = id, id
		d.ProducerRecoveries = append(d.ProducerRecoveries, recovery)
		d.RecoveredFindings = append(d.RecoveredFindings, report.Finding{Class: report.FindingProducerStale, ID: id, Dependency: id})
	}
	d.NewFindings = append(d.NewFindings, report.Finding{
		Class: report.FindingProducerStale, ID: "new", Source: "CommonSecurityLog", Dependency: "dublin-edge", Gates: true,
	})
	d.RegressionFindings = 1
	var out bytes.Buffer
	printTerminalDiff(&out, d, before, after, "after.json")
	checkTerminalDiffText(t, out.String(), "New failure dublin-edge", "2 more confirmed recoveries")
	if strings.Index(out.String(), "New failure") > strings.Index(out.String(), "Recovered") {
		t.Fatalf("repairs took priority over a new failure:\n%s", out.String())
	}
}

func TestTerminalDiffDistinguishesMaintenanceFromFailure(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	for _, wasGated := range []bool{false, true} {
		before, _ := loadTerminalDiffFixture(t, "sentinel")
		after, _ := loadTerminalDiffFixture(t, "sentinel")
		f := report.Finding{ID: "feed", Class: report.FindingProducerStale, Source: "CommonSecurityLog", Dependency: "london-edge", Gates: true}
		before.Findings = nil
		if wasGated {
			before.Findings = []report.Finding{f}
		}
		f.Gates, f.Suppressed = false, true
		after.Findings = []report.Finding{f}
		after.Summary.GatedFindings = 0
		diffProducer(after, f).Observation.ExpectedDowntime = true
		output := renderTerminalDiff(t, before, after)
		checkTerminalDiffText(t, output, "Maintenance london-edge", "Suppressed", "[ PASS ]", "No blockers remain")
	}
}

func loadTerminalDiffFixture(t *testing.T, name string) (before, after *report.Report) {
	t.Helper()
	load := func(file string) *report.Report {
		t.Helper()
		var r report.Report
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", name, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	return load("before.json"), load("after.json")
}

func renderTerminalDiff(t *testing.T, before, after *report.Report) string {
	t.Helper()
	d, err := report.Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printTerminalDiff(&out, d, before, after, "after.json")
	return out.String()
}

func checkTerminalDiffText(t *testing.T, output string, want ...string) {
	t.Helper()
	normalized := strings.Join(strings.Fields(output), " ")
	for _, s := range want {
		if !strings.Contains(normalized, s) {
			t.Errorf("missing %q in:\n%s", s, output)
		}
	}
}

func TestTerminalDiffMixedPersistentAndNewBlocker(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	before, after := loadTerminalDiffFixture(t, "sentinel")
	old := report.Finding{ID: "schema-change", Class: report.FindingSchemaDrift, Source: "Archive", Gates: true}
	before.Findings = append(before.Findings, old)
	after.Findings = append(after.Findings, old, report.Finding{ID: "new-volume", Class: report.FindingVolumeLow, Source: "Linux", Gates: true})
	before.Summary.GatedFindings, after.Summary.GatedFindings = 2, 2
	got := renderTerminalDiff(t, before, after)
	checkTerminalDiffText(t, got, "[ FAIL ]", "1 new failure", "2 active failures", "Blocked by Archive", "New failure Linux", "Recovered london-edge")
	if strings.Index(got, "Blocked by Archive") > strings.Index(got, "Recovered") {
		t.Fatalf("repair hid a persistent failure:\n%s", got)
	}
}

func TestTerminalDiffFieldShare(t *testing.T) {
	for _, tc := range []struct {
		with, total   int64
		verdict, want string
	}{
		{0, 0, "insufficient_data", "No sample"},
		{1, 1, "insufficient_data", "Small sample (1/1)"},
		{3, 2, "within_threshold", "Unverified"},
		{0, 20, "below_threshold", "0% (0/20)"},
		{1, 10000, "below_threshold", "<0.1% (1/10000)"},
		{9999, 10000, "within_threshold", ">99.9% (9999/10000)"},
		{7999, 10000, "below_threshold", "<80% (7999/10000)"},
		{80, 100, "within_threshold", "80% (80/100)"},
		{2, 3, "below_threshold", "66.7% (2/3)"},
		{20, 20, "unknown", "Unverified"},
	} {
		f := report.FieldPresenceHealth{WithValue: tc.with, Events: tc.total, Verdict: tc.verdict, Status: backend.EvidenceAssessed, MinPercent: 80}
		if got := fieldShare(f); got != tc.want {
			t.Errorf("fieldShare = %q, want %q", got, tc.want)
		}
	}
}

func TestTerminalDiffSkipsInapplicableHints(t *testing.T) {
	before, after := loadTerminalDiffFixture(t, "sentinel")
	d, err := report.Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"bad$.json", "after.json"} {
		if path == "after.json" {
			after.SourceImpacts = nil
		}
		var out bytes.Buffer
		printTerminalDiff(&out, d, before, after, path)
		if strings.Contains(out.String(), "deadair inspect") || strings.Contains(out.String(), "See rules") {
			t.Errorf("suggested a command without a safe path and source record:\n%s", &out)
		}
	}
}
