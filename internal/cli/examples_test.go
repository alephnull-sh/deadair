package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/report"
)

func TestQuickStartExamples(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "examples")
	const rule = "Sysmon registry run-key modification"
	checkExampleOutput(t, []string{"inspect", "--rule", rule, filepath.Join(dir, "sample-report.json")},
		[]string{rule, "no matching source", "winlogbeat-sysmon-*"}, "")

	policy, err := report.LoadPolicy(filepath.Join(dir, "sentinel", "feed-policy.json"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{report.FindingDead, report.FindingImpaired, report.FindingSourceDegraded,
		report.FindingVolumeLow, report.FindingSchemaDrift, report.FindingProducerStale} {
		if !slices.Contains(policy.GateClasses, class) {
			t.Errorf("Sentinel starter policy does not gate %s", class)
		}
	}
}

func TestScaleExample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "scale", "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	rows, other := rankedInputs(&r)
	if r.Summary.EnabledRules != 500 || len(r.DeadDetections) != 235 || len(rows) != 7 || other != 0 {
		t.Fatalf("scale example has %d rules, %d dead, %d groups, %d ungrouped",
			r.Summary.EnabledRules, len(r.DeadDetections), len(rows), other)
	}
	if rows[0].Input != "logs-windows.sysmon_operational-use1" || rows[0].Dead != 200 {
		t.Errorf("expected 200 failures on Sysmon first, got %q with %d", rows[0].Input, rows[0].Dead)
	}
}

func TestReplaySavedExamples(t *testing.T) {
	for _, example := range []struct {
		backends                     []string
		source, staleFeed, fieldFeed string
		fieldBefore, fieldAfter      string
		fieldChanges                 []string
	}{
		{
			backends: []string{"sentinel"},
			source:   "CommonSecurityLog", staleFeed: "london-edge", fieldFeed: "dublin-edge",
			fieldBefore:  "SourceIP had a value in 0 of 20 events",
			fieldAfter:   "SourceIP had a value in 80 of 100 events",
			fieldChanges: []string{"0/20 with a value → 80/100 with a value", "meets 80% minimum"},
		},
		{
			backends: []string{"elastic", "opensearch"},
			source:   "deadair-it-sysmon-process", staleFeed: "pack-ws-017", fieldFeed: "dispatch-ws-023",
			fieldBefore:  "process.command_line was indexed in 5 of 20 documents",
			fieldAfter:   "process.command_line was indexed in 20 of 20 documents",
			fieldChanges: []string{"5/20 indexed → 20/20 indexed", "no sample → 20/20 indexed", "meets 90% minimum"},
		},
	} {
		for _, name := range example.backends {
			t.Run(name, func(t *testing.T) {
				dir := filepath.Join("..", "..", "docs", "examples", name)
				before, after := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json")
				if _, err := report.LoadPolicy(filepath.Join(dir, "policy.json"), time.Time{}); err != nil {
					t.Fatal(err)
				}

				staleFeed := example.staleFeed + " · " + example.source
				fieldFeed := example.fieldFeed + " · " + example.source
				checkExampleOutput(t, []string{"inspect", before}, []string{
					"Gate failed on 1 finding", "GATE · " + staleFeed, "ADVISORY · " + fieldFeed, example.fieldBefore,
				}, "")
				checkExampleOutput(t, []string{"inspect", after}, []string{"Gate passed"}, "Gate failed")
				checkExampleOutput(t, []string{"inspect", after, "--producer", example.fieldFeed}, []string{
					fieldFeed, example.fieldAfter,
				}, staleFeed)

				wantDiff := append([]string{"Field coverage · advisory", "recovered feed: " + staleFeed}, example.fieldChanges...)
				if name == "sentinel" {
					wantDiff = append(wantDiff, "Latest scan · 3 rules may miss late events")
					const rule = "Outbound denies by source IP in London"
					checkExampleOutput(t, []string{"inspect", before, "--rule", rule}, []string{
						"Source: CommonSecurityLog (event time · ok", "Filtered slice on CommonSecurityLog: event time · stale",
						"GATE · " + staleFeed,
					}, fieldFeed)
					checkExampleOutput(t, []string{"inspect", after, "--rule", rule}, []string{
						rule + " — reduced visibility", "Ingest lag: p95", "RECOVERED FEED · " + staleFeed,
					}, fieldFeed)
				}
				checkExampleOutput(t, []string{"diff", before, after}, wantDiff, "recovered feed: "+fieldFeed)
			})
		}
	}
}

func checkExampleOutput(t *testing.T, args, want []string, omit string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != report.ExitHealthy {
		t.Fatalf("%v exit = %d; stderr = %s", args, code, stderr.String())
	}
	output := strings.Join(strings.Fields(stdout.String()), " ")
	for _, text := range want {
		if !strings.Contains(output, text) {
			t.Errorf("%v missing %q in:\n%s", args, text, stdout.String())
		}
	}
	if omit != "" && strings.Contains(output, omit) {
		t.Errorf("%v unexpectedly includes %q in:\n%s", args, omit, stdout.String())
	}
}
