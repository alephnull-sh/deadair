package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalSourceReaderList(t *testing.T) {
	s := report.SourceImpact{
		Source: "Events", Status: "stale", FirstCheck: "Check event delivery.",
		Freshness: []report.SourceObservation{
			{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "stale"},
		},
	}
	for i := range 13 {
		rule := report.SourceConsumer{Name: fmt.Sprintf("reader-%02d", i), Severity: "high", Status: "cannot_fire"}
		switch {
		case i >= 7:
			rule.Severity, rule.Status = "low", "consumes_source"
		case i >= 4:
			rule.Severity, rule.Status = "medium", "impaired"
		}
		s.Detections = append(s.Detections, rule)
	}
	r := &report.Report{SourceImpacts: []report.SourceImpact{s}}
	expand := sourceReaderExpansion(r.SourceImpacts, "scan.json", "", s.Source, 79)
	if expand == "" {
		t.Fatal("missing expansion command")
	}
	var out bytes.Buffer
	v := terminalView{w: &out, width: 79}
	printTerminalSourceReaders(v, r, s, expand)
	got := out.String()
	checkTerminalDiffText(t, got, "Event time stale", "13 enabled rules read this source",
		"Cannot fire 4 rules", "Reduced visibility 3 rules", "reader-00 · cannot fire", "reader-03 · cannot fire",
		"More 9 additional rules", "Next Check event delivery.", expand)
	if strings.Contains(got, "reader-04") || strings.Count(got, expand) != 1 || strings.Count(got, "\n") > 24 {
		t.Fatalf("source list did not fit the compact view:\n%s", got)
	}

	out.Reset()
	printTerminalSource(v, r, s)
	checkTerminalDiffText(t, out.String(), "reader-00 · cannot fire", "reader-12", "Next Check event delivery.")
	if strings.Contains(out.String(), expand) {
		t.Fatal("expanded source offered a redundant expansion command")
	}

	for i := range s.Detections {
		s.Detections[i].Status = "cannot_fire"
	}
	out.Reset()
	printTerminalSourceReaders(v, r, s, expand)
	checkTerminalDiffText(t, out.String(), "Cannot fire 13 rules", "reader-00", "reader-03")
	if strings.Contains(out.String(), " · cannot fire") {
		t.Fatal("uniform compact reader list repeated the measured status")
	}

	out.Reset()
	s.Detections = s.Detections[:10]
	printTerminalSourceReaders(v, r, s, expand)
	checkTerminalDiffText(t, out.String(), "reader-09")
	if strings.Contains(out.String(), expand) {
		t.Fatal("short source list offered a redundant expansion command")
	}
}

func TestTerminalSourceReaderListPrioritizesStatusAndKeepsTiming(t *testing.T) {
	s := report.SourceImpact{
		Source: "Events", Status: "ok", FirstCheck: "Check event delivery.",
		IngestLag: &report.IngestLagHealth{Status: backend.EvidenceAssessed, SampleCount: 12, P95Seconds: 420},
		Detections: []report.SourceConsumer{
			{Name: "Ordinary reader", Status: "consumes_source", Severity: "high"},
			{Name: "Failure Z", Status: "cannot_fire", Severity: "medium"},
			{Name: "Failure A", Status: "cannot_fire", Severity: "medium"},
			{RuleID: "timing", Name: "Timing check", Status: "impaired", Severity: "low"},
		},
	}
	for range 7 {
		s.Detections = append(s.Detections, report.SourceConsumer{Name: "Another reader", Status: "consumes_source"})
	}
	s.Detections = append(s.Detections, report.SourceConsumer{Name: "Tail reader", Status: "unassessed"})
	r := &report.Report{
		Producers: []report.ProducerHealth{{ID: "unrelated-feed", Source: "Other"}},
		ImpairedDetections: []report.ImpairedDetection{{
			RuleID: "timing", Reasons: []string{report.ReasonLagBlindWindow},
			LookbackSeconds: 300, IntervalSeconds: 60, LagSources: []string{s.Source},
		}},
	}
	original := slices.Clone(s.Detections)
	const expand = "deadair inspect --verbose --source Events scan.json"
	var out bytes.Buffer
	v := terminalView{w: &out, width: 79}
	printTerminalSourceReaders(v, r, s, expand)
	got := out.String()
	checkTerminalDiffText(t, got, "Failure Z · cannot fire medium Failure A · cannot fire",
		"Timing check · reduced visibility · may miss late events Window 5m lookback",
		"Tail reader · assessment incomplete", "8 additional rules")
	if strings.Contains(got, "Ordinary reader") ||
		strings.Index(got, "Failure A") > strings.Index(got, "Timing check") ||
		strings.Index(got, "Timing check") > strings.Index(got, "Tail reader") {
		t.Fatalf("unexpected reader order:\n%s", got)
	}

	out.Reset()
	r.Producers = append(r.Producers, report.ProducerHealth{ID: "expected-feed", Source: s.Source})
	s.IngestLag = nil
	v.colors = true
	printTerminalSourceReaders(v, r, s, expand)
	got = out.String()
	checkTerminalRoleStyle(t, got, "Assessment incomplete", toneWarning)
	got = terminalRoleStyles.ReplaceAllString(got, "")
	checkTerminalDiffText(t, got, "CURRENT", "Failure Z · cannot fire", "Failure A · cannot fire",
		"Assessment incomplete 1 rule", "10 additional rules", "Next Check event delivery.")
	if strings.Contains(got, "Timing check") || strings.Contains(got, "Tail reader") {
		t.Fatalf("expected two examples alongside the expected feed:\n%s", got)
	}
	if !slices.Equal(s.Detections, original) {
		t.Fatal("compact rendering reordered the report")
	}

	out.Reset()
	v.colors = false
	printTerminalSource(v, r, s)
	got = out.String()
	checkTerminalDiffText(t, got, "Ordinary reader medium Failure Z · cannot fire", "Timing check", "Tail reader")
	if strings.Contains(got, expand) {
		t.Fatal("verbose output included the expansion hint")
	}
}

func TestTerminalSourceReaderExpansionUsesSafeExactArguments(t *testing.T) {
	sources := []report.SourceImpact{
		{Source: "Events"}, {Source: "events"}, {Source: "Audit logs"}, {Source: "Literal $"},
	}
	for _, tc := range []struct{ path, instance, source, want string }{
		{"scan.json", "", "Events", "deadair inspect --verbose --source Events scan.json"},
		{"-scan.json", "Lab east", "AUDIT LOGS", `deadair inspect --instance "Lab east" --verbose --source "Audit logs" -- -scan.json`},
		{"scan.json", "", "EVENTS", ""},
		{"scan.json", "", "Missing", ""},
		{"scan.json", "", "Literal $", ""},
		{"scan$.json", "", "Events", ""},
		{"scan.json", "Lab $", "Events", ""},
	} {
		if got := sourceReaderExpansion(sources, tc.path, tc.instance, tc.source, 96); got != tc.want {
			t.Errorf("expansion for %q, %q, %q = %q, want %q", tc.path, tc.instance, tc.source, got, tc.want)
		}
	}
	long := "logs-windows.sysmon_operational-use1"
	sources = append(sources, report.SourceImpact{Source: long})
	if got, want := sourceReaderExpansion(sources, "scan.json", "", long, 79), "deadair inspect -v --source "+long+" scan.json"; got != want {
		t.Errorf("narrow expansion = %q, want %q", got, want)
	}
}

func TestTerminalSourceInspectVerboseFlag(t *testing.T) {
	r := report.Report{
		SchemaVersion: report.ReportSchemaVersion, Backend: "elastic",
		SourceImpacts: []report.SourceImpact{{Source: "Events", Status: "ok"}},
		Producers:     []report.ProducerHealth{{ID: "example-feed", Source: "Events"}},
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := runInspect(args, &out, &stderr); code != report.ExitHealthy {
			t.Fatalf("inspect %v exited %d: %s", args, code, &stderr)
		}
		return out.String()
	}
	if got, want := run(path, "--verbose"), run("--all", path); got != want {
		t.Errorf("verbose overview = %q, want %q", got, want)
	}
	if got, want := run(path, "-v"), run("--all", path); got != want {
		t.Errorf("short verbose overview = %q, want %q", got, want)
	}
	for _, selection := range [][]string{{"--source", "Events"}, {"--producer", "example-feed"}} {
		if got, want := run(append([]string{path, "--verbose"}, selection...)...), run(append([]string{path}, selection...)...); got != want {
			t.Errorf("piped verbose detail for %v = %q, want %q", selection, got, want)
		}
	}
	var help bytes.Buffer
	inspectUsage(&help)
	if !strings.Contains(help.String(), "deadair inspect --verbose --source") || !strings.Contains(help.String(), "-v, --verbose") {
		t.Error("inspect help is missing the expansion command or its short flag")
	}
}
