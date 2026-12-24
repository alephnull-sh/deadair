package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalLagSentinelExamples(t *testing.T) {
	for _, tc := range []struct {
		file, delay string
	}{
		{"before.json", "59m27s"},
		{"after.json", "59m12s"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("../../docs/examples/sentinel", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			want := "3 rules may miss late events · p95 " + tc.delay + " vs 25m window overlap"
			if got := terminalLagIssue(&r).summary; got != want {
				t.Fatalf("summary = %q, want %q", got, want)
			}
		})
	}
}

func TestTerminalLagEmpty(t *testing.T) {
	for _, r := range []*report.Report{
		nil,
		{},
		{ImpairedDetections: []report.ImpairedDetection{{Reasons: []string{report.ReasonMissingFields}}}},
	} {
		if got := terminalLagIssue(r); got != (lagIssue{}) {
			t.Errorf("empty issue = %+v", got)
		}
	}
}

func TestTerminalLagEvidence(t *testing.T) {
	const risk = "2 rules may miss late events"
	for _, tc := range []struct {
		name   string
		change func(*report.ImpairedDetection, *report.ImpairedDetection)
		want   string
	}{
		{"common schedule", func(_, _ *report.ImpairedDetection) {}, risk + " · p95 6m vs 2m window overlap"},
		{"same margin with different schedules", func(a, b *report.ImpairedDetection) {
			b.LookbackSeconds = a.LookbackSeconds + 60
			b.IntervalSeconds = a.IntervalSeconds + 60
		}, risk + " · p95 6m vs 2m window overlap"},
		{"different margins on the same source", func(_, b *report.ImpairedDetection) {
			b.IntervalSeconds = 120
		}, risk + " · p95 6m"},
		{"missing schedule", func(_, b *report.ImpairedDetection) {
			b.IntervalSeconds = 0
		}, risk + " · p95 6m"},
		{"zero margin", func(a, b *report.ImpairedDetection) {
			a.IntervalSeconds, b.IntervalSeconds = a.LookbackSeconds, b.LookbackSeconds
		}, risk + " · p95 6m vs 0s window overlap"},
		{"reported delay below margin", func(a, b *report.ImpairedDetection) {
			a.LookbackSeconds, b.LookbackSeconds = 600, 600
		}, risk + " · p95 6m"},
		{"missing p95", func(_, b *report.ImpairedDetection) { b.P95LagSeconds = 0 }, risk},
		{"different p95 for the same source", func(_, b *report.ImpairedDetection) { b.P95LagSeconds = 300 }, risk},
		{"unknown source", func(_, b *report.ImpairedDetection) { b.LagSources = nil }, risk},
		{"shared rule spans sources with different delays", func(a, b *report.ImpairedDetection) {
			a.LagSources = []string{"first", "second"}
			a.P95LagSeconds = 720
			b.LagSources = []string{"second"}
		}, risk + " · 2 sources"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := report.ImpairedDetection{
				ID: "old-id", RuleID: "logical-id", Name: "Lagged Rule",
				Reasons:         []string{report.ReasonMissingFields, report.ReasonLagBlindWindow},
				LookbackSeconds: 300, IntervalSeconds: 180, P95LagSeconds: 360,
				LagSources: []string{"first"},
			}
			b := a
			b.RuleID = "other-id"
			tc.change(&a, &b)
			duplicate := a
			duplicate.ID = "new-id"
			unrelated := report.ImpairedDetection{ID: "unrelated", Reasons: []string{report.ReasonMissingFields}}
			r := &report.Report{
				ImpairedDetections: []report.ImpairedDetection{a, b, duplicate, unrelated},
			}
			if got := terminalLagIssue(r); got.summary != tc.want || got.count != 2 {
				t.Fatalf("issue = %+v, want %q with 2 rules", got, tc.want)
			}
		})
	}
}
