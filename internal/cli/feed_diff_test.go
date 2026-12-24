package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestOfflineDiffShowsAdvisoryAndUnverifiedCases(t *testing.T) {
	before := report.FieldPresenceHealth{
		Field: "SourceIP", Method: "nonempty", Status: backend.EvidenceAssessed,
		Verdict: "below_threshold", MinEvents: 10, MinPercent: 80, Events: 20, WindowSeconds: 900,
	}
	after := before
	after.Verdict, after.Events, after.WithValue = "within_threshold", 100, 80
	change := report.FieldPresenceChange{Producer: "dublin-edge", Source: "CommonSecurityLog", Before: before, After: after}
	for name, render := range map[string]func(io.Writer, *report.DiffResult){"plain": printPlainDiff, "visual": printVisualDiff} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			d := &report.DiffResult{FieldPresenceChanges: []report.FieldPresenceChange{change}}
			render(&out, d)
			for _, want := range []string{"Field coverage", "advisory", "dublin-edge", "SourceIP", "0/20 with a value", "80/100 with a value", "meets 80% minimum"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in %q", want, out.String())
				}
			}
			out.Reset()
			d.FieldPresenceChanges[0].After.Status = backend.EvidenceUnavailable
			d.UnverifiedRecoveries = []report.Finding{{Class: report.FindingProducerStale, Source: "CommonSecurityLog", Dependency: "london-edge"}}
			render(&out, d)
			for _, want := range []string{"unavailable", "unverified", "london-edge", "Keep each case open"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in %q", want, out.String())
				}
			}
			if strings.Contains(strings.ToLower(out.String()), "recovered") || strings.Contains(out.String(), "meets") {
				t.Fatal(out.String())
			}
		})
	}
}

func TestSingleClockRetainsSearchFailure(t *testing.T) {
	s := report.SourceImpact{Freshness: []report.SourceObservation{{
		Basis: backend.FreshnessEventTime, Status: backend.EvidenceIncomplete, FreshnessStatus: "unknown", Detail: "timestamp search timed out",
	}}}
	if got, incomplete := sourceHealthNote(backend.FreshnessEventTime, s, report.SourceHealth{}, false); !incomplete || !strings.Contains(got, "timed out") {
		t.Fatalf("note = %q, incomplete = %t", got, incomplete)
	}
}

func TestInspectFeedOverviewAndDrillDown(t *testing.T) {
	const source = "CommonSecurityLog"
	event := report.SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 120}
	arrival := report.SourceObservation{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 60}
	delayed := event
	delayed.FreshnessStatus, delayed.AgeSeconds = "stale", 3600
	dublin := report.SourceConsumer{RuleID: "dub", Name: "Dublin denies", Basis: backend.FreshnessEventTime, Status: "consumes_source"}
	london := report.SourceConsumer{RuleID: "lon", Name: "London denies", Basis: backend.FreshnessEventTime, Status: "consumes_source"}
	shared := report.SourceConsumer{RuleID: "other", Name: "All denies", Basis: backend.FreshnessEventTime, Status: "consumes_source"}
	r := report.Report{
		SchemaVersion: report.ReportSchemaVersion, Backend: "sentinel", Policy: &report.PolicySummary{},
		Summary:       report.Summary{GatedFindings: 1},
		Findings:      []report.Finding{{ID: "gate-id", Source: source, Dependency: "london-edge", Class: report.FindingProducerStale, Gates: true}},
		SourceImpacts: []report.SourceImpact{{Source: source, Status: "ok", Detections: []report.SourceConsumer{dublin, london, shared}, Freshness: []report.SourceObservation{event}}},
		Producers: []report.ProducerHealth{
			{ID: "dublin-edge", Source: source, MaxStaleSeconds: 900, Observation: event, Comparison: &arrival, ConfirmedDetections: []report.SourceConsumer{dublin},
				FieldPresence: &report.FieldPresenceHealth{Field: "SourceIP", MinPercent: 80, MinEvents: 10, Status: backend.EvidenceAssessed, Method: "nonempty", WindowSeconds: 900, Events: 20, Verdict: "below_threshold"}},
			{ID: "london-edge", Source: source, MaxStaleSeconds: 900, Observation: delayed, Comparison: &arrival, ConfirmedDetections: []report.SourceConsumer{london}, Owner: "Network operations"},
		},
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "saved.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want []string
		omit []string
	}{
		{"overview", nil, []string{"Gate failed", "GATE · london-edge", "last arrival 1m ago", "Whole source", "ADVISORY · dublin-edge", "0 of 20 events", "--all"}, []string{"gate-id"}},
		{"source", []string{"--source", "commonsecuritylog"}, []string{"Dublin denies", "london-edge", "dublin-edge", "SourceIP"}, nil},
		{"exact rule", []string{"--rule", "lon"}, []string{"London denies", "GATE · london-edge", "last arrival"}, []string{"SourceIP", "dublin-edge"}},
		{"field", []string{"--rule", "Dublin denies"}, []string{"ADVISORY · dublin-edge", "SourceIP"}, []string{"london-edge"}},
		{"shared rule", []string{"--rule", "other"}, []string{"All denies"}, []string{"london-edge", "dublin-edge", "SourceIP"}},
		{"all", []string{"--all"}, []string{"gate-id", "london-edge", "dublin-edge", "All denies"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := runInspect(append([]string{path}, tc.args...), &out, &stderr); code != 0 {
				t.Fatalf("inspect %v exit=%d stderr=%s", tc.args, code, stderr.String())
			}
			for _, s := range tc.want {
				if !strings.Contains(out.String(), s) {
					t.Errorf("missing %q in %s", s, out.String())
				}
			}
			for _, s := range tc.omit {
				if strings.Contains(out.String(), s) {
					t.Errorf("unexpected %q in %s", s, out.String())
				}
			}
			if tc.name == "overview" {
				if strings.Index(out.String(), "GATE ·") > strings.Index(out.String(), "ADVISORY ·") {
					t.Error("gate was not shown first")
				}
				for _, line := range strings.Split(out.String(), "\n") {
					if utf8.RuneCountInString(line) > 80 {
						t.Errorf("overwide overview %q", line)
					}
				}
			}
		})
	}
	if code := runInspect([]string{path, "--all", "--source", source}, io.Discard, io.Discard); code != report.ExitError {
		t.Fatal("conflicting selectors accepted")
	}
}
