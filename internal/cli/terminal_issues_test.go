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

func printTerminalIssues(v terminalView, r *report.Report, feeds []report.ProducerInvestigation, blockers []*report.Finding) string {
	issues := terminalIssues(r, feeds, blockers)
	if len(issues) == 0 {
		return ""
	}
	for _, issue := range issues {
		v.line(issue.label, issue.detail)
	}
	return issues[0].check
}

func TestTerminalIssuesExampleReports(t *testing.T) {
	for _, tc := range []struct {
		name, want string
	}{
		{"sentinel/before.json", "Ingest delay 3 rules may miss late events · p95 59m27s vs 25m window overlap"},
		{"elastic/before.json", ""},
		{"elastic/after.json", ""},
		{"opensearch/before.json", ""},
		{"opensearch/after.json", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("../../docs/examples", tc.name))
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			next := printTerminalIssues(terminalView{w: &out, width: 79}, &r, r.ProducerInvestigations(), nil)
			if strings.Join(strings.Fields(out.String()), " ") != tc.want || (next == "") != (tc.want == "") {
				t.Fatalf("got %q with next check %q, want %q", out.String(), next, tc.want)
			}
			if tc.want != "" && strings.Count(out.String(), "\n") != 1 {
				t.Fatalf("expected one issue line: %q", out.String())
			}
		})
	}
}

func TestTerminalFilteredIssueKeepsDistinctEvidence(t *testing.T) {
	last := time.Date(2026, 12, 24, 9, 5, 55, 0, time.UTC)
	earlier := last.Add(-time.Minute)
	base := report.RuleSourceFreshness{
		RuleID: "r", RuleName: "Smoke stale device Scheduled", Source: "DeadAirSmoke_CL",
		Status: backend.EvidenceAssessed, Method: "bounded-predicate-max-event-time",
		FreshnessStatus: "stale", AgeSeconds: 5949, LastEvent: &last,
	}
	for _, tc := range []struct {
		name   string
		change func(*report.RuleSourceFreshness, *report.ProducerHealth)
		shown  bool
	}{
		{"matching", func(*report.RuleSourceFreshness, *report.ProducerHealth) {}, false},
		{"different event", func(f *report.RuleSourceFreshness, _ *report.ProducerHealth) { f.LastEvent = &earlier }, true},
		{"different input", func(f *report.RuleSourceFreshness, _ *report.ProducerHealth) { f.Source = "Other_CL" }, true},
		{"different clock", func(f *report.RuleSourceFreshness, _ *report.ProducerHealth) {
			f.Method = "bounded-predicate-max-ingestion-time"
		}, true},
		{"unconfirmed rule", func(_ *report.RuleSourceFreshness, p *report.ProducerHealth) { p.ConfirmedDetections = nil }, true},
		{"feed is current", func(_ *report.RuleSourceFreshness, p *report.ProducerHealth) { p.Observation.FreshnessStatus = "ok" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter := base
			feed := report.ProducerHealth{ID: "smoke", Source: filter.Source,
				Observation: report.SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed,
					FreshnessStatus: "stale", AgeSeconds: 5949, LastEvent: &last},
				ConfirmedDetections: []report.SourceConsumer{{RuleID: base.RuleID}},
			}
			tc.change(&filter, &feed)
			r := &report.Report{
				RuleSourceFreshness: []report.RuleSourceFreshness{filter},
				Producers:           []report.ProducerHealth{feed},
			}
			var out bytes.Buffer
			next := printTerminalIssues(terminalView{w: &out, width: 79}, r, r.ProducerInvestigations(), nil)
			if (out.Len() > 0) != tc.shown || (next != "") != tc.shown {
				t.Fatalf("got %q and next check %q, expected visible %t", out.String(), next, tc.shown)
			}
			if tc.shown {
				for _, want := range []string{"Advisory", base.RuleName, "1h39m9s ago"} {
					if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), want) {
						t.Errorf("missing %q from %q", want, out.String())
					}
				}
			}
		})
	}
}

func TestTerminalIssuesCountAndPriority(t *testing.T) {
	r := &report.Report{
		DeadDetections: []report.DeadDetection{
			{Name: "Critical login rule", Reason: report.ReasonDisconnected},
			{Name: "Another rule", Reason: report.ReasonDisconnected},
		},
		SummaryRuleRuns: []report.SummaryRuleRun{
			{Rule: backend.DependencyRef{Name: "Unknown job"}, HealthStatus: "unknown"},
			{Rule: backend.DependencyRef{Name: "Hourly summary"}, HealthStatus: "failed"},
		},
		UnmappedRules: []report.RuleRef{{Name: "Missing permissions", AssessmentStatus: backend.ResolutionUnavailable}},
		Assessments: []report.RuntimeAssessment{
			{Name: report.AssessmentSourceResolution, Status: backend.EvidenceIncomplete},
			{Name: report.AssessmentSourceFreshness, Status: backend.EvidenceUnavailable},
		},
	}
	for i := 1; i <= 4; i++ {
		r.RuleSourceFreshness = append(r.RuleSourceFreshness, report.RuleSourceFreshness{
			RuleName: fmt.Sprintf("Filtered rule %d", i), Status: backend.EvidenceUnavailable, FreshnessStatus: "unknown",
		})
	}
	var out bytes.Buffer
	next := printTerminalIssues(terminalView{w: &out, width: 79}, r, r.ProducerInvestigations(), nil)
	got := out.String()
	for _, want := range []string{
		"2 rules can't fire · Critical login rule",
		"2 summary jobs · failed · Hourly summary",
		"1 unassessed rule · Missing permissions",
		"source freshness unavailable",
		"3 additional items in the report",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q from %q", want, got)
		}
	}
	if strings.Contains(got, "source resolution incomplete") || strings.Contains(got, "Filtered rule 2") {
		t.Errorf("found duplicated or excess rows in %q", got)
	}
	if next != "Verify the rule's input selectors and source availability." {
		t.Errorf("next check does not address the first concern: %q", next)
	}
}

func TestTerminalIssuesWithoutResolvedSources(t *testing.T) {
	var out bytes.Buffer
	v := terminalView{w: &out, width: 79}
	r := &report.Report{}
	if next := printTerminalIssues(v, r, r.ProducerInvestigations(), nil); next != "" || out.Len() != 0 {
		t.Fatalf("empty report got %q with next check %q", out.String(), next)
	}
	r.Scope.Mode = "candidate"
	r.Summary.EnabledRules = 1
	r.Assessments = []report.RuntimeAssessment{
		{Name: report.AssessmentSourceResolution, Status: backend.EvidenceIncomplete},
		{Name: report.AssessmentSourceFreshness, Status: backend.EvidenceDisabled},
	}
	if next := printTerminalIssues(v, r, r.ProducerInvestigations(), nil); next == "" || strings.Join(strings.Fields(out.String()), " ") != "Coverage source resolution incomplete" {
		t.Fatalf("unresolved candidate got %q with next check %q", out.String(), next)
	}
}
