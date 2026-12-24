package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func fieldReport(verdict string, present int64) *Report {
	r := comparableReport()
	r.Producers = []ProducerHealth{{
		ID: "dispatch", Source: "logs-sysmon", MaxStaleSeconds: 900,
		Observation: SourceObservation{Status: backend.EvidenceAssessed, Basis: backend.FreshnessEventTime, FreshnessStatus: "ok"},
		FieldPresence: &FieldPresenceHealth{
			Field: "process.command_line", Method: "indexed", Status: backend.EvidenceAssessed,
			Events: 20, WithValue: present, MinEvents: 10, MinPercent: 80, WindowSeconds: 900, Verdict: verdict,
		},
	}}
	return r
}

func TestFieldDiffShowsVerdictChangesWithoutGating(t *testing.T) {
	old := fieldReport("below_threshold", 5)
	now := fieldReport("within_threshold", 20)
	for _, pair := range [][2]*Report{{old, now}, {now, old}} {
		d, err := Diff(pair[0], pair[1])
		if err != nil || !d.HasChanges() || len(d.FieldPresenceChanges) != 1 || d.Regressions() != 0 || len(d.RecoveredFindings)+len(d.NewFindings) != 0 {
			t.Fatalf("advisory diff = %+v, %v", d, err)
		}
		c := d.FieldPresenceChanges[0]
		if c.Producer != "dispatch" || c.Source != "logs-sysmon" || c.Before.WithValue != pair[0].Producers[0].FieldPresence.WithValue || c.After.WithValue != pair[1].Producers[0].FieldPresence.WithValue {
			t.Fatalf("wrong evidence: %+v", c)
		}
	}
	unknown := fieldReport("unknown", 0)
	f := unknown.Producers[0].FieldPresence
	f.Status, f.Method, f.Events = backend.EvidenceUnavailable, "", 0
	d, err := Diff(old, unknown)
	if err != nil || len(d.FieldPresenceChanges) != 1 || len(d.RecoveredFindings) > 0 || d.FieldPresenceChanges[0].After.FieldSummary() != "process.command_line could not be checked." {
		t.Fatalf("unavailable diff = %+v, %v", d, err)
	}
}

func TestFieldDiffIgnoresCountNoiseAndDifferentChecks(t *testing.T) {
	for name, change := range map[string]func(*ProducerHealth){
		"older format": func(p *ProducerHealth) { p.FieldPresence = nil },
		"producer":     func(p *ProducerHealth) { p.ID = "packing" },
		"source":       func(p *ProducerHealth) { p.Source = "logs-app" },
		"clock":        func(p *ProducerHealth) { p.Observation.Basis = backend.FreshnessIngestionTime },
		"field":        func(p *ProducerHealth) { p.FieldPresence.Field = "host.name" },
		"threshold":    func(p *ProducerHealth) { p.FieldPresence.MinPercent++ },
		"minimum":      func(p *ProducerHealth) { p.FieldPresence.MinEvents++ },
		"window":       func(p *ProducerHealth) { p.FieldPresence.WindowSeconds++ },
		"method":       func(p *ProducerHealth) { p.FieldPresence.Method = "nonempty" },
		"same verdict": func(p *ProducerHealth) { p.FieldPresence.Verdict, p.FieldPresence.WithValue = "below_threshold", 6 },
	} {
		t.Run(name, func(t *testing.T) {
			now := fieldReport("within_threshold", 20)
			change(&now.Producers[0])
			d, err := Diff(fieldReport("below_threshold", 5), now)
			if err != nil || d.HasChanges() {
				t.Fatalf("spurious transition: %+v, %v", d, err)
			}
		})
	}
}

func TestStatefulDiffRecoversAcrossMissingEvidenceOnce(t *testing.T) {
	before := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	after := before.Add(time.Minute)
	old, now := comparableReport(), comparableReport()
	old.GeneratedAt, now.GeneratedAt = before, after
	old.Scope.Stateful, now.Scope.Stateful = true, true
	f := Finding{Class: FindingProducerStale, ID: "quiet", Source: "logs-app", Dependency: "app",
		LastSeen: before.Add(-time.Minute), RecoveredAt: &after}
	now.RecoveredFindings = []Finding{f, f}
	now.Producers = []ProducerHealth{{ID: "app", Source: f.Source, MaxStaleSeconds: 900, Observation: SourceObservation{
		Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok",
		ObservedAt: after, LastEvent: &after,
	}}}
	for _, tc := range []struct {
		name       string
		snapshot   time.Time
		observedAt time.Time
		stateful   bool
		want       int
	}{
		{"confirmed after unknown", before, after, true, 1},
		{"same scan", after, after, true, 0},
		{"reverse", after.Add(time.Minute), after, true, 0},
		{"replayed measurement", before, before, true, 0},
		{"no history", before, after, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old.GeneratedAt = tc.snapshot
			old.Scope.Stateful, now.Scope.Stateful = tc.stateful, tc.stateful
			now.Producers[0].Observation.ObservedAt = tc.observedAt
			d, err := Diff(old, now)
			if tc.name == "reverse" {
				if d != nil || err == nil || !strings.Contains(err.Error(), "pass the older report first") {
					t.Fatalf("reverse diff = %+v, error = %v", d, err)
				}
				return
			}
			if err != nil || len(d.RecoveredFindings) != tc.want || d.Regressions() != 0 {
				t.Fatalf("diff = %+v, error = %v", d, err)
			}
		})
	}
}

func TestProducerInvestigationSeparatesTableAndFeed(t *testing.T) {
	r := fieldReport("below_threshold", 5)
	quiet := r.Producers[0]
	quiet.ID, quiet.Observation.FreshnessStatus, quiet.FieldPresence = "packing", "stale", nil
	quiet.Comparison = &SourceObservation{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok"}
	maintenance := quiet
	maintenance.ID, maintenance.Observation.ExpectedDowntime = "night", true
	r.Producers = append(r.Producers, maintenance, quiet)
	r.Findings = []Finding{{ID: "old", Class: FindingProducerStale, Source: quiet.Source, Dependency: "packing", Gates: true}}
	r.SourceImpacts = []SourceImpact{{Source: quiet.Source, Freshness: []SourceObservation{*quiet.Comparison, r.Producers[0].Observation}}}
	got := r.ProducerInvestigations()
	if len(got) != 3 || got[0].ID != "packing" || got[1].ID != "dispatch" || got[2].NeedsReview() || r.ProducerReviewCount() != 2 {
		t.Fatalf("priority or review count = %+v / %d", got, r.ProducerReviewCount())
	}
	if got[0].Finding == nil || got[0].Table == nil || got[0].Table.Basis != quiet.Observation.Basis || !strings.Contains(got[0].Explanation, "Arrivals are recent") || !strings.Contains(got[1].Check, "ignored values") {
		t.Fatalf("feed context = %+v", got)
	}
	r.Producers[2].Observation.Status = backend.EvidenceIncomplete
	if got := r.ProducerInvestigations()[0]; !strings.Contains(got.Explanation, "unverified") || strings.Contains(got.Explanation, "Arrivals") {
		t.Fatalf("incomplete evidence inferred an outage: %+v", got)
	}
}

func TestFieldSummaryPreservesSampleAndUnits(t *testing.T) {
	f := fieldReport("insufficient_data", 0).Producers[0].FieldPresence
	f.Events = 1
	if got := f.FieldSummary(); !strings.Contains(got, "indexed in 0 of 1 document in 15m") || !strings.Contains(got, "at least 10") {
		t.Fatal(got)
	}
	f.Events = 0
	if got := f.FieldSummary(); !strings.Contains(got, "No matching documents") || strings.Contains(got, "0 of 0") {
		t.Fatal(got)
	}
	for seconds, want := range map[float64]string{0: "0s", 0.5: "<1s", 10: "10s", 600: "10m", 4200: "1h10m", 36000: "10h", 86400: "1d"} {
		if got := FormatDuration(seconds); got != want {
			t.Errorf("FormatDuration(%g) = %q, want %q", seconds, got, want)
		}
	}
}

func TestFieldOnlyAdvisoryVisibleInHTML(t *testing.T) {
	r := fieldReport("below_threshold", 5)
	p := &r.Producers[0]
	p.Owner = "Endpoint <engineering>"
	p.FieldPresence.Detail = "Check mapping <keyword>"
	var page bytes.Buffer
	if err := htmlReport.Execute(&page, r); err != nil {
		t.Fatal(err)
	}
	s := page.String()
	for _, want := range []string{"1 feed needs review", "5 of 20 documents in 15m", "Field below threshold", "Endpoint &lt;engineering&gt;", "Check mapping &lt;keyword&gt;", "ignored values"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in field-only HTML", want)
		}
	}
	if strings.Contains(s, "<engineering>") || strings.Contains(s, "<keyword>") || r.ExitCode() != ExitHealthy {
		t.Error("raw HTML or gated field advisory")
	}
}

func TestFilteredHTMLDistinguishesListedAndCheckedSources(t *testing.T) {
	for _, scope := range []ScanScope{{}, {Include: []string{"CommonSecurityLog"}}, {Exclude: []string{"Other_CL"}}} {
		r := fieldReport("within_threshold", 20)
		r.Scope = scope
		var page bytes.Buffer
		if err := htmlReport.Execute(&page, r); err != nil {
			t.Fatal(err)
		}
		filtered := len(scope.Include)+len(scope.Exclude) != 0
		if strings.Contains(page.String(), "Sources listed") != filtered ||
			strings.Contains(page.String(), "Sources checked") == filtered ||
			strings.Contains(page.String(), "Rule checks can use inputs outside it.") != filtered {
			t.Fatalf("wrong source scope in HTML for %+v", scope)
		}
	}
}
