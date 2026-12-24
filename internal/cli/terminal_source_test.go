package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalSourceSentinelFixture(t *testing.T) {
	_, r := loadTerminalDiffFixture(t, "sentinel")
	i := slices.IndexFunc(r.SourceImpacts, func(s report.SourceImpact) bool {
		return s.Source == "CommonSecurityLog"
	})
	if i < 0 {
		t.Fatal("CommonSecurityLog is missing from the Sentinel example")
	}
	var out bytes.Buffer
	printTerminalSource(terminalView{w: &out, width: 79}, r, r.SourceImpacts[i])
	checkTerminalDiffText(t, out.String(),
		"[ DELAYED ] CommonSecurityLog", "Sentinel · "+scanTimeUTC(r), "Event time current · last event 2m10s ago",
		"Ingest delay p95 59m12s · max 59m33s (140 paired events)",
		"Rule timing 30m lookback · runs every 5m · 25m overlap",
		"3 rules may miss late events",
		"low Blocked connections by destination",
		"low Outbound denies by source IP in Dublin",
		"low Outbound denies by source IP in London",
		"Next Check collector queues and the timestamps on late events")
	if strings.Count(out.String(), "30m lookback") != 1 || strings.Contains(out.String(), "[ PASS ]") {
		t.Fatalf("expected saved source health and one shared schedule:\n%s", &out)
	}
	t.Log("\n" + out.String())
}

func TestTerminalSourceKeepsLagScopedToEachRule(t *testing.T) {
	const source = "FirewallEvents"
	s := report.SourceImpact{
		Source: source, Status: "stale", IngestLag: &report.IngestLagHealth{
			Status: backend.EvidenceAssessed, SampleCount: 12, P95Seconds: 420, MaxSeconds: 600,
		},
		Detections: []report.SourceConsumer{
			{RuleID: "a", Name: "Scoped lag", Status: "impaired", Severity: "high"},
			{RuleID: "b", Name: "Different window", Status: "impaired"},
			{RuleID: "c", BackendObjectID: "old-object", Name: "Incomplete timing", Status: "impaired"},
			{RuleID: "d", Name: "Lag on another input", Status: "impaired"},
			{RuleID: "e", Name: "Missing field", Status: "impaired"},
			{RuleID: "f", Name: "Unknown lag source", Status: "impaired"},
		},
	}
	lag := report.ImpairedDetection{
		RuleID: "a", Reasons: []string{report.ReasonLagBlindWindow},
		LookbackSeconds: 300, IntervalSeconds: 60, P95LagSeconds: 1200, LagSources: []string{source, "Other"},
	}
	otherWindow, incomplete, otherSource, missingField, unknownSource := lag, lag, lag, lag, lag
	otherWindow.RuleID, otherWindow.LookbackSeconds, otherWindow.IntervalSeconds = "b", 420, 180
	incomplete.RuleID, incomplete.ID, incomplete.IntervalSeconds = "", "old-object", 0
	otherSource.RuleID, otherSource.LagSources = "d", []string{"Other"}
	missingField.RuleID, missingField.Reasons = "e", []string{report.ReasonMissingFields}
	unknownSource.RuleID, unknownSource.LagSources = "f", nil
	r := &report.Report{ImpairedDetections: []report.ImpairedDetection{lag, otherWindow, incomplete, otherSource, missingField, unknownSource}}
	var out bytes.Buffer
	printTerminalSource(terminalView{w: &out, width: 96}, r, s)
	checkTerminalDiffText(t, out.String(), "[ STALE ] FirewallEvents", "p95 7m",
		"high Scoped lag · reduced visibility · may miss late events Window 5m lookback · runs every 1m · 4m overlap · p95 delay exceeds the overlap",
		"Different window · reduced visibility · may miss late events Window 7m lookback · runs every 3m · 4m overlap · p95 delay exceeds the overlap",
		"Incomplete timing · reduced visibility Window Rule timing unavailable",
		"Lag on another input · reduced visibility Rule Missing field · reduced visibility Rule Unknown lag source · reduced visibility")
	if strings.Count(out.String(), "may miss late events") != 2 || strings.Count(out.String(), "Window") != 3 ||
		strings.Contains(out.String(), "p95 20m") {
		t.Fatalf("reported lag outside its evidence:\n%s", &out)
	}
}

func TestTerminalSourcePreservesObservationsAndEvidence(t *testing.T) {
	s := report.SourceImpact{
		Source: "Events", Status: "maintenance", Owner: "Network operations",
		Freshness: []report.SourceObservation{
			{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "maintenance",
				AgeLowerBound: true, WindowSeconds: 900, ExpectedDowntime: true},
			{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceIncomplete, Detail: "Arrival query timed out"},
		},
		MissingFields: []string{"SourceIP"},
		Volume:        &report.VolumeHealth{Status: "low", RatePerHour: 2, BaselineMean: 8, SampleCount: 7},
		Schema: &report.SchemaHealth{Status: "drift", Removed: []string{"Network"}, Added: []string{"Destination"},
			TypeChanged: []report.FieldTypeChange{{Name: "StatusCode", Before: []string{"text"}, After: []string{"long"}}}},
	}
	var out bytes.Buffer
	printTerminalSource(terminalView{w: &out, width: 79}, &report.Report{}, s)
	checkTerminalDiffText(t, out.String(), "[ MAINTENANCE ] Events",
		"Event time maintenance · none in 15m · alert suppressed for maintenance",
		"Arrival time freshness unknown · incomplete", "Evidence Arrival query timed out",
		"Missing fields SourceIP", "Volume 2.0 events/hour · baseline 8.0 (7 samples)",
		"Removed Network", "Added Destination", "Changed type StatusCode (text → long)", "Owner Network operations")
}

func TestTerminalSourceFeedStates(t *testing.T) {
	s1, s2 := loadTerminalDiffFixture(t, "sentinel")
	e1, _ := loadTerminalDiffFixture(t, "elastic")
	for _, tc := range []struct {
		r    *report.Report
		feed string
		want []string
	}{
		{s1, "london-edge", []string{"Blocker london-edge · event age 1h0m25s (limit 15m) · arrival age 1m48s", "Rule filter Outbound denies by source IP in London", "Owner Network operations", "Next Check the collector"}},
		{s1, "dublin-edge", []string{"Advisory dublin-edge", "Field 0 of 20 events had a value for SourceIP", "Next Compare the raw event"}},
		{s2, "london-edge", []string{"Recovered london-edge", "Rule filter Outbound denies by source IP in London"}},
		{e1, "dispatch-ws-023", []string{"Advisory dispatch-ws-023", "Field process.command_line indexed in 5 of 20 docs", "Rule filter None confirmed for this feed."}},
	} {
		var out bytes.Buffer
		for _, p := range tc.r.ProducerInvestigations() {
			if p.ID == tc.feed {
				printSourceFeed(terminalView{w: &out, width: 79}, p)
			}
		}
		checkTerminalDiffText(t, out.String(), tc.want...)
	}
}

func TestTerminalSourceAmbiguousWindow(t *testing.T) {
	const source = "FirewallEvents"
	one := report.ImpairedDetection{RuleID: "abc", Reasons: []string{report.ReasonLagBlindWindow}, LagSources: []string{source}, LookbackSeconds: 1800, IntervalSeconds: 300}
	two := one
	two.IntervalSeconds = 600
	r := &report.Report{ImpairedDetections: []report.ImpairedDetection{one, two}}
	s := report.SourceImpact{Source: source, Status: "ok",
		IngestLag:  &report.IngestLagHealth{Status: backend.EvidenceAssessed, SampleCount: 12, P95Seconds: 2100, MaxSeconds: 3600},
		Detections: []report.SourceConsumer{{RuleID: "abc", Name: "Two schedules", Status: "impaired"}}}
	var out bytes.Buffer
	printTerminalSource(terminalView{w: &out, width: 79}, r, s)
	checkTerminalDiffText(t, out.String(), "Two schedules", "Rule timing unavailable")
	if strings.Contains(out.String(), "overlap") {
		t.Fatalf("conflicting schedules should not produce a shared overlap:\n%s", &out)
	}
}
