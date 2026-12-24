package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func runSentinelRuleInspect(t *testing.T, saved report.Report, rule string) string {
	t.Helper()
	saved.SchemaVersion = report.ReportSchemaVersion
	saved.Backend = "sentinel"
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := Run([]string{"inspect", "--rule", rule, path}, &out, &stderr); code != 0 {
		t.Fatalf("inspect --rule %q exit=%d stderr=%s", rule, code, stderr.String())
	}
	return strings.Join(strings.Fields(out.String()), " ")
}

func TestInspectSentinelRuleUsesItsOwnClock(t *testing.T) {
	const source = "DeadAirSmoke_CL"
	const name = "Shared table rule"
	const scheduled = "scheduled"
	const nrt = "nrt"
	const nrtObject = "/workspaces/smoke/providers/Microsoft.SecurityInsights/alertRules/nrt"
	saved := report.Report{
		DeadDetections: []report.DeadDetection{{
			RuleID: scheduled, Name: name, Reason: report.ReasonStarved, Sources: []string{source},
		}},
		InputResolutions: []backend.InputResolution{
			{RuleID: scheduled, Expression: source, SelectorKind: "kql_query", Status: backend.ResolutionResolved, ResolvedSources: []string{source}},
			{RuleID: scheduled, Selector: source, Expression: source, Diagnostic: true, SelectorKind: "log_analytics_table", Status: backend.ResolutionResolved, ResolvedSources: []string{source}},
			{RuleID: nrtObject, LogicalRuleID: nrt, BackendObjectID: nrtObject, Expression: source, SelectorKind: "kql_query", Status: backend.ResolutionResolved, ResolvedSources: []string{source}},
			{RuleID: nrtObject, LogicalRuleID: nrt, BackendObjectID: nrtObject, Selector: source, Expression: source, Diagnostic: true, SelectorKind: "log_analytics_table", Status: backend.ResolutionResolved, ResolvedSources: []string{source}},
		},
		SourceImpacts: []report.SourceImpact{{
			Source: source, Status: "stale", FirstCheck: "Check the sender for recent delivery errors.",
			Freshness: []report.SourceObservation{
				{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "stale", AgeSeconds: 86400, AgeLowerBound: true, WindowSeconds: 86400},
				{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 120, WindowSeconds: 86400},
			},
			Detections: []report.SourceConsumer{
				{RuleID: scheduled, Name: name, Basis: backend.FreshnessEventTime, Status: "cannot_fire"},
				{RuleID: nrt, BackendObjectID: nrtObject, Name: name, Basis: backend.FreshnessIngestionTime, Status: "consumes_source"},
			},
		}},
		RuleSourceFreshness: []report.RuleSourceFreshness{{
			RuleID: nrt, BackendObjectID: nrtObject, RuleName: name, Source: source, Fields: []string{"DeviceName"},
			Status: backend.EvidenceAssessed, Method: "bounded-predicate-max-ingestion-time", FreshnessStatus: "stale", AgeSeconds: 86400, AgeLowerBound: true, WindowSeconds: 86400,
		}},
	}
	for _, tc := range []struct {
		name, id, want, omit string
	}{
		{"scheduled", scheduled, "Source: DeadAirSmoke_CL (event time · stale, no event observed for at least 1d)", "ingestion time"},
		{"nrt", nrtObject, "Source: DeadAirSmoke_CL (ingestion time · ok, latest arrival is 2m old)", "Check the sender"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runSentinelRuleInspect(t, saved, tc.id)
			if strings.Count(out, "Source: "+source) != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, tc.omit) || strings.Contains(out, "1d old") {
				t.Fatalf("inspect output = %q, want one source with %q and no %q", out, tc.want, tc.omit)
			}
			if tc.name == "nrt" && !strings.Contains(out, "Filtered slice on DeadAirSmoke_CL: ingestion time · stale, no matching arrival observed for at least 1d") {
				t.Fatalf("inspect output = %q, want separate filtered-slice observation", out)
			}
		})
	}
}

func TestInspectSentinelRuleShowsMissingOrUnavailableClock(t *testing.T) {
	const source = "DeadAirSmoke_CL"
	const rule = "nrt"
	eventTime := report.SourceObservation{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "stale", AgeSeconds: 7200}
	for _, tc := range []struct {
		name string
		more []report.SourceObservation
		want string
	}{
		{"missing", nil, "ingestion time · freshness unavailable in saved report"},
		{"unavailable", []report.SourceObservation{{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceUnavailable, FreshnessStatus: "unknown", Detail: "permission denied"}}, "ingestion time · freshness unavailable · permission denied"},
		{"incomplete", []report.SourceObservation{{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceIncomplete, FreshnessStatus: "unknown", Detail: "query timed out"}}, "ingestion time · freshness incomplete · query timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := report.Report{
				SourceImpacts: []report.SourceImpact{{
					Source: source, Status: "stale", Freshness: append([]report.SourceObservation{eventTime}, tc.more...),
					Detections: []report.SourceConsumer{{RuleID: rule, Basis: backend.FreshnessIngestionTime, Status: "consumes_source"}},
				}},
				RuleSourceFreshness: []report.RuleSourceFreshness{{
					RuleID: rule, Source: source, Status: backend.EvidenceIncomplete, Method: "bounded-predicate-max-ingestion-time",
					FreshnessStatus: "unknown", Detail: "query timed out",
				}},
			}
			out := runSentinelRuleInspect(t, saved, rule)
			filtered := "Filtered slice on DeadAirSmoke_CL: ingestion time · freshness incomplete · query timed out"
			for _, want := range []string{rule + " — assessment incomplete", tc.want, filtered} {
				if !strings.Contains(out, want) {
					t.Errorf("inspect output = %q, want %q", out, want)
				}
			}
			if strings.Contains(out, "event time") || strings.Contains(out, "stale") {
				t.Errorf("inspect output shows an unrelated clock: %q", out)
			}
		})
	}
}

func TestInspectSentinelRuleKeepsDistinctInputs(t *testing.T) {
	const rule = "scheduled"
	saved := report.Report{
		InputResolutions: []backend.InputResolution{
			// The saved order may put a diagnostic before the authoritative row.
			{RuleID: rule, Selector: "First_CL", Diagnostic: true, SelectorKind: "log_analytics_table", Status: backend.ResolutionResolved, ResolvedSources: []string{"First_CL"}},
			{RuleID: rule, Selector: "Absent_CL", Diagnostic: true, SelectorKind: "log_analytics_table", Status: backend.ResolutionEmpty},
			{RuleID: rule, Expression: "First_CL,Second_CL,Absent_CL,_Im_Dns", SelectorKind: "kql_query", Status: backend.ResolutionResolved, ResolvedSources: []string{"First_CL", "Second_CL"}},
			{RuleID: rule, Selector: "Second_CL", Diagnostic: true, SelectorKind: "log_analytics_table", Status: backend.ResolutionResolved, ResolvedSources: []string{"Second_CL"}},
			{RuleID: rule, Selector: "_Im_Dns", Diagnostic: true, SelectorKind: "sentinel_asim_parser", Status: backend.ResolutionResolved, ResolvedSources: []string{"First_CL"}},
		},
	}
	out := runSentinelRuleInspect(t, saved, rule)
	if strings.Contains(out, "Source: First_CL") || strings.Contains(out, "Source: Second_CL") {
		t.Fatalf("inspect output repeats a direct table diagnostic: %q", out)
	}
	for _, want := range []string{"Input First_CL,Second_CL,Absent_CL,_Im_Dns → First_CL", "Second_CL (freshness unavailable in saved report)", "Input Absent_CL: no matching source", "Input _Im_Dns → First_CL"} {
		if !strings.Contains(out, want) {
			t.Errorf("inspect output = %q, want %q", out, want)
		}
	}
}
