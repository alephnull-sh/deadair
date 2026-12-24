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

func TestInspectRuleHonorsUnassessedConsumer(t *testing.T) {
	const source = "logs-web"
	const ruleID = "web-rule"
	const name = "Web rule"
	for _, tc := range []struct {
		name, status, modifier, verdict, evidence string
		eventStatus                               backend.EvidenceStatus
		onlyClock                                 backend.FreshnessBasis
		summaryOnly                               bool
		dead                                      []report.DeadDetection
		impaired                                  []report.ImpairedDetection
		unmapped, remote                          []report.RuleRef
	}{
		{
			name: "unsupported override", status: "unassessed", modifier: "unsupported_override",
			verdict: "assessment incomplete", evidence: "logs-web (timestamp override unassessed)",
		},
		{
			name: "unassessed with shared clock", status: "unassessed",
			verdict: "assessment incomplete", evidence: "logs-web (event time · ok, latest event is 2m old)",
		},
		{
			name: "assessed with shared clock", status: "consumes_source",
			verdict: "ok", evidence: "logs-web (event time · ok, latest event is 2m old)",
		},
		{
			name: "unavailable event clock", status: "consumes_source", eventStatus: backend.EvidenceUnavailable,
			verdict: "assessment incomplete", evidence: "logs-web (event time · freshness unavailable)",
		},
		{
			name: "unavailable single event clock", status: "consumes_source", eventStatus: backend.EvidenceUnavailable, onlyClock: backend.FreshnessEventTime,
			verdict: "assessment incomplete", evidence: "logs-web (freshness unavailable)",
		},
		{
			name: "only another clock is saved", status: "consumes_source", onlyClock: backend.FreshnessIngestionTime,
			verdict: "assessment incomplete", evidence: "logs-web (event time · freshness unavailable in saved report)",
		},
		{
			name: "older source summary", status: "consumes_source", summaryOnly: true,
			verdict: "ok", evidence: "logs-web (ok)",
		},
		{
			name: "dead", status: "unassessed", verdict: "cannot fire", evidence: "Verdict:",
			dead: []report.DeadDetection{{RuleID: ruleID, Name: name, Reason: report.ReasonStarved, Sources: []string{source}}},
		},
		{
			name: "impaired", status: "unassessed", verdict: "reduced visibility", evidence: "Missing declared fields: user.id",
			impaired: []report.ImpairedDetection{{RuleID: ruleID, Name: name, MissingFields: []string{"user.id"}}},
		},
		{
			name: "unmapped", status: "unassessed", verdict: "assessment incomplete", evidence: "Input assessment: unsupported",
			unmapped: []report.RuleRef{{RuleID: ruleID, Name: name, AssessmentStatus: backend.ResolutionUnsupported}},
		},
		{
			name: "remote", status: "unassessed", verdict: "remote dependency", evidence: "Remote dependency: remote input",
			remote: []report.RuleRef{{RuleID: ruleID, Name: name, AssessmentStatus: backend.ResolutionRemote}},
		},
		{
			name: "remote with unavailable clock", status: "consumes_source", eventStatus: backend.EvidenceUnavailable,
			verdict: "remote dependency", evidence: "logs-web (event time · freshness unavailable)",
			remote: []report.RuleRef{{RuleID: ruleID, Name: name, AssessmentStatus: backend.ResolutionRemote}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			basis := backend.FreshnessEventTime
			freshness := []report.SourceObservation{
				{Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed, FreshnessStatus: "ok", AgeSeconds: 120},
				{Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceUnavailable, FreshnessStatus: "unknown"},
			}
			if tc.eventStatus != "" {
				freshness[0] = report.SourceObservation{Basis: backend.FreshnessEventTime, Status: tc.eventStatus, FreshnessStatus: "unknown"}
			}
			switch tc.onlyClock {
			case backend.FreshnessEventTime:
				freshness = freshness[:1]
			case backend.FreshnessIngestionTime:
				freshness = freshness[1:]
			}
			if tc.summaryOnly {
				basis, freshness = "", nil
			}
			saved := report.Report{
				SchemaVersion: report.ReportSchemaVersion, Backend: "elastic",
				Sources: []report.SourceHealth{{Name: source, Status: "ok", Docs: 20}},
				SourceImpacts: []report.SourceImpact{{
					Source: source, Status: "ok", Freshness: freshness,
					Detections: []report.SourceConsumer{
						{RuleID: ruleID, Name: name, Basis: basis, ClockModifier: tc.modifier, Status: tc.status},
						{RuleID: "other-rule", Basis: backend.FreshnessEventTime, ClockModifier: "unsupported_override", Status: "unassessed"},
					},
				}},
				DeadDetections: tc.dead, ImpairedDetections: tc.impaired, UnmappedRules: tc.unmapped, RemoteRules: tc.remote,
			}
			data, err := json.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "report.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			var out, stderr bytes.Buffer
			if code := Run([]string{"inspect", "--rule", ruleID, path}, &out, &stderr); code != 0 {
				t.Fatalf("inspect --rule exit=%d stderr=%s", code, stderr.String())
			}
			output := strings.Join(strings.Fields(out.String()), " ")
			for _, want := range []string{name + " — " + tc.verdict, tc.evidence} {
				if !strings.Contains(output, want) {
					t.Errorf("inspect output = %q, want %q", output, want)
				}
			}
			if strings.Contains(output, "ingestion time") {
				t.Errorf("inspect output shows an unrelated clock: %q", output)
			}
		})
	}
}
