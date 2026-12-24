package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/redact"
)

const candidateGateRuleID = "candidate-rule"

func candidateGateReport(now time.Time, sources []backend.Source, opts BuildOptions) *Report {
	rule := backend.Rule{
		ID: candidateGateRuleID, Name: "Candidate rule", Enabled: true, Severity: "high",
		Patterns: []string{"logs-candidate"}, Lookback: 10 * time.Minute, Interval: 5 * time.Minute,
	}
	resolution := backend.InputResolution{RuleID: rule.ID, Status: backend.ResolutionEmpty}
	for _, source := range sources {
		if source.Name == "logs-candidate" {
			resolution.Status = backend.ResolutionResolved
			resolution.ResolvedSources = []string{source.Name}
		}
	}
	opts.Instance, opts.TargetID = "test", "test-target"
	opts.ScanScope = ScanScope{Mode: "candidate", ConfigurationID: "test-config", CandidateRuleIDs: []string{rule.ID}}
	opts.SkipUnused = true
	opts.Check.Now = func() time.Time { return now }
	opts.Check.MaxStale = time.Hour
	return BuildWithOptions("elastic", graph.BuildResolved([]backend.Rule{rule}, sources, []backend.InputResolution{resolution}), opts)
}

func readCandidateGateJSON(t *testing.T, r *Report) *Report {
	t.Helper()
	path := filepath.Join(t.TempDir(), "candidate.json")
	if err := r.Write(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	return &decoded
}

func checkCandidateGateSARIF(t *testing.T, r *Report, level string, gates bool) {
	t.Helper()
	data, err := r.SARIFBytes(SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("SARIF runs = %+v", log.Runs)
	}
	results := log.Runs[0].Results
	if level == "" {
		if len(results) != 0 {
			t.Fatalf("unexpected SARIF results: %+v", results)
		}
		return
	}
	if len(results) != 1 || results[0].Level != level || results[0].Properties["gates"] != gates {
		t.Fatalf("SARIF results = %+v, want one %s with gates=%t", results, level, gates)
	}
}

func TestCandidateGateAcrossOutputs(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	fresh := backend.Source{Name: "logs-candidate", Docs: 10, LastEvent: now}
	stale := backend.Source{Name: fresh.Name, Docs: fresh.Docs, LastEvent: now.Add(-2 * time.Hour)}
	other := backend.Source{Name: "logs-unrelated", Docs: stale.Docs, LastEvent: stale.LastEvent}
	lagging := fresh
	lagging.IngestLag = backend.IngestLagEvidence{Status: backend.EvidenceAssessed, SampleCount: 20, P95: 10 * time.Minute}
	sourcePolicy := writePolicy(t, `{"version":1,"gate_classes":["source-degraded"]}`, now)
	criticalPolicy := writePolicy(t, `{"version":1,"gate_classes":["dead-detection"],"severity_threshold":"critical"}`, now)
	redactor := redact.Default()
	cases := []struct {
		name    string
		sources []backend.Source
		opts    BuildOptions
		exit    int
		class   string
		level   string
	}{
		{name: "default disconnected", exit: ExitFindings, class: FindingDead, level: "error"},
		{name: "default impaired", sources: []backend.Source{lagging}, exit: ExitFindings, class: FindingImpaired, level: "error"},
		{name: "custom policy excludes disconnected", opts: BuildOptions{Policy: sourcePolicy}, class: FindingDead, level: "note"},
		{name: "custom severity threshold", opts: BuildOptions{Policy: criticalPolicy}, class: FindingDead, level: "note"},
		{name: "default unrelated degradation", sources: []backend.Source{fresh, other}, class: FindingSourceDegraded, level: "note"},
		{name: "custom unrelated degradation", sources: []backend.Source{fresh, other}, opts: BuildOptions{Policy: sourcePolicy}, class: FindingSourceDegraded, level: "note"},
		{name: "expected downtime", sources: []backend.Source{stale}, opts: BuildOptions{
			Check: health.Check{Downtime: []health.DowntimeWindow{{Patterns: []string{stale.Name}, Start: 11 * time.Hour, End: 13 * time.Hour}}},
		}},
		{name: "incomplete freshness", sources: []backend.Source{{Name: fresh.Name, Docs: fresh.Docs}}, opts: BuildOptions{
			Assessments: []RuntimeAssessment{{Name: AssessmentSourceFreshness, Status: backend.EvidenceIncomplete}},
		}, exit: ExitError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseline := candidateGateReport(now, []backend.Source{fresh}, BuildOptions{Policy: tc.opts.Policy})
			current := candidateGateReport(now, tc.sources, tc.opts)
			for _, redacted := range []bool{false, true} {
				if redacted {
					baseline.RedactWith(redactor)
					current.RedactWith(redactor)
				}
				savedBaseline, savedCurrent := readCandidateGateJSON(t, baseline), readCandidateGateJSON(t, current)
				if current.CandidateExitCode() != tc.exit || savedCurrent.ExitCode() != tc.exit {
					t.Fatalf("candidate exit = %d, saved exit = %d, want %d", current.CandidateExitCode(), savedCurrent.ExitCode(), tc.exit)
				}
				gates, wantCount := tc.exit == ExitFindings, 0
				if gates {
					wantCount = 1
				}
				if savedCurrent.Summary.GatedFindings != wantCount {
					t.Fatalf("gated findings = %d, want %d", savedCurrent.Summary.GatedFindings, wantCount)
				}
				findings := savedCurrent.Findings
				if tc.class == "" && len(findings) != 0 || tc.class != "" &&
					(len(findings) != 1 || findings[0].Class != tc.class || findings[0].Gates != gates) {
					t.Fatalf("saved findings = %+v, want class %q with gates=%t", findings, tc.class, gates)
				}
				checkCandidateGateSARIF(t, current, tc.level, gates)
				diff, err := Diff(savedBaseline, savedCurrent)
				if tc.exit == ExitError {
					if err == nil || !strings.Contains(err.Error(), "newer candidate report has incomplete assessment") {
						t.Fatalf("incomplete candidate diff = %+v, %v", diff, err)
					}
				} else if err != nil || diff.Regressions() != wantCount {
					t.Fatalf("candidate diff = %+v, %v, want %d regressions", diff, err, wantCount)
				}
			}
		})
	}
}

func TestCandidateGateDiffAfterAcceptanceExpires(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	report := candidateGateReport(now, nil, BuildOptions{})
	findingID := report.Findings[0].ID
	policy := fmt.Sprintf(`{"version":1,"gate_classes":["dead-detection"],"accepted":[{"finding_id":%q,"reason":"migration","expires_at":%q}]}`,
		findingID, now.Add(time.Hour).Format(time.RFC3339))
	active := candidateGateReport(now, nil, BuildOptions{Policy: writePolicy(t, policy, now)})
	later := now.Add(2 * time.Hour)
	expired := candidateGateReport(later, nil, BuildOptions{Policy: writePolicy(t, policy, later)})
	if active.CandidateExitCode() != ExitHealthy || expired.CandidateExitCode() != ExitFindings {
		t.Fatalf("candidate exits with active/expired acceptance = %d/%d", active.CandidateExitCode(), expired.CandidateExitCode())
	}
	checkCandidateGateSARIF(t, active, "note", false)
	checkCandidateGateSARIF(t, expired, "error", true)
	diff, err := Diff(readCandidateGateJSON(t, active), readCandidateGateJSON(t, expired))
	if err != nil || diff.Regressions() != 1 || len(diff.NewlyGatedFindings) != 1 || len(diff.NewFindings) != 0 {
		t.Fatalf("candidate diff after acceptance expiry = %+v, %v", diff, err)
	}
}

func TestCandidateGateDiffWithLegacyDefaultReport(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	legacy := candidateGateReport(now, nil, BuildOptions{})
	legacy.Findings[0].Gates = false
	legacy.Summary.GatedFindings = 0
	current := candidateGateReport(now, nil, BuildOptions{})
	diff, err := Diff(readCandidateGateJSON(t, legacy), readCandidateGateJSON(t, current))
	if err != nil || diff.Regressions() != 0 || len(diff.NewlyGatedFindings) != 0 {
		t.Fatalf("unchanged pre-existing candidate gate = %+v, %v", diff, err)
	}
}
