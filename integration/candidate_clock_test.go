//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/cli"
	"github.com/alephnull-sh/deadair/internal/report"
)

type candidateClockExpectation struct {
	clock  backend.FreshnessBasis
	status string
}

func TestElasticCandidateClocks(t *testing.T) {
	waitForStack(t)
	now := time.Now().UTC()
	prefix := fmt.Sprintf("deadair-it-elastic-clock-%d", now.UnixNano())
	keyBody := fmt.Sprintf(`{"name":%q,"role_descriptors":{"deadair_monitor":%s}}`, prefix, deadairRole)
	keyResponse := admin(t, http.MethodPost, esURL+"/_security/api_key", keyBody, http.StatusOK)
	var key struct{ ID, Encoded string }
	if err := json.Unmarshal(keyResponse, &key); err != nil || key.ID == "" || key.Encoded == "" {
		t.Fatalf("unusable fixture API key response: %v", err)
	}
	t.Cleanup(func() {
		admin(t, http.MethodDelete, esURL+"/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, key.ID), http.StatusOK)
	})
	t.Setenv("DEADAIR_API_KEY", key.Encoded)
	connection := []string{"--backend", "elastic", "--es-url", esURL, "--kibana-url", kbURL}
	recent, old := now.Format(time.RFC3339), now.Add(-72*time.Hour).Format(time.RFC3339)
	recentEvent := fmt.Sprintf(`{"@timestamp":%q}`, recent)
	for _, tt := range []struct {
		name, document string
		exit           int
		clocks         []candidateClockExpectation
	}{
		{"missing-timestamp", `{"message":"present"}`, report.ExitError,
			[]candidateClockExpectation{{backend.FreshnessEventTime, "unknown"}}},
		{"shared-index", fmt.Sprintf(`{"@timestamp":%q,"event":{"ingested":%q}}`, old, recent), report.ExitFindings,
			[]candidateClockExpectation{{backend.FreshnessEventTime, "stale"}, {backend.FreshnessIngestionTime, "ok"}}},
		{"fallback", recentEvent, report.ExitHealthy,
			[]candidateClockExpectation{{backend.FreshnessIngestionFallback, "ok"}}},
		{"strict-missing-override", recentEvent, report.ExitError,
			[]candidateClockExpectation{{backend.FreshnessIngestionTime, "unknown"}}},
		{"override-precedes-fallback", fmt.Sprintf(`{"@timestamp":%q,"event":{"ingested":%q}}`, recent, old), report.ExitFindings,
			[]candidateClockExpectation{{backend.FreshnessIngestionFallback, "stale"}, {backend.FreshnessEventTime, "ok"}}},
		{"empty", "", report.ExitFindings,
			[]candidateClockExpectation{{backend.FreshnessEventTime, "empty"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index := prefix + "-" + tt.name
			docs := seedCandidateClockIndex(t, esURL+"/"+index, tt.document, admin)
			var rules []json.RawMessage
			for _, want := range tt.clocks {
				override := ""
				if want.clock != backend.FreshnessEventTime {
					override = fmt.Sprintf(`,"timestamp_override":"event.ingested","timestamp_override_fallback_disabled":%t`,
						want.clock == backend.FreshnessIngestionTime)
				}
				id := index + "-" + string(want.clock)
				rules = append(rules, json.RawMessage(fmt.Sprintf(`{"rule_id":%q,"name":%q,"type":"query","index":[%q]%s}`,
					id, id, index, override)))
			}
			result := scanCandidateClocks(t, connection, rules, tt.exit)
			assertCandidateClocks(t, result, index, docs, tt.clocks...)
		})
	}
}

func TestOpenSearchCandidateClock(t *testing.T) {
	waitForOpenSearch(t)
	cleanupOpenSearch(t)
	t.Cleanup(func() { cleanupOpenSearch(t) })
	provisionOpenSearchReadUser(t)
	t.Setenv("DEADAIR_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_PASSWORD", openSearchReadPass)
	connection := []string{"--backend", "opensearch", "--opensearch-url", openSearchURL, "--opensearch-username", openSearchReadUser}
	index := fmt.Sprintf("deadair-it-opensearch-clock-%d", time.Now().UnixNano())
	docs := seedCandidateClockIndex(t, openSearchURL+"/"+index, `{"message":"present"}`, osAdmin)
	id := index + "-" + string(backend.FreshnessEventTime)
	rule := json.RawMessage(fmt.Sprintf(`{"name":%q,"detector_type":"windows","inputs":[{"detector_input":{"indices":[%q]}}]}`, id, index))
	result := scanCandidateClocks(t, connection, rule, report.ExitError)
	assertCandidateClocks(t, result, index, docs, candidateClockExpectation{backend.FreshnessEventTime, "unknown"})
}

func seedCandidateClockIndex(t *testing.T, indexURL, document string, request func(*testing.T, string, string, string, int) []byte) int64 {
	t.Helper()
	request(t, http.MethodPut, indexURL, `{
		"settings":{"number_of_shards":1,"number_of_replicas":0},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"ingested":{"type":"date"}}}}}
	}`, http.StatusOK)
	t.Cleanup(func() { request(t, http.MethodDelete, indexURL, "", http.StatusOK) })
	if document == "" {
		return 0
	}
	request(t, http.MethodPut, indexURL+"/_doc/sample?refresh=true", document, http.StatusCreated)
	return 1
}

func scanCandidateClocks(t *testing.T, connection []string, rules any, wantExit int) *report.Report {
	t.Helper()
	t.Setenv("DEADAIR_REDACT_KEY_FILE", "")
	data, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := append([]string{"scan", "--json", "--max-stale", "1h", "--rule", path}, connection...)
	if got := cli.Run(args, &stdout, &stderr); got != wantExit {
		t.Fatalf("exit = %d, want %d\nstderr: %s\nstdout: %s", got, wantExit, stderr.String(), stdout.String())
	}
	var result report.Report
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("candidate report: %v\nstderr: %s", err, stderr.String())
	}
	return &result
}

func assertCandidateClocks(t *testing.T, result *report.Report, index string, docs int64, clocks ...candidateClockExpectation) {
	t.Helper()
	if result.Scope.Mode != "candidate" || len(result.Sources) != 1 || result.Sources[0].Name != index || result.Sources[0].Docs != docs {
		t.Fatalf("expected candidate source %s with %d documents, got scope %+v and sources %+v", index, docs, result.Scope, result.Sources)
	}
	if len(result.SourceImpacts) != 1 || result.SourceImpacts[0].Source != index {
		t.Fatalf("expected resolved source %s, got %+v", index, result.SourceImpacts)
	}
	impact := result.SourceImpacts[0]
	if len(impact.Freshness) != len(clocks) || len(impact.Detections) != len(clocks) {
		t.Fatalf("source impact = %+v, want %d clock observations and consumers", impact, len(clocks))
	}
	var deadIDs []string
	for _, want := range clocks {
		id := index + "-" + string(want.clock)
		if !slices.ContainsFunc(impact.Detections, func(rule report.SourceConsumer) bool {
			return rule.RuleID == id && rule.Clock() == want.clock
		}) {
			t.Errorf("missing resolved candidate %s on clock %s: %+v", id, want.clock, impact.Detections)
		}
		if !slices.ContainsFunc(impact.Freshness, func(obs report.SourceObservation) bool {
			return obs.Clock() == want.clock && obs.FreshnessStatus == want.status
		}) {
			t.Errorf("missing %s observation for clock %s: %+v", want.status, want.clock, impact.Freshness)
		}
		if want.status == "stale" || want.status == "empty" {
			deadIDs = append(deadIDs, id)
		}
	}
	if len(result.DeadDetections) != len(deadIDs) {
		t.Fatalf("dead detections = %+v, want %v", result.DeadDetections, deadIDs)
	}
	for _, dead := range result.DeadDetections {
		if !slices.Contains(deadIDs, dead.RuleID) || dead.Reason != report.ReasonStarved {
			t.Errorf("unexpected dead detection: %+v", dead)
		}
	}
}
