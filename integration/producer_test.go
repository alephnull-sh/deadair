//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/cli"
	"github.com/alephnull-sh/deadair/internal/report"
)

const (
	producerIndex  = "deadair-it-producer"
	producerRuleID = "deadair-it-producer-detection"
)

func TestElasticProducerPolicy(t *testing.T) {
	waitForStack(t)
	cleanup(t)
	t.Cleanup(func() { cleanup(t) })
	rulesURL := kbURL + "/api/detection_engine/rules"
	removeRule := func() { call(t, http.MethodDelete, rulesURL+"?rule_id="+producerRuleID, "", asAdmin) }
	removeRule()
	t.Cleanup(removeRule)
	admin(t, http.MethodPost, rulesURL, fmt.Sprintf(`{
		"rule_id":%q,"name":"Deadair IT producer rule","description":"Shared producer index",
		"risk_score":42,"severity":"low","type":"query","query":"*:*","language":"kuery",
		"index":[%q],"interval":"5m","from":"now-6m","enabled":true
	}`, producerRuleID, producerIndex), http.StatusOK)
	t.Setenv("DEADAIR_API_KEY", provision(t))
	testProducerPolicy(t, esURL, asAdmin, "--backend", "elastic", "--es-url", esURL, "--kibana-url", kbURL)
}

func TestOpenSearchProducerPolicy(t *testing.T) {
	waitForOpenSearch(t)
	cleanupOpenSearch(t)
	t.Cleanup(func() { cleanupOpenSearch(t) })
	detectorURL := openSearchURL + "/" + openSearchDetectorIdx + "/_doc/" + producerRuleID + "?refresh=true"
	removeDetector := func() { call(t, http.MethodDelete, detectorURL, "", asOpenSearchAdmin) }
	removeDetector()
	t.Cleanup(removeDetector)
	provisionOpenSearchReadUser(t)
	seedOpenSearchDetector(t, producerRuleID, "Deadair IT producer detector", "low", []string{producerIndex})
	t.Setenv("DEADAIR_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_PASSWORD", openSearchReadPass)
	testProducerPolicy(t, openSearchURL, asOpenSearchAdmin, "--backend", "opensearch", "--opensearch-url", openSearchURL, "--opensearch-username", openSearchReadUser)
}

func testProducerPolicy(t *testing.T, baseURL string, asFixtureAdmin func(*http.Request), connectionFlags ...string) {
	t.Helper()
	const (
		edgeHost       = "Edge* HQ"
		edgeAgent      = "edge-agent"
		collectorHost  = "Collector West"
		collectorAgent = "collector-agent"
		field          = "process.command_line"
		batchSize      = 20
	)
	indexURL := baseURL + "/" + producerIndex
	removeIndex := func() { call(t, http.MethodDelete, indexURL, "", asFixtureAdmin) }
	removeIndex()
	t.Cleanup(removeIndex)
	fixtureRequest := func(method, suffix, body string, wantStatus int) {
		t.Helper()
		res := call(t, method, indexURL+suffix, body, asFixtureAdmin)
		if res.status != wantStatus {
			t.Fatalf("%s %s: status %d, want %d: %s", method, suffix, res.status, wantStatus, res.body)
		}
	}
	fixtureRequest(http.MethodPut, "", `{
		"settings":{"number_of_shards":1,"number_of_replicas":0},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"properties":{"name":{"type":"keyword"}}},
			"agent":{"properties":{"id":{"type":"keyword"}}},
			"process":{"properties":{"command_line":{"type":"keyword","ignore_above":8}}}
		}}
	}`, http.StatusOK)
	putEvent := func(id, host, agent string, timestamp time.Time, command string, status int) {
		t.Helper()
		body := fmt.Sprintf(`{"@timestamp":%q,"host":{"name":%q},"agent":{"id":%q},"process":{"command_line":%q}}`,
			timestamp.Format(time.RFC3339Nano), host, agent, command)
		fixtureRequest(http.MethodPut, "/_doc/"+id, body, status)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	recent, old := now.Add(-5*time.Minute), now.Add(-2*time.Hour)
	putEvent("edge-old", edgeHost, edgeAgent, old, "present", http.StatusCreated)
	putEvent("edge-wildcard-decoy", "Edge-01 HQ", edgeAgent, recent, "present", http.StatusCreated)
	putEvent("edge-case-decoy", "edge* HQ", edgeAgent, recent, "present", http.StatusCreated)
	putEvent("edge-agent-decoy", edgeHost, "other-agent", recent, "present", http.StatusCreated)
	putEvent("collector-old", collectorHost, collectorAgent, old, "present", http.StatusCreated)
	for i := 0; i < batchSize; i++ {
		// These values are in _source but exceed the mapping's ignore_above limit.
		putEvent(fmt.Sprintf("collector-%d", i), collectorHost, collectorAgent, recent, "unindexed-value", http.StatusCreated)
	}
	fixtureRequest(http.MethodPost, "/_refresh", "", http.StatusOK)

	expectation := &backend.FieldExpectation{Field: field, MinEvents: 10, MinPercent: 90}
	policy := report.Policy{
		Version: 1, GateClasses: []string{report.FindingProducerStale},
		Producers: []report.ProducerPolicy{
			{ID: "edge", Source: producerIndex, Match: map[string]string{"host.name": edgeHost, "agent.id": edgeAgent}, MaxStale: "1h", FieldPresence: expectation},
			{ID: "collector", Source: producerIndex, Match: map[string]string{"host.name": collectorHost, "agent.id": collectorAgent}, MaxStale: "1h", FieldPresence: expectation},
		},
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEADAIR_REDACT_KEY_FILE", "")
	args := append([]string{"scan", "--json", "--policy", policyPath, "--include", producerIndex, "--max-stale", "1h"}, connectionFlags...)

	before := scanProducerPolicy(t, args, report.ExitFindings)
	if len(before.Sources) != 1 || before.Sources[0].Name != producerIndex || before.Sources[0].Status != "ok" {
		t.Fatalf("shared index should stay fresh: %+v", before.Sources)
	}
	edge := assertProducerObservation(t, before, "edge", "stale", old)
	assertProducerPresence(t, edge, field, "insufficient_data", 0, 0)
	collector := assertProducerObservation(t, before, "collector", "ok", recent)
	assertProducerPresence(t, collector, field, "below_threshold", batchSize, 0)
	var staleID string
	for _, finding := range before.Findings {
		if finding.Class == report.FindingProducerStale && finding.Source == producerIndex && finding.Dependency == edge.ID && finding.Gates {
			staleID = finding.ID
		}
	}
	if staleID == "" {
		t.Fatalf("missing gated producer finding for edge: %+v", before.Findings)
	}

	recoveredAt := time.Now().UTC().Truncate(time.Millisecond)
	putEvent("edge-recovered", edgeHost, edgeAgent, recoveredAt, "present", http.StatusCreated)
	fixtureRequest(http.MethodPost, "/_refresh", "", http.StatusOK)
	recovered := scanProducerPolicy(t, args, report.ExitHealthy)
	assertProducerObservation(t, recovered, "edge", "ok", recoveredAt)
	collector = assertProducerObservation(t, recovered, "collector", "ok", recent)
	assertProducerPresence(t, collector, field, "below_threshold", batchSize, 0)
	for _, finding := range recovered.Findings {
		if finding.Source == producerIndex || finding.Dependency == collector.ID {
			t.Errorf("field presence generated a finding: %+v", finding)
		}
	}
	diff, err := report.Diff(before, recovered)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.RecoveredFindings) != 1 || diff.RecoveredFindings[0].ID != staleID {
		t.Fatalf("producer finding %s did not recover: %+v", staleID, diff)
	}

	for i := 0; i < batchSize; i++ {
		putEvent(fmt.Sprintf("collector-%d", i), collectorHost, collectorAgent, recent, "present", http.StatusOK)
	}
	fixtureRequest(http.MethodPost, "/_refresh", "", http.StatusOK)
	after := scanProducerPolicy(t, args, report.ExitHealthy)
	collector = assertProducerObservation(t, after, "collector", "ok", recent)
	assertProducerPresence(t, collector, field, "within_threshold", batchSize, batchSize)
}

func scanProducerPolicy(t *testing.T, args []string, wantExit int) *report.Report {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(args, &stdout, &stderr)
	if code != wantExit {
		t.Fatalf("exit = %d, want %d\nstderr: %s\nstdout: %s", code, wantExit, stderr.String(), stdout.String())
	}
	var result report.Report
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("parsing report: %v", err)
	}
	return &result
}

func assertProducerObservation(t *testing.T, result *report.Report, id, freshness string, lastEvent time.Time) report.ProducerHealth {
	t.Helper()
	for _, producer := range result.Producers {
		if producer.ID != id {
			continue
		}
		obs := producer.Observation
		if producer.Source != producerIndex || obs.Status != backend.EvidenceAssessed || obs.Basis != backend.FreshnessEventTime ||
			obs.FreshnessStatus != freshness || obs.LastEvent == nil || !obs.LastEvent.Equal(lastEvent) {
			t.Fatalf("producer %s observation = %+v, want assessed %s at %s", id, obs, freshness, lastEvent)
		}
		return producer
	}
	t.Fatalf("producer %s absent from report: %+v", id, result.Producers)
	return report.ProducerHealth{}
}

func assertProducerPresence(t *testing.T, producer report.ProducerHealth, field, verdict string, events, withValue int64) {
	t.Helper()
	presence := producer.FieldPresence
	if presence == nil || presence.Field != field || presence.Status != backend.EvidenceAssessed || presence.Method != "indexed" ||
		presence.Verdict != verdict || presence.Events != events || presence.WithValue != withValue {
		t.Errorf("producer %s presence = %+v, want assessed indexed %s with %d of %d documents", producer.ID, presence, verdict, withValue, events)
	}
}
