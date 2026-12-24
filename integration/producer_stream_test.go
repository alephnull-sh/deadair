//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

const producerStream = "deadair-it-producer-stream"

func TestElasticProducerStream(t *testing.T) {
	waitForStack(t)
	cleanup(t)
	t.Cleanup(func() { cleanup(t) })
	t.Setenv("DEADAIR_API_KEY", provision(t))
	testProducerStream(t, esURL, asAdmin, []string{"--kibana-url", kbURL}, "--backend", "elastic", "--es-url", esURL)
}

func TestOpenSearchProducerStream(t *testing.T) {
	waitForOpenSearch(t)
	cleanupOpenSearch(t)
	t.Cleanup(func() { cleanupOpenSearch(t) })
	const detectorID = producerStream + "-detector"
	detectorURL := openSearchURL + "/" + openSearchDetectorIdx + "/_doc/" + detectorID + "?refresh=true"
	removeDetector := func() { call(t, http.MethodDelete, detectorURL, "", asOpenSearchAdmin) }
	removeDetector()
	t.Cleanup(removeDetector)
	provisionOpenSearchReadUser(t)
	seedOpenSearchDetector(t, detectorID, "Deadair IT producer stream", "low", []string{producerStream})
	t.Setenv("DEADAIR_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_API_KEY", "")
	t.Setenv("DEADAIR_OPENSEARCH_PASSWORD", openSearchReadPass)
	testProducerStream(t, openSearchURL, asOpenSearchAdmin, nil, "--backend", "opensearch", "--opensearch-url", openSearchURL, "--opensearch-username", openSearchReadUser)
}

func testProducerStream(t *testing.T, baseURL string, asFixtureAdmin func(*http.Request), scanFlags []string, connectionFlags ...string) {
	t.Helper()
	const (
		host    = "Collector East"
		dataset = "endpoint.events"
		field   = "process.command_line"
	)
	templateURL := baseURL + "/_index_template/" + producerStream
	streamURL := baseURL + "/_data_stream/" + producerStream
	writeURL := baseURL + "/" + producerStream
	removeStream := func() {
		call(t, http.MethodDelete, streamURL, "", asFixtureAdmin)
		call(t, http.MethodDelete, templateURL, "", asFixtureAdmin)
	}
	removeStream()
	t.Cleanup(removeStream)
	fixtureRequest := func(method, url, body string, wantStatus int) []byte {
		t.Helper()
		res := call(t, method, url, body, asFixtureAdmin)
		if res.status != wantStatus {
			t.Fatalf("%s %s: status %d, want %d: %s", method, url, res.status, wantStatus, res.body)
		}
		return res.body
	}
	fixtureRequest(http.MethodPut, templateURL, fmt.Sprintf(`{
		"index_patterns":[%q],"data_stream":{},
		"template":{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"properties":{"name":{"type":"keyword"}}},
			"event":{"properties":{"dataset":{"type":"keyword"}}},
			"process":{"properties":{"command_line":{"type":"keyword"}}}
		}}}
	}`, producerStream), http.StatusOK)
	fixtureRequest(http.MethodPut, streamURL, "", http.StatusOK)
	putEvent := func(timestamp time.Time, host, dataset string, withField bool) {
		t.Helper()
		process := ""
		if withField {
			process = `,"process":{"command_line":"present"}`
		}
		body := fmt.Sprintf(`{"@timestamp":%q,"host":{"name":%q},"event":{"dataset":%q}%s}`,
			timestamp.Format(time.RFC3339Nano), host, dataset, process)
		fixtureRequest(http.MethodPost, writeURL+"/_doc?refresh=true", body, http.StatusCreated)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	latest := now.Add(-6 * time.Minute).Truncate(backend.FeedBucket)
	putEvent(latest, host, dataset, true)
	rollover := fixtureRequest(http.MethodPost, writeURL+"/_rollover", "{}", http.StatusOK)
	var rolled struct {
		RolledOver bool   `json:"rolled_over"`
		OldIndex   string `json:"old_index"`
		NewIndex   string `json:"new_index"`
	}
	if err := json.Unmarshal(rollover, &rolled); err != nil || !rolled.RolledOver ||
		rolled.OldIndex == "" || rolled.NewIndex == "" || rolled.OldIndex == rolled.NewIndex {
		t.Fatalf("data stream rollover did not create a backing index: %s (%v)", rollover, err)
	}
	putEvent(latest.Add(-2*time.Minute), host, dataset, false)
	putEvent(latest.Add(-time.Minute), "Other Collector", dataset, true)
	putEvent(now.Add(-time.Minute), host, "other.events", true)

	policy := report.Policy{
		Version: 1, GateClasses: []string{report.FindingProducerStale},
		Producers: []report.ProducerPolicy{{
			ID: "collector", Source: producerStream, MaxStale: "1h",
			Match:         map[string]string{"host.name": host, "event.dataset": dataset},
			FieldPresence: &backend.FieldExpectation{Field: field, MinEvents: 2, MinPercent: 75},
		}},
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEADAIR_REDACT_KEY_FILE", "")
	args := append([]string{"scan", "--json", "--policy", path, "--include", producerStream, "--max-stale", "1h"}, connectionFlags...)
	result := scanProducerPolicy(t, append(args, scanFlags...), report.ExitHealthy)
	if len(result.Sources) != 1 || result.Sources[0].Name != producerStream || result.Sources[0].Docs != 4 || result.Sources[0].Status != "ok" {
		t.Fatalf("expected fresh stream %s with four documents: %+v", producerStream, result.Sources)
	}
	if len(result.Producers) != 1 || result.Producers[0].ID != "collector" || result.Producers[0].Source != producerStream {
		t.Fatalf("expected collector producer on %s: %+v", producerStream, result.Producers)
	}
	producer := result.Producers[0]
	obs := producer.Observation
	if obs.Status != backend.EvidenceAssessed || obs.Basis != backend.FreshnessEventTime ||
		obs.FreshnessStatus != "ok" || obs.LastEvent == nil || !obs.LastEvent.Equal(latest) {
		t.Fatalf("collector observation = %+v, want assessed and fresh at %s", obs, latest)
	}
	assertProducerPresence(t, producer, field, "below_threshold", 2, 1)

	// The newest matching event is on the original backing. Without
	// its bin, the cadence falls five minutes short of the six-hour span.
	for i := 1; i <= 12; i++ {
		putEvent(latest.Add(-time.Duration(i)*30*time.Minute), host, dataset, true)
	}
	obs = scanSuggestedFeed(t, producerStream, "event.dataset", dataset, connectionFlags, scanFlags)
	if obs.FreshnessStatus != "ok" || !obs.LastEvent.Equal(latest) {
		t.Fatalf("suggested dataset observation = %+v, want fresh with last event at %s", obs, latest)
	}
}
