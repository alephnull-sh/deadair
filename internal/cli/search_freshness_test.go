package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/cli"
	"github.com/alephnull-sh/deadair/internal/report"
)

const candidateFreshnessTarget = "logs-candidate"

func TestScanRejectsBlankCandidatePathWithoutBackendReads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("blank candidate contacted backend: %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)

	for _, value := range []string{"", " \t"} {
		var stdout, stderr bytes.Buffer
		code := cli.Run([]string{"scan", "--backend", "elastic", "--es-url", server.URL, "--kibana-url", server.URL, "--json", "--rule", value}, &stdout, &stderr)
		if code != report.ExitError || stdout.Len() != 0 || !strings.Contains(stderr.String(), "must not be blank") {
			t.Errorf("blank --rule %q: exit=%d, stdout=%q, stderr=%q", value, code, stdout.String(), stderr.String())
		}
	}
}

func TestScanCandidateMeasuresOnlyResolvedSearchSources(t *testing.T) {
	fresh := strconv.FormatInt(time.Now().Add(-time.Minute).UnixMilli(), 10)
	stale := strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
	for _, tc := range []struct {
		adapter   string
		candidate string
	}{
		{"elastic", `{"rule_id":"candidate","name":"Candidate","index":["logs-candidate"]}`},
		{"opensearch", `{"name":"Candidate","detector_type":"windows","inputs":[{"detector_input":{"indices":["logs-candidate"]}}]}`},
	} {
		t.Run(tc.adapter, func(t *testing.T) {
			for _, scenario := range []struct {
				name         string
				docs         int
				value        string
				streamMax    string
				timedOut     bool
				failedShards int
				filters      []string
				wantSearches int32
				wantExit     int
				wantHealth   string
				wantEvidence backend.EvidenceStatus
				wantStatus   backend.EvidenceStatus
				wantDetail   string
			}{
				{name: "fresh", docs: 10, value: fresh, wantSearches: 1, wantExit: report.ExitHealthy, wantHealth: "ok", wantEvidence: backend.EvidenceAssessed},
				{name: "data stream stats", docs: 10, streamMax: fresh, wantExit: report.ExitHealthy, wantHealth: "ok", wantEvidence: backend.EvidenceAssessed},
				{name: "filtered", docs: 10, value: fresh, filters: []string{"--include", "logs-unrelated-00", "--exclude", candidateFreshnessTarget}, wantSearches: 1, wantExit: report.ExitHealthy, wantHealth: "unknown", wantEvidence: backend.EvidenceAssessed},
				{name: "empty", docs: 0, value: "null", wantExit: report.ExitFindings, wantHealth: "empty", wantEvidence: backend.EvidenceAssessed},
				{name: "no timestamp", docs: 10, value: "null", wantSearches: 1, wantExit: report.ExitError, wantHealth: "unknown",
					wantEvidence: backend.EvidenceIncomplete, wantStatus: backend.EvidenceUnavailable, wantDetail: "no usable @timestamp was returned for this source"},
				{name: "partial shards", docs: 10, value: stale, failedShards: 1, wantSearches: 1, wantExit: report.ExitError, wantHealth: "unknown",
					wantEvidence: backend.EvidenceIncomplete, wantStatus: backend.EvidenceIncomplete, wantDetail: "search did not complete on all shards"},
				{name: "timed out", docs: 10, value: stale, timedOut: true, wantSearches: 1, wantExit: report.ExitError, wantHealth: "unknown",
					wantEvidence: backend.EvidenceIncomplete, wantStatus: backend.EvidenceIncomplete, wantDetail: "search timed out"},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					var searches atomic.Int32
					server := candidateFreshnessServer(t, tc.adapter, scenario.docs, scenario.streamMax, func(w http.ResponseWriter, field string, fallback bool) {
						searches.Add(1)
						if field != "@timestamp" || fallback {
							t.Errorf("candidate freshness query: field=%q, fallback=%t", field, fallback)
						}
						writeCandidateTimestampResult(w, scenario.value, scenario.timedOut, scenario.failedShards)
					})
					code, got := scanCandidateFreshness(t, tc.adapter, server.URL, tc.candidate, scenario.filters...)
					if code != scenario.wantExit || searches.Load() != scenario.wantSearches {
						t.Errorf("exit=%d, timestamp searches=%d, want exit=%d, searches=%d", code, searches.Load(), scenario.wantExit, scenario.wantSearches)
					}
					if got.Scope.Mode != "candidate" || got.Summary.EnabledRules != 1 || len(got.UnusedTelemetry) != 0 {
						t.Errorf("candidate scope=%+v, summary=%+v, unused=%+v", got.Scope, got.Summary, got.UnusedTelemetry)
					}
					wantSource := candidateFreshnessTarget
					if len(scenario.filters) > 0 {
						wantSource = "logs-unrelated-00"
					}
					if len(got.Sources) != 1 || got.Sources[0].Name != wantSource || got.Sources[0].Status != scenario.wantHealth {
						t.Errorf("sources=%+v, want %s (%s)", got.Sources, wantSource, scenario.wantHealth)
					}
					res := got.InputResolutions
					if len(res) != 1 || res[0].Status != backend.ResolutionResolved || !slices.Equal(res[0].ResolvedSources, []string{candidateFreshnessTarget}) {
						t.Errorf("candidate inputs: %+v", res)
					}
					freshness := slices.IndexFunc(got.Assessments, func(a report.RuntimeAssessment) bool {
						return a.Name == report.AssessmentSourceFreshness
					})
					if freshness < 0 || got.Assessments[freshness].Status != scenario.wantEvidence {
						t.Errorf("assessments=%+v, want source freshness %s", got.Assessments, scenario.wantEvidence)
					}
					if len(scenario.filters) == 0 {
						method := "max-@timestamp"
						if scenario.wantSearches == 0 {
							method = "source-inventory"
						}
						status := scenario.wantStatus
						if status == "" {
							status = backend.EvidenceAssessed
						}
						assertCandidateObservation(t, got, backend.FreshnessEventTime, status, method, scenario.wantDetail)
					}
					if scenario.docs == 0 {
						if len(got.DeadDetections) != 1 || got.DeadDetections[0].Reason != report.ReasonStarved {
							t.Errorf("verified empty input: dead detections=%+v, want one starved rule", got.DeadDetections)
						}
					} else if len(got.DeadDetections) != 0 {
						t.Errorf("dead detections=%+v, want none", got.DeadDetections)
					}
				})
			}
		})
	}
}

func TestScanCandidateVerdictsUseRuleSpecificClocks(t *testing.T) {
	const candidates = `[
		{"rule_id":"event","name":"Event clock","index":["logs-candidate"]},
		{"rule_id":"ingest","name":"Ingestion clock","index":["logs-candidate"],"timestamp_override":"event.ingested","timestamp_override_fallback_disabled":true},
		{"rule_id":"fallback","name":"Ingestion with fallback","index":["logs-candidate"],"timestamp_override":"event.ingested"}
	]`
	fresh := strconv.FormatInt(time.Now().Add(-time.Minute).UnixMilli(), 10)
	stale := strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
	for _, tc := range []struct {
		name            string
		timeout         backend.FreshnessBasis
		missingFallback bool
		wantStarved     bool
		exit            int
	}{
		{name: "complete", wantStarved: true, exit: report.ExitFindings},
		{name: "incomplete event clock", timeout: backend.FreshnessEventTime, wantStarved: true, exit: report.ExitError},
		{name: "incomplete ingestion search", timeout: backend.FreshnessIngestionTime, exit: report.ExitError},
		{name: "missing fallback maximum", missingFallback: true, wantStarved: true, exit: report.ExitError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var eventQueries, ingestionQueries atomic.Int32
			server := candidateFreshnessServer(t, "elastic", 10, "", func(w http.ResponseWriter, field string, fallback bool) {
				switch field {
				case "@timestamp":
					eventQueries.Add(1)
					if fallback {
						t.Error("event-clock query requested the ingestion fallback")
					}
					writeCandidateTimestampResult(w, fresh, tc.timeout == backend.FreshnessEventTime, 0)
				case "event.ingested":
					ingestionQueries.Add(1)
					if !fallback {
						t.Error("shared ingestion query did not include the fallback bucket")
					}
					maxima := fmt.Sprintf(`"ingested":{"latest":{"value":%s}}`, stale)
					if !tc.missingFallback {
						maxima += fmt.Sprintf(`,"fallback":{"latest":{"value":%s}}`, fresh)
					}
					fmt.Fprintf(w, `{"timed_out":%t,"_shards":{"total":2,"successful":2,"failed":0},"aggregations":{%s}}`,
						tc.timeout == backend.FreshnessIngestionTime, maxima)
				default:
					t.Errorf("unexpected timestamp query for %q", field)
				}
			})
			code, got := scanCandidateFreshness(t, "elastic", server.URL, candidates)
			dead := got.DeadDetections
			if code != tc.exit {
				t.Errorf("exit=%d, want %d", code, tc.exit)
			}
			if tc.wantStarved {
				if len(dead) != 1 || dead[0].RuleID != "ingest" || dead[0].Reason != report.ReasonStarved {
					t.Errorf("dead detections=%+v, want only the strict ingestion rule starved", dead)
				}
			} else if len(dead) != 0 {
				t.Errorf("dead detections=%+v, want none with incomplete ingestion evidence", dead)
			}
			if got.Summary.EnabledRules != 3 || eventQueries.Load() != 1 || ingestionQueries.Load() != 1 {
				t.Errorf("enabled=%d, event searches=%d, ingestion searches=%d, want 3 rules and 1 search per clock family",
					got.Summary.EnabledRules, eventQueries.Load(), ingestionQueries.Load())
			}
			eventStatus, strictStatus, fallbackStatus := backend.EvidenceAssessed, backend.EvidenceAssessed, backend.EvidenceAssessed
			eventDetail, strictDetail, fallbackDetail := "", "", ""
			switch tc.timeout {
			case backend.FreshnessEventTime:
				eventStatus, eventDetail = backend.EvidenceIncomplete, "search timed out"
			case backend.FreshnessIngestionTime:
				strictStatus, strictDetail = backend.EvidenceIncomplete, "event.ingested search timed out"
				fallbackStatus, fallbackDetail = strictStatus, strictDetail
			}
			if tc.missingFallback {
				fallbackStatus, fallbackDetail = backend.EvidenceIncomplete, "@timestamp fallback timestamp search returned an invalid maximum"
			}
			assertCandidateObservation(t, got, backend.FreshnessEventTime, eventStatus, "max-@timestamp", eventDetail)
			assertCandidateObservation(t, got, backend.FreshnessIngestionTime, strictStatus, "max-event.ingested", strictDetail)
			assertCandidateObservation(t, got, backend.FreshnessIngestionFallback, fallbackStatus, "max-event.ingested-with-@timestamp-fallback", fallbackDetail)
		})
	}
}

func assertCandidateObservation(t *testing.T, got report.Report, clock backend.FreshnessBasis, status backend.EvidenceStatus, method, detail string) {
	t.Helper()
	if len(got.SourceImpacts) != 1 || got.SourceImpacts[0].Source != candidateFreshnessTarget {
		t.Fatalf("source impacts=%+v, want only %s", got.SourceImpacts, candidateFreshnessTarget)
	}
	observations := got.SourceImpacts[0].Freshness
	i := slices.IndexFunc(observations, func(obs report.SourceObservation) bool { return obs.Clock() == clock })
	if i < 0 {
		t.Fatalf("missing %s observation: %+v", clock, observations)
	}
	obs := observations[i]
	if obs.Status != status || obs.Method != method || obs.Detail != detail || obs.ObservedAt.IsZero() {
		t.Errorf("%s observation=%+v, want status %s, method %q, detail %q, and observation time", clock, obs, status, method, detail)
	}
}

func candidateFreshnessServer(t *testing.T, adapter string, docs int, streamMax string, search func(http.ResponseWriter, string, bool)) *httptest.Server {
	t.Helper()
	version := "9.5.6"
	if adapter == "opensearch" {
		version = "3.10.0"
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `{"version":{"number":%q}}`, version)
		case "/_data_stream/_stats":
			if streamMax != "" {
				fmt.Fprintf(w, `{"_shards":{"total":1,"successful":1,"failed":0},"data_streams":[{"data_stream":%q,"maximum_timestamp":%s}]}`, candidateFreshnessTarget, streamMax)
			} else {
				fmt.Fprint(w, `{"data_streams":[]}`)
			}
		case "/_cat/indices":
			index := candidateFreshnessTarget
			if streamMax != "" {
				index = ".ds-" + index + "-2026.01.01-000001"
			}
			fmt.Fprintf(w, `[{"index":%q,"docs.count":"%d","store.size":"10"}`, index, docs)
			for i := range 12 {
				fmt.Fprintf(w, `,{"index":"logs-unrelated-%02d","docs.count":"10","store.size":"10"}`, i)
			}
			fmt.Fprint(w, "]")
		case "/_resolve/index/" + candidateFreshnessTarget:
			if streamMax != "" {
				fmt.Fprintf(w, `{"data_streams":[{"name":%q}]}`, candidateFreshnessTarget)
			} else {
				fmt.Fprintf(w, `{"indices":[{"name":%q}]}`, candidateFreshnessTarget)
			}
		case "/" + candidateFreshnessTarget + "/_search":
			field, fallback := readCandidateTimestampQuery(t, r)
			search(w, field, fallback)
		default:
			t.Errorf("candidate unexpectedly requested %s %s", r.Method, r.URL)
			http.Error(w, "read denied", http.StatusForbidden)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func scanCandidateFreshness(t *testing.T, adapter, url, candidate string, filters ...string) (int, report.Report) {
	t.Helper()
	t.Setenv("DEADAIR_API_KEY", "fixture")
	t.Setenv("DEADAIR_OPENSEARCH_API_KEY", "fixture")
	t.Setenv("DEADAIR_OPENSEARCH_USERNAME", "")
	t.Setenv("DEADAIR_OPENSEARCH_PASSWORD", "")
	file := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(file, []byte(candidate), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", "--backend", adapter, "--es-url", url, "--kibana-url", url, "--opensearch-url", url,
		"--json", "--timeout", "5s", "--max-stale", "30m", "--rule", file}
	var stdout, stderr bytes.Buffer
	code := cli.Run(append(args, filters...), &stdout, &stderr)
	var got report.Report
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("exit=%d, JSON report error=%v, stderr=%s", code, err, stderr.String())
	}
	return code, got
}

func readCandidateTimestampQuery(t *testing.T, r *http.Request) (string, bool) {
	t.Helper()
	if r.Method != http.MethodPost || r.URL.Query().Get("allow_partial_search_results") != "false" {
		t.Errorf("timestamp search request: %s %s", r.Method, r.URL)
	}
	var body struct {
		Aggs struct {
			Latest struct {
				Max struct{ Field string }
			}
			Ingested json.RawMessage
			Fallback json.RawMessage
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("timestamp search body: %v", err)
	}
	if len(body.Aggs.Ingested) != 0 {
		return "event.ingested", len(body.Aggs.Fallback) != 0
	}
	return body.Aggs.Latest.Max.Field, false
}

func writeCandidateTimestampResult(w http.ResponseWriter, value string, timedOut bool, failed int) {
	fmt.Fprintf(w, `{"timed_out":%t,"_shards":{"total":2,"successful":%d,"failed":%d},"aggregations":{"latest":{"value":%s}}}`,
		timedOut, 2-failed, failed, value)
}
