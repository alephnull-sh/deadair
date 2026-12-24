package searchcatalog_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
	"github.com/alephnull-sh/deadair/internal/backend/searchcatalog"
)

type catalogClient interface {
	SourceCatalog(context.Context) ([]backend.Source, error)
	CandidateFreshness(context.Context, []backend.Source) error
	Sources(context.Context) ([]backend.Source, error)
}

var completionCases = []struct {
	name     string
	metadata string
	complete bool
}{
	{name: "complete", metadata: `"timed_out":false,"_shards":{"total":2,"successful":2,"failed":0}`, complete: true},
	{name: "timed-out", metadata: `"timed_out":true,"_shards":{"total":2,"successful":2,"failed":0}`},
	{name: "terminated-early", metadata: `"terminated_early":true,"_shards":{"total":2,"successful":2,"failed":0}`},
	{name: "failed-shard", metadata: `"timed_out":false,"_shards":{"total":2,"successful":1,"failed":1}`},
	{name: "missing-shard", metadata: `"timed_out":false,"_shards":{"total":2,"successful":1,"failed":0}`},
}

func TestCandidateFreshnessUsesOnlySelectedCatalogSources(t *testing.T) {
	stamp := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	for _, test := range completionCases {
		for _, name := range []string{"elastic", "opensearch"} {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				var selectedReads, unrelatedReads atomic.Int32
				mux := http.NewServeMux()
				mux.HandleFunc("/_data_stream/_stats", func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `{"data_streams":[]}`)
				})
				mux.HandleFunc("/_cat/indices", func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `[
						{"index":"selected","docs.count":"10"},
						{"index":"empty","docs.count":"0"},
						{"index":"unrelated","docs.count":"10"}
					]`)
				})
				mux.HandleFunc("/selected/_search", func(w http.ResponseWriter, r *http.Request) {
					selectedReads.Add(1)
					if r.URL.Query().Get("allow_partial_search_results") != "false" {
						t.Error("expected partial search results to be disabled")
					}
					fmt.Fprintf(w, `{%s,"aggregations":{"latest":{"value":%d}}}`, test.metadata, stamp.UnixMilli())
				})
				mux.HandleFunc("/unrelated/_search", func(w http.ResponseWriter, _ *http.Request) {
					unrelatedReads.Add(1)
					http.Error(w, "unrelated source cannot be read", http.StatusForbidden)
				})
				mux.HandleFunc("/empty/_search", func(http.ResponseWriter, *http.Request) {
					t.Error("empty index was searched")
				})
				server := httptest.NewServer(mux)
				defer server.Close()

				var client catalogClient = &elastic.Client{ESURL: server.URL, HTTP: server.Client()}
				if name == "opensearch" {
					client = &opensearch.Client{URL: server.URL, HTTP: server.Client()}
				}
				ctx := context.Background()
				sources, err := client.SourceCatalog(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(sources) != 3 || selectedReads.Load() != 0 || unrelatedReads.Load() != 0 {
					t.Fatalf("catalog returned %d sources with %d selected and %d unrelated searches", len(sources), selectedReads.Load(), unrelatedReads.Load())
				}
				if err := client.CandidateFreshness(ctx, sources[:2]); err != nil {
					t.Fatal(err)
				}
				want := time.Time{}
				status := backend.EvidenceIncomplete
				if test.complete {
					want = stamp
					status = backend.EvidenceAssessed
				}
				if observed := sources[0].Freshness; observed.Status != status || !observed.LastEvent.Equal(want) || observed.ObservedAt.IsZero() {
					t.Fatalf("freshness evidence = %+v, want %s and timestamp %v", observed, status, want)
				}
				if selectedReads.Load() != 1 || unrelatedReads.Load() != 0 || !sources[0].LastEvent.Equal(want) || !sources[2].LastEvent.IsZero() {
					t.Fatalf("candidate observations = %+v with %d selected and %d unrelated searches", sources, selectedReads.Load(), unrelatedReads.Load())
				}
				installed, err := client.Sources(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(installed) != 3 || selectedReads.Load() != 2 || unrelatedReads.Load() != 1 || !installed[0].LastEvent.Equal(want) {
					t.Fatalf("installed observations = %+v with %d selected and %d unrelated searches", installed, selectedReads.Load(), unrelatedReads.Load())
				}
			})
		}
	}
}

func TestFillFreshnessStopsSchedulingOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sources := []backend.Source{{Name: "selected", Docs: 1}, {Name: "queued", Docs: 1}}
	stamp := time.Now()
	var reads atomic.Int32
	err := searchcatalog.FillFreshness(ctx, sources, 1, func(_ context.Context, name string) backend.FreshnessEvidence {
		reads.Add(1)
		if name != sources[0].Name {
			t.Errorf("started %q after cancellation", name)
		}
		cancel()
		return backend.FreshnessEvidence{Status: backend.EvidenceAssessed, LastEvent: stamp}
	})
	if !errors.Is(err, context.Canceled) || reads.Load() != 1 || !sources[0].LastEvent.IsZero() || !sources[1].LastEvent.IsZero() {
		t.Fatalf("canceled after %d reads with error %v and observations %+v", reads.Load(), err, sources)
	}
}

func TestIncompleteSearchCannotAssessLagOrDetectorInventory(t *testing.T) {
	stamp := time.Now()
	for _, test := range completionCases {
		t.Run(test.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/logs/_search", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{%s,"hits":{"hits":[{"fields":{"@timestamp":[%d],"event.ingested":[%d]}}]}}`,
					test.metadata, stamp.Add(-time.Minute).UnixMilli(), stamp.UnixMilli())
			})
			mux.HandleFunc("/_plugins/_security_analytics/detectors/_search", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{%s,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`, test.metadata)
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			ctx := context.Background()

			elasticClient := &elastic.Client{ESURL: server.URL, HTTP: server.Client()}
			lag, err := elasticClient.IngestLagEvidence(ctx, []backend.Source{{Name: "logs", Docs: 1}})
			if err != nil {
				t.Fatal(err)
			}
			want := backend.EvidenceIncomplete
			if test.complete {
				want = backend.EvidenceAssessed
			}
			if lag["logs"].Status != want {
				t.Errorf("lag = %+v, want %s", lag["logs"], want)
			}

			openSearchClient := &opensearch.Client{URL: server.URL, HTTP: server.Client()}
			rules, err := openSearchClient.Rules(ctx)
			if (err == nil) != test.complete || len(rules) != 0 {
				t.Errorf("detector inventory = %+v, %v, want complete=%t and no rules", rules, err, test.complete)
			}
		})
	}
}

func TestDetectorInventoryRejectsInexactAndIncompletePages(t *testing.T) {
	for _, total := range []string{`{"value":0,"relation":"gte"}`, `{"value":1,"relation":"eq"}`} {
		t.Run(total, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"hits":{"total":%s,"hits":[]}}`, total)
			}))
			defer server.Close()
			client := &opensearch.Client{URL: server.URL, HTTP: server.Client()}
			if rules, err := client.Rules(context.Background()); err == nil || len(rules) != 0 {
				t.Fatalf("incomplete detector inventory produced %+v, %v", rules, err)
			}
		})
	}
}

func TestPartialDataStreamStatsPreserveCatalogAndUseFallback(t *testing.T) {
	stale := time.Now().Add(-72 * time.Hour).UnixMilli()
	fresh := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	for _, name := range []string{"elastic", "opensearch"} {
		t.Run(name, func(t *testing.T) {
			var plainReads, streamReads atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/_data_stream/_stats", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"_shards":{"total":4,"successful":3,"failed":1},"data_streams":[
					{"data_stream":"logs-stream","maximum_timestamp":%d},
					{"data_stream":"logs-empty","maximum_timestamp":%d},
					{"data_stream":"logs-unknown","maximum_timestamp":%d}
				]}`, stale, stale, stale)
			})
			mux.HandleFunc("/_cat/indices", func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `[
					{"index":"plain","docs.count":"3"},
					{"index":".ds-logs-stream-2026.01.01-000001","docs.count":"5"},
					{"index":".ds-logs-empty-2026.01.01-000001","docs.count":"0"},
					{"index":".ds-logs-unknown-2026.01.01-000001","docs.count":"0"},
					{"index":".ds-logs-unknown-2026.01.02-000002","docs.count":"-"}
				]`)
			})
			sendFreshness := func(w http.ResponseWriter) {
				fmt.Fprintf(w, `{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"aggregations":{"latest":{"value":%d}}}`, fresh.UnixMilli())
			}
			mux.HandleFunc("/plain/_search", func(w http.ResponseWriter, _ *http.Request) {
				plainReads.Add(1)
				sendFreshness(w)
			})
			mux.HandleFunc("/logs-stream/_search", func(w http.ResponseWriter, _ *http.Request) {
				streamReads.Add(1)
				sendFreshness(w)
			})
			mux.HandleFunc("/logs-empty/_search", func(http.ResponseWriter, *http.Request) {
				t.Error("CAT verified an empty stream, but it was searched")
			})
			server := httptest.NewServer(mux)
			defer server.Close()

			var client catalogClient = &elastic.Client{ESURL: server.URL, HTTP: server.Client()}
			if name == "opensearch" {
				client = &opensearch.Client{URL: server.URL, HTTP: server.Client()}
			}
			ctx := context.Background()
			sources, err := client.SourceCatalog(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(sources) != 4 || plainReads.Load() != 0 || streamReads.Load() != 0 {
				t.Fatalf("catalog = %+v with %d plain and %d stream searches", sources, plainReads.Load(), streamReads.Load())
			}
			if sources[1].Docs != 5 || sources[2].Docs != 0 || sources[3].Docs != -1 || !sources[1].LastEvent.IsZero() || !sources[2].LastEvent.IsZero() || !sources[3].LastEvent.IsZero() {
				t.Fatalf("expected only CAT counts from the streams with partial stats, got %+v", sources[1:])
			}
			if err := client.CandidateFreshness(ctx, sources[:1]); err != nil {
				t.Fatal(err)
			}
			if plainReads.Load() != 1 || streamReads.Load() != 0 || !sources[0].LastEvent.Equal(fresh) {
				t.Fatalf("plain candidate = %+v with %d plain and %d stream searches", sources[0], plainReads.Load(), streamReads.Load())
			}
			if err := client.CandidateFreshness(ctx, sources[1:3]); err != nil {
				t.Fatal(err)
			}
			if plainReads.Load() != 1 || streamReads.Load() != 1 || !sources[1].LastEvent.Equal(fresh) || !sources[2].LastEvent.IsZero() {
				t.Fatalf("stream candidate = %+v with %d plain and %d stream searches", sources[1:], plainReads.Load(), streamReads.Load())
			}
		})
	}
}

func TestTimestampEvidenceDistinguishesFailedAndMissingObservations(t *testing.T) {
	const complete = `"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0}`
	for _, test := range []struct {
		name   string
		body   string
		err    error
		status backend.EvidenceStatus
		detail string
	}{
		{
			name: "missing-completion", body: `{"aggregations":{"latest":{"value":1}}}`,
			status: backend.EvidenceIncomplete, detail: "search response omitted completion metadata",
		},
		{
			name: "missing-maximum", body: `{` + complete + `}`,
			status: backend.EvidenceIncomplete, detail: "search response omitted the @timestamp maximum",
		},
		{
			name: "null-maximum", body: `{` + complete + `,"aggregations":{"latest":{"value":null}}}`,
			status: backend.EvidenceUnavailable, detail: "no usable @timestamp was returned for this source",
		},
		{
			name: "unreadable", body: `{}`, err: errors.New("remote response body with customer data"),
			status: backend.EvidenceUnavailable, detail: "timestamp search could not be read",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var response searchcatalog.MaxTimestampResponse
			if err := json.Unmarshal([]byte(test.body), &response); err != nil {
				t.Fatal(err)
			}
			got := response.Evidence(test.err)
			if got.Status != test.status || got.Detail != test.detail || !got.LastEvent.IsZero() {
				t.Fatalf("freshness evidence = %+v, want %s with %q and no timestamp", got, test.status, test.detail)
			}
		})
	}
}

func TestStreamMaximumReconcilesZeroCATCount(t *testing.T) {
	stamp := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	mux := http.NewServeMux()
	mux.HandleFunc("/_data_stream/_stats", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"_shards":{"total":2,"successful":2,"failed":0},"data_streams":[
			{"data_stream":"logs-observed","maximum_timestamp":%d},
			{"data_stream":"logs-empty","maximum_timestamp":0}
		]}`, stamp.UnixMilli())
	})
	mux.HandleFunc("/_cat/indices", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[
			{"index":".ds-logs-observed-2026.01.01-000001","docs.count":"0"},
			{"index":".ds-logs-empty-2026.01.01-000001","docs.count":"0"}
		]`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected fallback request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	for name, client := range map[string]catalogClient{
		"elastic":    &elastic.Client{ESURL: server.URL, HTTP: server.Client()},
		"opensearch": &opensearch.Client{URL: server.URL, HTTP: server.Client()},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sources, err := client.SourceCatalog(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.CandidateFreshness(ctx, sources); err != nil {
				t.Fatal(err)
			}
			if len(sources) != 2 {
				t.Fatalf("catalog = %+v, want two streams", sources)
			}
			if observed := sources[0]; observed.Name != "logs-observed" || observed.Docs != -1 || !observed.LastEvent.Equal(stamp) {
				t.Errorf("observed stream = %+v, want unknown count and timestamp %v", observed, stamp)
			}
			if empty := sources[1]; empty.Name != "logs-empty" || empty.Docs != 0 || !empty.LastEvent.IsZero() {
				t.Errorf("empty stream = %+v, want zero count and no timestamp", empty)
			}
		})
	}
}
