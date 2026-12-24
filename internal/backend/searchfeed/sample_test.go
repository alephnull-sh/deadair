package searchfeed_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
)

func sampleRequest() backend.FeedSampleRequest {
	return backend.FeedSampleRequest{
		Source: "logs-east.events",
		Field:  "host.name",
		End:    time.Date(2026, 1, 23, 13, 25, 0, 0, time.FixedZone("fixture", 19800)),
	}
}

func sampleBucket(q backend.FeedSampleRequest, value string) string {
	return fmt.Sprintf(`{"key":%q,"doc_count":2,"occupied":{"buckets":[{"key":%d,"doc_count":1},{"key":%d,"doc_count":1}]}}`,
		value, q.Start().UnixMilli(), q.End.Add(-backend.FeedBucket).UnixMilli())
}

func sampleResponse(otherCount int, terms ...string) string {
	return fmt.Sprintf(`{"timed_out":false,"_shards":{"total":2,"successful":2,"failed":0},"aggregations":{"identities":{"doc_count_error_upper_bound":0,"sum_other_doc_count":%d,"buckets":[%s]}}}`,
		otherCount, strings.Join(terms, ","))
}

func TestFeedSamplesRequest(t *testing.T) {
	for _, openSearch := range []bool{false, true} {
		t.Run(fmt.Sprintf("opensearch=%t", openSearch), func(t *testing.T) {
			q := sampleRequest()
			f := sampleFixture{
				t: t, q: q, openSearch: openSearch, stream: openSearch,
				response: sampleResponse(0, sampleBucket(q, "agent-a"), sampleBucket(q, "agent-b")),
			}
			got, err := f.client().FeedSamples(context.Background(), q)
			if err != nil || len(got) != 2 {
				t.Fatalf("got %v, %v", got, err)
			}
			want := []time.Time{q.Start().UTC(), q.End.Add(-backend.FeedBucket).UTC()}
			if got[0].Value != "agent-a" || got[1].Value != "agent-b" ||
				!slices.Equal(got[0].Buckets, want) || !slices.Equal(got[1].Buckets, want) {
				t.Fatalf("unexpected result %v", got)
			}
			wantPaths := []string{
				"/_resolve/index/" + q.Source, "/" + q.Source + "/_field_caps",
				"/" + q.Source + "/_mapping", "/" + q.Source + "/_search",
			}
			if openSearch {
				wantPaths[2] += "/field/" + q.Field + ",@timestamp"
				wantPaths = append(wantPaths, wantPaths[0])
			}
			if !slices.Equal(f.paths, wantPaths) {
				t.Fatalf("unexpected requests %v", f.paths)
			}
		})
	}
}

func TestFeedSamplesBoundsAndQuietSource(t *testing.T) {
	q := sampleRequest()
	f := sampleFixture{t: t, q: q, response: sampleResponse(0)}
	if got, err := f.client().FeedSamples(context.Background(), q); len(got) != 0 || err != nil {
		t.Fatalf("quiet source returned %v, %v", got, err)
	}
	terms := make([]string, backend.FeedSampleLimit+1)
	for i := range terms {
		terms[i] = sampleBucket(q, fmt.Sprintf("identity-%02d", i))
	}
	f.response = sampleResponse(1, terms[:backend.FeedSampleLimit]...)
	if got, err := f.client().FeedSamples(context.Background(), q); len(got) != backend.FeedSampleLimit || err != nil {
		t.Fatalf("full page returned %d identities, %v", len(got), err)
	}
	f.response = sampleResponse(0, terms...)
	if got, err := f.client().FeedSamples(context.Background(), q); got != nil || err == nil {
		t.Fatalf("over-limit page returned %d identities, %v", len(got), err)
	}
}

func TestFeedSamplesRejectsUnsafeInputs(t *testing.T) {
	f := sampleFixture{t: t, q: sampleRequest()}
	c := f.client()
	for _, tc := range []struct{ source, field string }{
		{"", "host.name"}, {"logs-*", "host.name"}, {"remote:logs", "host.name"},
		{"logs,other", "host.name"}, {"logs/../other", "host.name"}, {"logs", "source.ip"},
	} {
		q := f.q
		q.Source, q.Field = tc.source, tc.field
		if _, err := c.FeedSamples(context.Background(), q); err == nil {
			t.Fatalf("accepted %q, %q", tc.source, tc.field)
		}
	}
	unaligned := f.q
	unaligned.End = unaligned.End.Add(time.Second)
	if _, err := c.FeedSamples(context.Background(), unaligned); err == nil {
		t.Fatal("accepted an unaligned sampling window")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.FeedSamples(ctx, f.q); !errors.Is(err, context.Canceled) || len(f.paths) != 0 {
		t.Fatalf("canceled validation returned %v after %d requests", err, len(f.paths))
	}
}

func TestFeedSamplesRequiresExactStableSchema(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configure  func(*sampleFixture)
		wantSearch bool
	}{
		{"alias", func(f *sampleFixture) { f.alias = true }, false},
		{"non-aggregatable identity", func(f *sampleFixture) { f.nonAggregatable = true }, false},
		{"normalized identity", func(f *sampleFixture) { f.mappingOptions = `,"normalizer":"lowercase"` }, false},
		{"null identity", func(f *sampleFixture) { f.mappingOptions = `,"null_value":"unknown"` }, false},
		{"scripted identity", func(f *sampleFixture) { f.mappingOptions = `,"script":{"lang":"painless"}` }, false},
		{"scripted clock", func(f *sampleFixture) { f.clockOptions = `,"script":{"lang":"painless"}` }, false},
		{"null clock", func(f *sampleFixture) { f.clockOptions = `,"null_value":"2026-01-23T06:00:00Z"` }, false},
		{"OpenSearch null clock", func(f *sampleFixture) {
			f.openSearch = true
			f.clockOptions = `,"null_value":"2026-01-23T06:00:00Z"`
		}, false},
		{"rollover", func(f *sampleFixture) { f.stream, f.rollover = true, true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := sampleRequest()
			f := sampleFixture{t: t, q: q, response: sampleResponse(0, sampleBucket(q, "agent-a"))}
			tc.configure(&f)
			got, err := f.client().FeedSamples(context.Background(), q)
			if got != nil || err == nil || slices.Contains(f.paths, "/"+q.Source+"/_search") != tc.wantSearch {
				t.Fatalf("got %v, %v after %v", got, err, f.paths)
			}
		})
	}
}

func TestFeedSamplesUsesTheTightestBackingKeywordLimit(t *testing.T) {
	for _, openSearch := range []bool{false, true} {
		t.Run(fmt.Sprintf("opensearch=%t", openSearch), func(t *testing.T) {
			q := sampleRequest()
			oversized := strings.Repeat("a", 150)
			f := sampleFixture{
				t: t, q: q, stream: true, openSearch: openSearch,
				mappingOptions: `,"ignore_above":256`, otherIndexOptions: `,"ignore_above":128`,
				response: sampleResponse(0, sampleBucket(q, oversized), sampleBucket(q, "collector-west")),
			}
			got, err := f.client().FeedSamples(context.Background(), q)
			if err != nil || len(got) != 2 || !got[0].Unsuitable || got[1].Unsuitable ||
				got[1].Value != "collector-west" || len(f.paths) != 5 {
				t.Fatalf("got %v, %v after %v", got, err, f.paths)
			}

			// Existing producer proof measures the limit in UTF-16 code units.
			atLimit := strings.Repeat("界", 64) + strings.Repeat("a", 64)
			f.response = sampleResponse(0, sampleBucket(q, atLimit))
			f.paths = nil
			got, err = f.client().FeedSamples(context.Background(), q)
			if err != nil || len(got) != 1 || got[0].Value != atLimit || got[0].Unsuitable || len(f.paths) != 5 {
				t.Fatalf("got %v, %v after %v", got, err, f.paths)
			}
		})
	}
}

func TestFeedSamplesSkipOverlappingTimeBuckets(t *testing.T) {
	q := sampleRequest()
	// One document appears in both time buckets. Its neighbour has two
	// distinct documents in the same two bins.
	array := strings.Replace(sampleBucket(q, "agent-a"), `"doc_count":2`, `"doc_count":1`, 1)
	f := sampleFixture{t: t, q: q, response: sampleResponse(0, array, sampleBucket(q, "agent-b"))}
	got, err := f.client().FeedSamples(context.Background(), q)
	if err != nil || len(got) != 2 || !got[0].Unsuitable || got[1].Unsuitable {
		t.Fatalf("expected to skip only the multivalued timestamp, got %v, %v", got, err)
	}
}

func TestFeedSamplesRejectsIncompleteResponses(t *testing.T) {
	q := sampleRequest()
	valid := sampleResponse(0, sampleBucket(q, "agent-a"), sampleBucket(q, "agent-b"))
	lastBucket := fmt.Sprint(q.End.Add(-backend.FeedBucket).UnixMilli())
	for _, tc := range []struct{ name, from, to string }{
		{"timeout", `"timed_out":false`, `"timed_out":true`},
		{"missing timeout flag", `"timed_out":false,`, ""},
		{"early termination", `"timed_out":false`, `"timed_out":false,"terminated_early":true`},
		{"invalid termination flag", `"timed_out":false`, `"timed_out":false,"terminated_early":null`},
		{"partial shards", `"successful":2`, `"successful":1`},
		{"shard failure", `"failed":0`, `"failed":1`},
		{"inexact terms", `"doc_count_error_upper_bound":0`, `"doc_count_error_upper_bound":-1`},
		{"short truncated page", `"sum_other_doc_count":0`, `"sum_other_doc_count":1`},
		{"duplicate terms", `"agent-b"`, `"agent-a"`},
		{"unordered terms", `"agent-b"`, `"agent-0"`},
		{"non-string term", `"agent-a"`, "13"},
		{"excluded empty term", `"agent-a"`, `""`},
		{"duplicate time", lastBucket, fmt.Sprint(q.Start().UnixMilli())},
		{"outside window", lastBucket, fmt.Sprint(q.End.UnixMilli())},
		{"unaligned time", lastBucket, fmt.Sprint(q.End.Add(-time.Second).UnixMilli())},
		{"unoccupied time", `"doc_count":1`, `"doc_count":0`},
		{"uncovered identity", `"doc_count":2`, `"doc_count":3`},
		{"malformed JSON", `"aggregations":{`, `"aggregations":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := sampleFixture{t: t, q: q, response: strings.Replace(valid, tc.from, tc.to, 1)}
			got, err := f.client().FeedSamples(context.Background(), q)
			if got != nil || err == nil {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

func TestFeedSamplesCancelsDuringSearch(t *testing.T) {
	q := sampleRequest()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := sampleFixture{t: t, q: q, stream: true, response: sampleResponse(0, sampleBucket(q, "agent-a")), cancel: cancel}
	got, err := f.client().FeedSamples(ctx, q)
	if got != nil || !errors.Is(err, context.Canceled) || f.resolutions != 1 {
		t.Fatalf("got %v, %v after %v", got, err, f.paths)
	}
}

type sampleFixture struct {
	t                                               *testing.T
	q                                               backend.FeedSampleRequest
	openSearch, stream                              bool
	rollover, alias                                 bool
	nonAggregatable                                 bool
	mappingOptions, otherIndexOptions, clockOptions string
	response                                        string
	resolutions                                     int
	paths                                           []string
	cancel                                          context.CancelFunc
}

func (f *sampleFixture) client() backend.FeedSampler {
	httpClient := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		f.serve(rec, req)
		return rec.Result(), nil
	})}
	if f.openSearch {
		return &opensearch.Client{URL: "https://search.fixture", HTTP: httpClient}
	}
	return &elastic.Client{ESURL: "https://search.fixture", KibanaURL: "https://kibana.fixture", HTTP: httpClient}
}

func (f *sampleFixture) serve(w http.ResponseWriter, req *http.Request) {
	f.t.Helper()
	q := f.q
	path := req.URL.Path
	f.paths = append(f.paths, path)
	if req.URL.Host != "search.fixture" {
		f.t.Fatalf("used a different host %q", req.URL.Host)
	}
	indices := []string{q.Source}
	if f.stream {
		indices = []string{".ds-" + q.Source + "-000001", ".ds-" + q.Source + "-000002"}
	}
	query := req.URL.Query()
	if path != "/_resolve/index/"+q.Source &&
		(query.Get("allow_no_indices") != "false" || query.Get("ignore_unavailable") != "false") {
		f.t.Fatalf("missing strict target options in %v", query)
	}
	if path != "/"+q.Source+"/_search" && req.Method != http.MethodGet {
		f.t.Fatalf("unexpected method %s %s", req.Method, path)
	}
	var response string
	switch path {
	case "/_resolve/index/" + q.Source:
		f.resolutions++
		switch {
		case f.alias:
			response = fmt.Sprintf(`{"aliases":[{"name":%q,"indices":["something-else"]}]}`, q.Source)
		case f.stream:
			if f.rollover && f.resolutions > 1 {
				indices[1] = ".ds-" + q.Source + "-000003"
			}
			response = fmt.Sprintf(`{"data_streams":[{"name":%q,"backing_indices":%s}]}`, q.Source, mustJSON(f.t, indices))
		default:
			response = fmt.Sprintf(`{"indices":[{"name":%q,"attributes":["open"]}]}`, q.Source)
		}
	case "/" + q.Source + "/_field_caps":
		if query.Get("fields") != q.Field+",@timestamp" || query.Get("include_unmapped") != "true" {
			f.t.Fatalf("unexpected field caps query %v", query)
		}
		response = fmt.Sprintf(`{"indices":%s,"fields":{"host.name":{"keyword":{"searchable":true,"aggregatable":%t}},"@timestamp":{"date":{"searchable":true,"aggregatable":true}}}}`,
			mustJSON(f.t, indices), !f.nonAggregatable)
	case "/" + q.Source + "/_mapping":
		filter := query.Get("filter_path")
		if f.openSearch || !strings.Contains(filter, "host.properties.name.normalizer") ||
			!strings.Contains(filter, "host.properties.name.ignore_above") ||
			!strings.Contains(filter, "host.properties.name.script.lang") ||
			!strings.Contains(filter, "@timestamp.script.lang") || !strings.Contains(filter, "@timestamp.null_value") {
			f.t.Fatalf("unexpected Elasticsearch mapping request %s?%s", path, req.URL.RawQuery)
		}
		response = f.mappingResponse(indices)
	case "/" + q.Source + "/_mapping/field/" + q.Field + ",@timestamp":
		if !f.openSearch {
			f.t.Fatal("unexpected OpenSearch mapping request")
		}
		response = f.mappingResponse(indices)
	case "/" + q.Source + "/_search":
		f.checkSearch(req)
		response = f.response
		if f.cancel != nil {
			f.cancel()
		}
	default:
		f.t.Fatalf("unexpected request %s", path)
	}
	fmt.Fprint(w, response)
}

func (f *sampleFixture) mappingResponse(indices []string) string {
	template := `%q:{"mappings":{"properties":{"host":{"properties":{"name":{"type":"keyword"%s}}},"@timestamp":{"type":"date"%s}}}}`
	if f.openSearch {
		template = `%q:{"mappings":{"host.name":{"full_name":"host.name","mapping":{"name":{"type":"keyword"%s}}},"@timestamp":{"full_name":"@timestamp","mapping":{"@timestamp":{"type":"date"%s}}}}}`
	}
	mappings := make([]string, 0, len(indices))
	for i, index := range indices {
		options := f.mappingOptions
		if i > 0 && f.otherIndexOptions != "" {
			options = f.otherIndexOptions
		}
		mappings = append(mappings, fmt.Sprintf(template, index, options, f.clockOptions))
	}
	return "{" + strings.Join(mappings, ",") + "}"
}

func (f *sampleFixture) checkSearch(req *http.Request) {
	f.t.Helper()
	query := req.URL.Query()
	if req.Method != http.MethodPost || query.Get("allow_partial_search_results") != "false" ||
		query.Get("filter_path") != "timed_out,terminated_early,_shards,aggregations" {
		f.t.Fatalf("invalid sample search %s %s", req.Method, req.URL)
	}
	const layout = "2006-01-02T15:04:05.000000000Z07:00"
	q := f.q
	wantJSON := fmt.Sprintf(`{
		"size":0,"_source":false,"track_total_hits":true,"timeout":"8s",
		"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":%q,"lt":%q,"format":"strict_date_optional_time_nanos"}}}]}},
		"aggs":{"identities":{"terms":{"field":%q,"size":%d,"order":{"_key":"asc"},"exclude":[""]},
			"aggs":{"occupied":{"date_histogram":{"field":"@timestamp","fixed_interval":"5m",
			"min_doc_count":1,"time_zone":"UTC","hard_bounds":{"min":%d,"max":%d}}}}}}
	}`, q.Start().UTC().Format(layout), q.End.UTC().Format(layout), q.Field, backend.FeedSampleLimit,
		q.Start().UnixMilli(), q.End.UnixMilli())
	var got, want map[string]any
	if err := json.NewDecoder(req.Body).Decode(&got); err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
		f.t.Fatal(err)
	}
	if f.openSearch {
		want["post_filter"] = map[string]any{"match_all": map[string]any{}}
	}
	if gotJSON, wantJSON := mustJSON(f.t, got), mustJSON(f.t, want); gotJSON != wantJSON {
		f.t.Fatalf("search:\n%s\nwant:\n%s", gotJSON, wantJSON)
	}
}
