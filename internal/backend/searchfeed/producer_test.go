package searchfeed_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
	"github.com/alephnull-sh/deadair/internal/backend/searchfeed"
)

func expectation() backend.ProducerExpectation {
	return backend.ProducerExpectation{
		ID: "collector-east", Source: "logs-east.events",
		Match: map[string]string{"host.name": `Collector-"East"\A`, "event.dataset": "firewall"},
		Basis: backend.FreshnessEventTime, MaxStale: 37 * time.Minute,
		FieldPresence: &backend.FieldExpectation{Field: "source.ip", MinEvents: 10, MinPercent: 95},
	}
}

func TestValidate(t *testing.T) {
	if err := searchfeed.Validate(expectation()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{".kibana", "_all", "*", "logs-*", "logs-?", "remote:logs", "logs,other", "logs/_search", "logs%2Fother", "logs#fragment", "-logs", "<logs-{now}>"} {
		t.Run(source, func(t *testing.T) {
			p := expectation()
			p.Source = source
			if err := searchfeed.Validate(p); err == nil {
				t.Fatal("accepted a nonliteral source")
			}
		})
	}
	for _, tt := range []struct {
		name   string
		change func(*backend.ProducerExpectation)
	}{
		{"clock", func(p *backend.ProducerExpectation) { p.Basis = backend.FreshnessIngestionTime }},
		{"comparison", func(p *backend.ProducerExpectation) { p.CompareClocks = true }},
		{"unknown identity field", func(p *backend.ProducerExpectation) { p.Match = map[string]string{"source.ip": "x"} }},
		{"invalid literal", func(p *backend.ProducerExpectation) { p.Match = map[string]string{"host.name": "x\x00"} }},
		{"wildcard presence", func(p *backend.ProducerExpectation) { p.FieldPresence.Field = "source.*" }},
		{"presence path", func(p *backend.ProducerExpectation) { p.FieldPresence.Field = "source/../_search" }},
		{"oversize window", func(p *backend.ProducerExpectation) { p.MaxStale = 25 * time.Hour }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := expectation()
			tt.change(&p)
			if err := searchfeed.Validate(p); err == nil {
				t.Fatal("accepted invalid expectation")
			}
		})
	}
}

type transport func(*http.Request) (*http.Response, error)

func (rt transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt(req)
}

func fixtureResponse(body string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestCollectBothSearchBackends(t *testing.T) {
	for _, name := range []string{"elastic", "opensearch"} {
		t.Run(name, func(t *testing.T) {
			p := expectation()
			fixture := &feedFixture{t: t, producer: p, stream: name == "opensearch", openSearch: name == "opensearch"}
			client := &http.Client{Transport: transport(fixture.respond)}
			var c backend.ProducerFreshnessProvider
			if name == "elastic" {
				c = &elastic.Client{ESURL: "https://search.fixture", KibanaURL: "https://kibana.fixture", HTTP: client}
			} else {
				c = &opensearch.Client{URL: "https://search.fixture", HTTP: client}
			}
			if _, err := c.ProducerFreshnessEvidence(context.Background(), nil, nil); err != nil || fixture.requests != 0 {
				t.Fatalf("empty opt-in should do no work: %d requests, %v", fixture.requests, err)
			}
			if _, err := c.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p, p}, nil); err == nil || fixture.requests != 0 {
				t.Fatalf("invalid configuration sent a request: %d requests, %v", fixture.requests, err)
			}
			out, err := c.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p}, []backend.Rule{{
				ID: "rule", Enabled: true, Patterns: []string{p.Source},
				PredicateFreshness: []backend.PredicateFreshnessSelector{{Source: p.Source}},
			}})
			if err != nil || len(out) != 1 {
				t.Fatalf("got %+v, %v", out, err)
			}
			o := out[0]
			if o.ID != p.ID || o.Source != p.Source || o.Comparison != nil || len(o.ConfirmedRules) != 0 {
				t.Fatalf("unexpected producer evidence %+v", o)
			}
			if o.Freshness.Status != backend.EvidenceAssessed || o.Freshness.Window != 24*time.Hour ||
				!o.Freshness.LastEvent.Equal(o.Freshness.ObservedAt.Add(-time.Minute)) {
				t.Fatalf("unexpected freshness %+v", o.Freshness)
			}
			if v := o.FieldPresence; v == nil || v.Status != backend.EvidenceAssessed || v.Method != "indexed" ||
				v.Events != 20 || v.WithValue != 17 || !v.ObservedAt.Equal(o.Freshness.ObservedAt) {
				t.Fatalf("unexpected field presence %+v", v)
			}
			wantRequests := 7
			if fixture.stream {
				wantRequests++
			}
			if fixture.requests != wantRequests || fixture.searches != 2 {
				t.Fatalf("unexpected request count %d, including %d searches", fixture.requests, fixture.searches)
			}
		})
	}
}

func TestCollectSeparatesIncompleteAndEmptyEvidence(t *testing.T) {
	for _, tt := range []struct {
		name       string
		fixture    feedFixture
		freshness  backend.EvidenceStatus
		presence   backend.EvidenceStatus
		searches   int
		noLastSeen bool
	}{
		{"literal alias", feedFixture{alias: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"system index", feedFixture{system: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"omitted backing index", feedFixture{stream: true, incompleteCaps: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"one index lacks identity field proof", feedFixture{stream: true, incompleteField: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"partial field caps", feedFixture{failedCaps: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"analyzed field", feedFixture{hostType: "text"}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"constant keyword", feedFixture{hostType: "constant_keyword"}, backend.EvidenceAssessed, backend.EvidenceAssessed, 2, false},
		{"normalized keyword", feedFixture{hostMapping: `"normalizer":"lowercase"`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"nested keyword", feedFixture{nested: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"runtime keyword shadows physical field", feedFixture{runtime: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0, true},
		{"freshness search timeout", feedFixture{timedOut: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"freshness shard failure", feedFixture{failedShard: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"freshness incomplete shards", feedFixture{partialShards: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"freshness early termination", feedFixture{terminatedEarly: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"absent freshness metric", feedFixture{missingMetric: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"outside freshness window", feedFixture{invalidMetric: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"missing hit total", feedFixture{freshnessHits: `{}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"missing hit value", feedFixture{freshnessHits: `{"total":{"relation":"eq"}}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"negative hit count", feedFixture{freshnessHits: `{"total":{"value":-1,"relation":"eq"}}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"nonnumeric hit count", feedFixture{freshnessHits: `{"total":{"value":"1","relation":"eq"}}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"inexact hit count", feedFixture{freshnessHits: `{"total":{"value":1,"relation":"gte"}}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"null max with hits", feedFixture{nullMetric: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"timestamp with no hits", feedFixture{freshnessHits: `{"total":{"value":0,"relation":"eq"}}`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 1, true},
		{"quiet feed measured", feedFixture{empty: true}, backend.EvidenceAssessed, backend.EvidenceAssessed, 2, true},
		{"presence unavailable", feedFixture{missingPresenceField: true}, backend.EvidenceAssessed, backend.EvidenceIncomplete, 1, false},
		{"presence search HTTP failure", feedFixture{presenceFailure: true}, backend.EvidenceAssessed, backend.EvidenceUnavailable, 2, false},
		{"presence timed out", feedFixture{presenceTimeout: true}, backend.EvidenceAssessed, backend.EvidenceIncomplete, 2, false},
		{"presence count mismatch", feedFixture{weightedDocs: true}, backend.EvidenceAssessed, backend.EvidenceIncomplete, 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := expectation()
			fixture := tt.fixture
			fixture.t, fixture.producer = t, p
			c := &elastic.Client{ESURL: "https://search.fixture", HTTP: &http.Client{Transport: transport(fixture.respond)}}
			out, err := c.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p}, nil)
			if err != nil || len(out) != 1 {
				t.Fatalf("got %+v, %v", out, err)
			}
			o := out[0]
			if o.Freshness.Status != tt.freshness || o.Freshness.LastEvent.IsZero() != tt.noLastSeen ||
				o.FieldPresence == nil || o.FieldPresence.Status != tt.presence || fixture.searches != tt.searches {
				t.Fatalf("freshness %+v, presence %+v, searches %d", o.Freshness, o.FieldPresence, fixture.searches)
			}
			if fixture.empty && (o.FieldPresence.Events != 0 || o.FieldPresence.WithValue != 0) {
				t.Fatalf("empty feed returned nonzero counts: %+v", o.FieldPresence)
			}
		})
	}
}

func TestCollectPreservesPrimarySearchBudget(t *testing.T) {
	p := expectation()
	fixture := &feedFixture{t: t, producer: p}
	c := &elastic.Client{ESURL: "https://search.fixture", HTTP: &http.Client{Transport: transport(fixture.respond)}}
	var expectations []backend.ProducerExpectation
	for i := 0; i < backend.MaxProducerQueries; i++ {
		p.ID = fmt.Sprintf("collector-%02d", i)
		expectations = append(expectations, p)
	}
	out, err := c.ProducerFreshnessEvidence(context.Background(), expectations, nil)
	if err != nil || len(out) != len(expectations) {
		t.Fatalf("got %d results, %v", len(out), err)
	}
	if fixture.searches != backend.MaxProducerQueries || fixture.fieldSearches != 0 {
		t.Fatalf("got %d searches, including %d optional searches", fixture.searches, fixture.fieldSearches)
	}
	for _, o := range out {
		if o.Freshness.Status != backend.EvidenceAssessed || o.FieldPresence == nil ||
			o.FieldPresence.Status != backend.EvidenceIncomplete || !strings.Contains(o.FieldPresence.Detail, "budget") {
			t.Fatalf("unexpected budget evidence %+v, presence %+v", o, o.FieldPresence)
		}
	}
}

func TestCollectRechecksSharedDataStreamsAfterSearches(t *testing.T) {
	for _, tt := range []struct {
		name       string
		generation string
		fail       bool
		status     backend.EvidenceStatus
	}{
		{"reordered", "000001", false, backend.EvidenceAssessed},
		{"backing index changed", "000003", false, backend.EvidenceIncomplete},
		{"resolution unavailable", "", true, backend.EvidenceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := expectation()
			first.ID = "a"
			second := first
			second.ID, second.Source, second.FieldPresence = "b", "logs-central.events", nil
			third := first
			third.ID = "z"
			shared := &feedFixture{t: t, producer: first, stream: true}
			separate := &feedFixture{t: t, producer: second, stream: true}
			resolves := make(map[string]int)
			var order []string
			c := &elastic.Client{ESURL: "https://search.fixture", HTTP: &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
				f := shared
				if req.URL.Path == "/_resolve/index/"+second.Source || strings.HasPrefix(req.URL.Path, "/"+second.Source+"/") {
					f = separate
				}
				source := f.producer.Source
				if req.URL.Path != "/_resolve/index/"+source {
					return f.respond(req)
				}
				order = append(order, source)
				resolves[source]++
				if resolves[source] == 1 {
					return f.respond(req)
				}
				if shared.searches != 4 || separate.searches != 1 {
					t.Fatalf("rechecked before searches finished: shared %d, separate %d", shared.searches, separate.searches)
				}
				if f == separate {
					return f.respond(req)
				}
				if tt.fail {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
						Body: io.NopCloser(strings.NewReader(`{"error":"private upstream detail"}`)),
					}, nil
				}
				indices := []string{".ds-" + source + "-000002", ".ds-" + source + "-" + tt.generation}
				return streamResolution(t, source, indices)
			})}}
			out, err := c.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{third, second, first}, nil)
			if err != nil || len(out) != 3 || out[0].ID != first.ID || out[1].ID != second.ID || out[2].ID != third.ID {
				t.Fatalf("unexpected evidence %+v, %v", out, err)
			}
			if want := []string{first.Source, second.Source, first.Source, second.Source}; !slices.Equal(order, want) {
				t.Fatalf("resolved %v, want %v", order, want)
			}
			if out[1].Freshness.Status != backend.EvidenceAssessed || out[1].Freshness.LastEvent.IsZero() || out[1].FieldPresence != nil {
				t.Fatalf("unexpected evidence for separate stream %+v", out[1])
			}
			for _, got := range []backend.ProducerEvidence{out[0], out[2]} {
				assessed := tt.status == backend.EvidenceAssessed
				if got.Freshness.Status != tt.status || got.Freshness.LastEvent.IsZero() == assessed ||
					got.FieldPresence == nil || got.FieldPresence.Status != tt.status {
					t.Fatalf("freshness %+v, presence %+v", got.Freshness, got.FieldPresence)
				}
				events, withValue := int64(0), int64(0)
				if assessed {
					events, withValue = 20, 17
				}
				if got.FieldPresence.Events != events || got.FieldPresence.WithValue != withValue {
					t.Fatalf("unexpected field presence counts %+v", got.FieldPresence)
				}
			}
		})
	}
}

type feedFixture struct {
	t                    *testing.T
	producer             backend.ProducerExpectation
	requests             int
	searches             int
	fieldSearches        int
	openSearch           bool
	stream               bool
	alias                bool
	system               bool
	incompleteCaps       bool
	incompleteField      bool
	failedCaps           bool
	hostType             string
	hostMapping          string
	nested               bool
	runtime              bool
	timedOut             bool
	failedShard          bool
	partialShards        bool
	terminatedEarly      bool
	missingMetric        bool
	invalidMetric        bool
	nullMetric           bool
	freshnessHits        string
	empty                bool
	missingPresenceField bool
	presenceType         string
	presenceFailure      bool
	presenceTimeout      bool
	weightedDocs         bool
}

func (f *feedFixture) respond(req *http.Request) (*http.Response, error) {
	f.t.Helper()
	f.requests++
	p := f.producer
	if req.URL.Host != "search.fixture" {
		f.t.Fatalf("producer used a nonsearch endpoint %q", req.URL.Host)
	}
	source := "/" + p.Source
	indices := []string{p.Source}
	if f.stream {
		indices = []string{".ds-" + p.Source + "-000001", ".ds-" + p.Source + "-000002"}
	}
	switch req.URL.Path {
	case "/_resolve/index/" + p.Source:
		f.wantMethod(req, http.MethodGet)
		switch {
		case f.alias:
			return fixtureResponse(`{"indices":[],"aliases":[{"name":` + strconv.Quote(p.Source) + `,"indices":[".system"]}],"data_streams":[]}`)
		case f.stream:
			return streamResolution(f.t, p.Source, indices)
		default:
			attributes := []string{"open"}
			if f.system {
				attributes = append(attributes, "system")
			}
			return fixtureResponse(`{"indices":[{"name":` + strconv.Quote(p.Source) + `,"attributes":` + mustJSON(f.t, attributes) + `}],"aliases":[],"data_streams":[]}`)
		}
	case source + "/_field_caps":
		f.wantMethod(req, http.MethodGet)
		f.targetOptions(req)
		if req.URL.Query().Get("include_unmapped") != "true" {
			f.t.Fatal("field capabilities did not request unmapped indices")
		}
		field := req.URL.Query().Get("fields")
		if f.incompleteCaps {
			indices = indices[:1]
		}
		hosts := f.hostType
		if hosts == "" {
			hosts = "keyword"
		}
		var fields string
		switch field {
		case "event.dataset,host.name,@timestamp":
			membership := ""
			if f.incompleteField {
				membership = `,"indices":` + mustJSON(f.t, indices[:1])
			}
			fields = `"event.dataset":{"keyword":{"searchable":true}},"host.name":{` + strconv.Quote(hosts) + `:{"searchable":true` + membership + `}},"@timestamp":{"date":{"searchable":true,"aggregatable":true}}`
			if f.openSearch && f.nested {
				fields += `,"host":{"nested":{"searchable":false}}`
			}
		case "source.ip":
			if !f.missingPresenceField {
				kind := f.presenceType
				if kind == "" {
					kind = "ip"
				}
				fields = `"source.ip":{` + strconv.Quote(kind) + `:{"searchable":true}}`
			}
		default:
			f.t.Fatalf("unexpected field capabilities %q", field)
		}
		failure := ""
		if f.failedCaps {
			failure = `,"failures":[{"indices":["logs-failed"]}]`
		}
		return fixtureResponse(`{"indices":` + mustJSON(f.t, indices) + `,"fields":{` + fields + `}` + failure + `}`)
	case source + "/_mapping/field/event.dataset,host.name,@timestamp", source + "/_mapping/field/source.ip":
		return f.respondOpenSearchMappings(req, indices)
	case source + "/_mapping":
		if f.openSearch {
			f.t.Fatal("OpenSearch producer used the privileged index mapping endpoint")
		}
		f.wantMethod(req, http.MethodGet)
		f.targetOptions(req)
		filter := req.URL.Query().Get("filter_path")
		var properties, runtime string
		switch {
		case strings.Contains(filter, "event.properties.dataset.type"):
			if !strings.Contains(filter, "host.properties.name.normalizer") || !strings.Contains(filter, `runtime.host\.name.type`) {
				f.t.Fatalf("mapping filter omitted relevant capabilities: %q", filter)
			}
			kind := f.hostType
			if kind == "" {
				kind = "keyword"
			}
			host := `"type":` + strconv.Quote(kind)
			if f.hostMapping != "" {
				host += "," + f.hostMapping
			}
			parent := ""
			if f.nested {
				parent = `"type":"nested",`
			}
			properties = `"event":{"properties":{"dataset":{"type":"keyword"}}},"host":{` + parent + `"properties":{"name":{` + host + `}}},"@timestamp":{"type":"date"}`
			if f.runtime {
				runtime = `,"runtime":{"host.name":{"type":"keyword"}}`
			}
		case strings.Contains(filter, "source.properties.ip.type"):
			properties = `"source":{"properties":{"ip":{"type":"ip"}}}`
		default:
			f.t.Fatalf("unexpected mapping filter %q", filter)
		}
		values := make([]string, 0, len(indices))
		for _, index := range indices {
			values = append(values, strconv.Quote(index)+`:{"mappings":{"properties":{`+properties+`}`+runtime+`}}`)
		}
		return fixtureResponse("{" + strings.Join(values, ",") + "}")
	case source + "/_search":
		return f.search(req)
	default:
		f.t.Fatalf("unexpected producer request %s %s", req.Method, req.URL.Path)
		return nil, nil
	}
}

func streamResolution(t *testing.T, source string, indices []string) (*http.Response, error) {
	t.Helper()
	return fixtureResponse(`{"indices":[],"aliases":[],"data_streams":[{"name":` + strconv.Quote(source) + `,"backing_indices":` + mustJSON(t, indices) + `}]}`)
}

func (f *feedFixture) wantMethod(req *http.Request, method string) {
	f.t.Helper()
	if req.Method != method {
		f.t.Fatalf("got %s for %s, want %s", req.Method, req.URL.Path, method)
	}
}

func (f *feedFixture) targetOptions(req *http.Request) {
	f.t.Helper()
	query := req.URL.Query()
	if query.Get("allow_no_indices") != "false" || query.Get("ignore_unavailable") != "false" {
		f.t.Fatalf("missing strict index options: %s", req.URL.RawQuery)
	}
}

func (f *feedFixture) search(req *http.Request) (*http.Response, error) {
	f.t.Helper()
	f.wantMethod(req, http.MethodPost)
	f.targetOptions(req)
	f.searches++
	query := req.URL.Query()
	if query.Get("allow_partial_search_results") != "false" || strings.Contains(query.Get("filter_path"), "_source") {
		f.t.Fatalf("search did not limit results: %s", req.URL.RawQuery)
	}
	var body struct {
		Size           *int            `json:"size"`
		Source         *bool           `json:"_source"`
		TrackTotalHits bool            `json:"track_total_hits"`
		PostFilter     json.RawMessage `json:"post_filter"`
		Timeout        string
		Query          struct {
			Bool struct {
				Filter []struct {
					Term  map[string]string
					Range map[string]struct {
						GTE time.Time
						LTE time.Time
					}
				}
			}
		}
		Aggs map[string]json.RawMessage
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		f.t.Fatal(err)
	}
	wantPostFilter := ""
	if f.openSearch {
		wantPostFilter = `{"match_all":{}}`
	}
	if !body.TrackTotalHits || string(body.PostFilter) != wantPostFilter {
		f.t.Fatalf("unexpected hit counting options for OpenSearch=%t: %+v", f.openSearch, body)
	}
	filter := body.Query.Bool.Filter
	if body.Size == nil || *body.Size != 0 || body.Source == nil || *body.Source || body.Timeout == "" || len(filter) != 3 || len(body.Aggs) != 1 {
		f.t.Fatalf("invalid aggregate query %+v", body)
	}
	var lower, upper time.Time
	for _, clause := range filter {
		for field, literal := range clause.Term {
			if f.producer.Match[field] != literal {
				f.t.Fatalf("term was altered: %+v", clause.Term)
			}
		}
		if window, ok := clause.Range["@timestamp"]; ok {
			lower, upper = window.GTE, window.LTE
		}
	}
	shards := `"total":3,"successful":3,"failed":0,"skipped":1`
	if f.failedShard {
		shards = `"total":3,"successful":2,"failed":1`
	}
	if f.partialShards {
		shards = `"total":3,"successful":1,"failed":0`
	}
	if events, ok := body.Aggs["events"]; ok {
		f.fieldSearches++
		if upper.Sub(lower) != f.producer.MaxStale || !body.TrackTotalHits ||
			!strings.Contains(string(events), `"exists":{"field":"source.ip"}`) {
			f.t.Fatalf("invalid presence request: %+v, window %s", body, upper.Sub(lower))
		}
		if f.presenceFailure {
			return &http.Response{
				StatusCode: http.StatusForbidden, Status: "403 Forbidden",
				Body: io.NopCloser(strings.NewReader(`{"error":"private upstream detail"}`)),
			}, nil
		}
		total, withValue, hits := 20, 17, 20
		if f.empty {
			total, withValue, hits = 0, 0, 0
		}
		if f.weightedDocs {
			hits = 10
		}
		return fixtureResponse(fmt.Sprintf(`{"timed_out":%t,"_shards":{%s},"hits":{"total":{"value":%d,"relation":"eq"}},"aggregations":{"events":{"doc_count":%d,"with_value":{"doc_count":%d}}}}`, f.presenceTimeout, shards, hits, total, withValue))
	}
	if upper.Sub(lower) != 24*time.Hour+backend.FreshnessClockSkew || !body.TrackTotalHits ||
		!strings.Contains(string(body.Aggs["latest"]), `"max":{"field":"@timestamp"}`) {
		f.t.Fatalf("invalid freshness request: %+v, window %s", body, upper.Sub(lower))
	}
	stamp := strconv.FormatInt(lower.Add(24*time.Hour-time.Minute).UnixMilli(), 10)
	if f.empty || f.nullMetric {
		stamp = "null"
	}
	if f.invalidMetric {
		stamp = strconv.FormatInt(lower.Add(-time.Millisecond).UnixMilli(), 10)
	}
	metric := `"value":` + stamp
	if f.missingMetric {
		metric = ""
	}
	hits := f.freshnessHits
	if hits == "" {
		total := 20
		if f.empty {
			total = 0
		}
		hits = fmt.Sprintf(`{"total":{"value":%d,"relation":"eq"}}`, total)
	}
	return fixtureResponse(fmt.Sprintf(`{"timed_out":%t,"terminated_early":%t,"_shards":{%s},"hits":%s,"aggregations":{"latest":{%s}}}`, f.timedOut, f.terminatedEarly, shards, hits, metric))
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
