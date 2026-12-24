package elastic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func TestTimestampOverrideIsAnElasticField(t *testing.T) {
	for _, tc := range []struct {
		field  string
		strict bool
		want   backend.FreshnessBasis
	}{
		{"@timestamp", true, backend.FreshnessEventTime},
		{"event.ingested", false, backend.FreshnessIngestionFallback},
		{"event.ingested", true, backend.FreshnessIngestionTime},
		{"ingestion_time()", false, backend.FreshnessUnsupported},
		{"custom.time", true, backend.FreshnessUnsupported},
	} {
		r := ruleJSON{TimestampOverride: tc.field, TimestampOverrideFallbackDisabled: tc.strict}.toRule()
		if got := r.Clock(); got != tc.want {
			t.Errorf("%q strict=%v clock=%s, want %s", tc.field, tc.strict, got, tc.want)
		}
	}
}

func TestIngestionFreshnessSearch(t *testing.T) {
	type clockRange struct {
		Range map[string]struct {
			LTE    time.Time `json:"lte"`
			Format string    `json:"format"`
		}
	}
	type clockBucket struct {
		Filter struct {
			clockRange
			Bool *struct {
				Filter  []clockRange
				MustNot []struct{ Exists map[string]string } `json:"must_not"`
			}
		}
		Aggs struct {
			Latest struct{ Max struct{ Field string } }
		}
	}
	for _, tc := range []struct {
		name            string
		includeFallback bool
	}{
		{name: "strict"},
		{name: "with fallback", includeFallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				q := r.URL.Query()
				if r.Method != http.MethodPost || r.URL.Path != "/logs-synth/_search" ||
					q.Get("allow_partial_search_results") != "false" || q.Get("allow_no_indices") != "false" || q.Get("ignore_unavailable") != "false" {
					t.Errorf("unexpected search request %s %s", r.Method, r.URL)
				}
				var body struct {
					Size           *int  `json:"size"`
					TrackTotalHits *bool `json:"track_total_hits"`
					Source         *bool `json:"_source"`
					Timeout        string
					Query          json.RawMessage
					Aggs           map[string]clockBucket
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("invalid search body: %v", err)
					return
				}
				if body.Size == nil || *body.Size != 0 || body.TrackTotalHits == nil || *body.TrackTotalHits || body.Source == nil || *body.Source || body.Timeout != "8s" || len(body.Query) != 0 {
					t.Errorf("search did not request bounded aggregate-only results: %+v", body)
				}
				ingested, fallback := body.Aggs["ingested"], body.Aggs["fallback"]
				matchesClock := func(bucket clockBucket, filter clockRange, field string) bool {
					bound := filter.Range[field]
					return len(filter.Range) == 1 && !bound.LTE.IsZero() && bound.Format == "strict_date_optional_time_nanos" &&
						bucket.Aggs.Latest.Max.Field == field
				}
				if ingested.Filter.Bool != nil || !matchesClock(ingested, ingested.Filter.clockRange, "event.ingested") {
					t.Errorf("unexpected ingestion filter or max: %+v", ingested)
				}
				cutoff := ingested.Filter.Range["event.ingested"].LTE
				fallbackValue := ""
				if tc.includeFallback {
					b := fallback.Filter.Bool
					if len(body.Aggs) != 2 || len(fallback.Filter.Range) != 0 || b == nil || len(b.Filter) != 1 || len(b.MustNot) != 1 ||
						b.MustNot[0].Exists["field"] != "event.ingested" || !matchesClock(fallback, b.Filter[0], "@timestamp") {
						t.Errorf("fallback was not restricted to missing event.ingested: %+v", fallback)
						return
					}
					if got := b.Filter[0].Range["@timestamp"].LTE; !got.Equal(cutoff) {
						t.Errorf("fallback cutoff %s differs from ingestion cutoff %s", got, cutoff)
					}
					fallbackValue = strconv.FormatInt(cutoff.UnixMilli(), 10)
				} else if len(body.Aggs) != 1 {
					t.Errorf("strict search requested unexpected aggregations: %+v", body.Aggs)
				}
				fmt.Fprint(w, overrideSearchResponse(strconv.FormatInt(cutoff.UnixMilli(), 10), fallbackValue))
			}))
			defer server.Close()
			c := &Client{ESURL: server.URL}
			strict, fallback := c.IngestionFreshness(context.Background(), backend.Source{Name: "logs-synth"}, tc.includeFallback)
			if calls.Load() != 1 {
				t.Errorf("got %d searches, want 1", calls.Load())
			}
			cutoff := strict.ObservedAt.Add(backend.FreshnessClockSkew).Truncate(time.Millisecond)
			if strict.Status != backend.EvidenceAssessed || !strict.LastEvent.Equal(cutoff) {
				t.Errorf("strict evidence = %+v, want assessed at exact cutoff %s", strict, cutoff)
			}
			if tc.includeFallback && (fallback.Status != backend.EvidenceAssessed || !fallback.LastEvent.Equal(cutoff) || !fallback.ObservedAt.Equal(strict.ObservedAt)) {
				t.Errorf("fallback evidence = %+v, want assessed at same cutoff %s", fallback, cutoff)
			}
		})
	}
}

func TestIngestionFreshnessEvidence(t *testing.T) {
	older := time.Date(2024, time.March, 6, 12, 0, 0, 0, time.UTC)
	newer := older.Add(time.Minute)
	olderValue := strconv.FormatInt(older.UnixMilli(), 10) + ".0"
	newerValue := strconv.FormatInt(newer.UnixMilli(), 10)
	futureValue := strconv.FormatInt(time.Date(2500, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli(), 10)
	oldOnly := overrideSearchResponse(olderValue, "")
	both := overrideSearchResponse(olderValue, newerValue)
	type observation struct {
		status backend.EvidenceStatus
		stamp  time.Time
		detail string
	}
	assessed := func(stamp time.Time) observation { return observation{status: backend.EvidenceAssessed, stamp: stamp} }
	unavailable := observation{status: backend.EvidenceUnavailable, detail: "no supported timestamp was observed within the clock-skew limit"}
	incomplete := func(detail string) observation {
		return observation{status: backend.EvidenceIncomplete, detail: detail}
	}

	for _, tc := range []struct {
		name, response   string
		withFallback     bool
		denied           bool
		strict, fallback observation
	}{
		{name: "strict override", response: oldOnly, strict: assessed(older)},
		{name: "fallback advances clock", response: both, withFallback: true, strict: assessed(older), fallback: assessed(newer)},
		{name: "primary wins", response: overrideSearchResponse(newerValue, olderValue), withFallback: true, strict: assessed(newer), fallback: assessed(newer)},
		{name: "empty fallback preserves primary", response: overrideSearchResponse(newerValue, "null"), withFallback: true, strict: assessed(newer), fallback: assessed(newer)},
		{name: "fallback only", response: overrideSearchResponse("null", newerValue), withFallback: true, strict: unavailable, fallback: assessed(newer)},
		{name: "no eligible timestamp", response: overrideSearchResponse("null", "null"), withFallback: true, strict: unavailable, fallback: unavailable},
		{name: "zero maximum is the epoch", response: overrideSearchResponse("0", ""), strict: assessed(time.UnixMilli(0))},
		{name: "missing primary value", response: overrideSearchResponse("", newerValue), withFallback: true,
			strict: incomplete("event.ingested timestamp search returned an invalid maximum"), fallback: incomplete("event.ingested timestamp search returned an invalid maximum")},
		{name: "invalid primary value", response: overrideSearchResponse(`"synthetic backend diagnostic"`, ""), strict: incomplete("event.ingested timestamp search returned an invalid maximum")},
		{name: "future primary value", response: overrideSearchResponse(futureValue, ""), strict: incomplete("event.ingested timestamp search returned an invalid maximum")},
		{name: "missing fallback value", response: oldOnly, withFallback: true,
			strict: assessed(older), fallback: incomplete("@timestamp fallback timestamp search returned an invalid maximum")},
		{name: "invalid fallback value", response: overrideSearchResponse(olderValue, "1.2"), withFallback: true,
			strict: assessed(older), fallback: incomplete("@timestamp fallback timestamp search returned an invalid maximum")},
		{name: "malformed fallback bucket", response: strings.Replace(both, `"fallback":{"latest":{"value":`+newerValue+`}}`, `"fallback":[]`, 1), withFallback: true,
			strict: assessed(older), fallback: incomplete("@timestamp fallback timestamp search returned an invalid maximum")},
		{name: "timed out", response: strings.Replace(both, `"timed_out":false`, `"timed_out":true`, 1), withFallback: true,
			strict: incomplete("event.ingested search timed out"), fallback: incomplete("event.ingested search timed out")},
		{name: "partial", response: strings.Replace(both, `"successful":1`, `"successful":0`, 1), withFallback: true,
			strict: incomplete("event.ingested search did not complete on all shards"), fallback: incomplete("event.ingested search did not complete on all shards")},
		{name: "completion missing", response: strings.Replace(both, `"failed":0,`, "", 1), withFallback: true,
			strict: incomplete("event.ingested search response omitted completion metadata"), fallback: incomplete("event.ingested search response omitted completion metadata")},
		{name: "zero shards", response: strings.Replace(oldOnly, `"total":1,"successful":1`, `"total":0,"successful":0`, 1),
			strict: incomplete("event.ingested search returned no shard results")},
		{name: "malformed response", response: `{"synthetic backend diagnostic"`, strict: incomplete("event.ingested timestamp search could not be read")},
		{name: "search denied", denied: true, strict: incomplete("event.ingested timestamp search could not be read")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.denied {
					http.Error(w, "synthetic backend diagnostic", http.StatusForbidden)
					return
				}
				fmt.Fprint(w, tc.response)
			}))
			defer server.Close()
			c := &Client{ESURL: server.URL}
			strict, fallback := c.IngestionFreshness(context.Background(), backend.Source{Name: "logs-synth"}, tc.withFallback)
			assert := func(evidence backend.FreshnessEvidence, method string, want observation) {
				if evidence.Status != want.status || !evidence.LastEvent.Equal(want.stamp) || evidence.Detail != want.detail ||
					evidence.Method != method || evidence.ObservedAt.IsZero() {
					t.Errorf("%s evidence = %+v, want %+v and observation time", method, evidence, want)
				}
			}
			assert(strict, "max-event.ingested", tc.strict)
			if tc.withFallback {
				assert(fallback, "max-event.ingested-with-@timestamp-fallback", tc.fallback)
			} else if fallback.Status != "" {
				t.Errorf("unexpected fallback evidence: %+v", fallback)
			}
		})
	}
}

func overrideSearchResponse(ingested, fallback string) string {
	aggs := `"ingested":{"latest":{"value":` + ingested + "}}"
	if ingested == "" {
		aggs = `"ingested":{"latest":{}}`
	}
	if fallback != "" {
		aggs += `,"fallback":{"latest":{"value":` + fallback + "}}"
	}
	return `{"timed_out":false,"_shards":{"failed":0,"total":1,"successful":1},"aggregations":{` + aggs + "}}"
}
