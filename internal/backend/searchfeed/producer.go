package searchfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alephnull-sh/deadair/internal/backend"
)

const (
	freshnessWindow = 24 * time.Hour
	clockField      = "@timestamp"
	dateLayout      = "2006-01-02T15:04:05.000000000Z07:00"
	targetOptions   = "allow_no_indices=false&ignore_unavailable=false"
)

var localName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,254}$`)

// Validate checks the backend-specific portion of a producer expectation.
func Validate(p backend.ProducerExpectation) error {
	if p.ID == "" || p.MaxStale <= 0 || p.MaxStale > freshnessWindow {
		return fmt.Errorf("producer requires an ID and max_stale between 0 and 24h")
	}
	if !localName.MatchString(p.Source) {
		return fmt.Errorf("producer source must be one literal local index or data stream name")
	}
	if p.Basis != backend.FreshnessEventTime || p.CompareClocks {
		return fmt.Errorf("this backend supports event_time producer freshness only, without compare_clocks")
	}
	if len(p.Match) == 0 || len(p.Match) > 3 {
		return fmt.Errorf("producer requires one to three identity fields")
	}
	for field, value := range p.Match {
		if !backend.SearchIdentityField(field) {
			return fmt.Errorf("producer match supports host.name, agent.id, event.dataset, data_stream.dataset, observer.name, and service.name only")
		}
		if value == "" || len(value) > 256 || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return fmt.Errorf("producer identity must be a nonempty printable value of at most 256 bytes")
		}
	}
	if p.FieldPresence != nil && !backend.ValidPresenceField(p.FieldPresence.Field) {
		return fmt.Errorf("producer field_presence requires one exact field name")
	}
	return nil
}

type requester func(context.Context, string, string, io.Reader, any) error

// Collect reads only the sources and identity fields operators declared.
func Collect(ctx context.Context, do requester, producers []backend.ProducerExpectation) ([]backend.ProducerEvidence, error) {
	return collect(ctx, do, producers, readIndexMappings)
}

func collect(ctx context.Context, do requester, producers []backend.ProducerExpectation, readMappings mappingReader) ([]backend.ProducerEvidence, error) {
	if len(producers) > backend.MaxProducerQueries {
		return nil, fmt.Errorf("at most %d producer searches may be reserved", backend.MaxProducerQueries)
	}
	seen := make(map[string]bool, len(producers))
	for _, p := range producers {
		if err := Validate(p); err != nil {
			return nil, err
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("producer expectations contain a duplicate ID")
		}
		seen[p.ID] = true
	}

	producers = append([]backend.ProducerExpectation(nil), producers...)
	sort.Slice(producers, func(i, j int) bool { return producers[i].ID < producers[j].ID })
	out := make([]backend.ProducerEvidence, len(producers))
	targets := make(map[string]target)
	budget := backend.MaxProducerQueries

	for i, p := range producers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src, ok := targets[p.Source]
		if !ok {
			src = resolve(ctx, do, p.Source)
			targets[p.Source] = src
		}
		out[i] = backend.ProducerEvidence{
			ID: p.ID, Source: p.Source, Freshness: measureFreshness(ctx, do, src, p, &budget, readMappings),
		}
	}
	for i, p := range producers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.FieldPresence == nil {
			continue
		}
		primary := out[i].Freshness
		presence := backend.FieldPresenceEvidence{
			Method: "indexed", ObservedAt: primary.ObservedAt, Status: backend.EvidenceIncomplete,
		}
		switch {
		case primary.Status != backend.EvidenceAssessed:
			presence.Detail = "producer identity and freshness could not be established"
		case budget == 0:
			presence.Detail = "producer search budget exhausted"
		default:
			presence = measurePresence(ctx, do, targets[p.Source], p, primary.ObservedAt, &budget, readMappings)
		}
		out[i].FieldPresence = &presence
	}

	// A stream can roll over after schema verification but before a search.
	// Recheck once per stream after all of its searches before returning proof.
	checkedStreams := make(map[string]target)
	for i := range out {
		evidence := &out[i]
		src := targets[evidence.Source]
		if !src.dataStream || evidence.Freshness.Status != backend.EvidenceAssessed {
			continue
		}
		checked, ok := checkedStreams[evidence.Source]
		if !ok {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			checked = recheckDataStream(ctx, do, src)
			checkedStreams[evidence.Source] = checked
		}
		if checked.status == backend.EvidenceAssessed {
			continue
		}
		evidence.Freshness.Status, evidence.Freshness.Detail = checked.status, checked.detail
		evidence.Freshness.LastEvent = time.Time{}
		if presence := evidence.FieldPresence; presence != nil && presence.Status == backend.EvidenceAssessed {
			presence.Status, presence.Detail = checked.status, checked.detail
			presence.Events, presence.WithValue = 0, 0
		}
	}
	return out, ctx.Err()
}

func measureFreshness(ctx context.Context, do requester, src target, p backend.ProducerExpectation, budget *int, readMappings mappingReader) backend.FreshnessEvidence {
	result := backend.FreshnessEvidence{
		Method: "producer_max_timestamp", Window: freshnessWindow, ObservedAt: observationTime(),
	}
	if src.status != backend.EvidenceAssessed {
		result.Status, result.Detail = src.status, src.detail
		return result
	}
	fields := identityFields(p.Match)
	fields = append(fields, clockField)
	if status, detail := schema(ctx, do, src, fields, p.Match, readMappings); status != backend.EvidenceAssessed {
		result.Status, result.Detail = status, detail
		return result
	}
	result.ObservedAt = observationTime()
	agg := map[string]any{"latest": map[string]any{"max": map[string]string{"field": clockField}}}
	out, status := search(ctx, do, p, result.ObservedAt.Add(-freshnessWindow), result.ObservedAt.Add(backend.FreshnessClockSkew), agg, budget)
	result.Status = status
	if status != backend.EvidenceAssessed {
		result.Detail = "producer freshness search did not return complete results"
		return result
	}
	value := out.Aggregations.Latest.Value
	nullMax := bytes.Equal(value, []byte("null"))
	var stamp float64
	switch {
	case nullMax != (out.totalHits == 0):
		result.Status, result.Detail = backend.EvidenceIncomplete, "producer freshness timestamp did not agree with the document count"
	case nullMax:
		return result
	case len(value) == 0 || json.Unmarshal(value, &stamp) != nil ||
		stamp < float64(result.ObservedAt.Add(-freshnessWindow).UnixMilli()) ||
		stamp > float64(result.ObservedAt.Add(backend.FreshnessClockSkew).UnixMilli()):
		result.Status, result.Detail = backend.EvidenceIncomplete, "producer freshness search returned an invalid timestamp"
	default:
		result.LastEvent = time.UnixMilli(int64(stamp)).UTC()
	}
	return result
}

func measurePresence(ctx context.Context, do requester, src target, p backend.ProducerExpectation, observedAt time.Time, budget *int, readMappings mappingReader) backend.FieldPresenceEvidence {
	result := backend.FieldPresenceEvidence{Method: "indexed", ObservedAt: observedAt}
	field := p.FieldPresence.Field
	if status, detail := schema(ctx, do, src, []string{field}, nil, readMappings); status != backend.EvidenceAssessed {
		result.Status, result.Detail = status, detail
		return result
	}
	agg := map[string]any{
		"events": map[string]any{
			"filter": map[string]any{"match_all": map[string]any{}},
			"aggs": map[string]any{
				"with_value": map[string]any{"filter": map[string]any{"exists": map[string]string{"field": field}}},
			},
		},
	}
	out, status := search(ctx, do, p, observedAt.Add(-p.MaxStale), observedAt, agg, budget)
	result.Status = status
	if status != backend.EvidenceAssessed {
		result.Detail = "producer field presence search did not return complete results"
		return result
	}
	events, withValue := out.Aggregations.Events.Count, out.Aggregations.Events.WithValue.Count
	// Filter aggregations honor _doc_count. Verify that these are document
	// counts before treating the presence ratio as a measure of documents.
	if events == nil || withValue == nil || *events < 0 || *withValue < 0 || *withValue > *events ||
		out.totalHits != *events {
		result.Status, result.Detail = backend.EvidenceIncomplete, "producer field presence search returned invalid document counts"
		return result
	}
	result.Events, result.WithValue = *events, *withValue
	return result
}

func observationTime() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond)
}

func identityFields(match map[string]string) []string {
	fields := make([]string, 0, len(match))
	for field := range match {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	return fields
}

type searchResult struct {
	TimedOut        *bool       `json:"timed_out"`
	TerminatedEarly bool        `json:"terminated_early"`
	Shards          *shardCount `json:"_shards"`
	Aggregations    struct {
		Latest struct {
			Value json.RawMessage `json:"value"`
		} `json:"latest"`
		Events struct {
			Count     *int64 `json:"doc_count"`
			WithValue struct {
				Count *int64 `json:"doc_count"`
			} `json:"with_value"`
		} `json:"events"`
	} `json:"aggregations"`
	Hits      json.RawMessage `json:"hits"`
	totalHits int64
}

type shardCount struct {
	Total      int  `json:"total"`
	Successful int  `json:"successful"`
	Failed     *int `json:"failed"`
}

func (s *shardCount) complete() bool {
	return s != nil && s.Total > 0 && s.Successful == s.Total && s.Failed != nil && *s.Failed == 0
}

func search(ctx context.Context, do requester, p backend.ProducerExpectation, start, end time.Time, agg map[string]any, budget *int) (searchResult, backend.EvidenceStatus) {
	var out searchResult
	filters := make([]map[string]any, 0, len(p.Match)+1)
	filters = append(filters, map[string]any{"range": map[string]any{clockField: map[string]string{
		"gte": start.Format(dateLayout), "lte": end.Format(dateLayout),
		"format": "strict_date_optional_time_nanos",
	}}})
	for _, field := range identityFields(p.Match) {
		filters = append(filters, map[string]any{"term": map[string]string{field: p.Match[field]}})
	}
	body, err := json.Marshal(map[string]any{
		"size": 0, "_source": false, "track_total_hits": true, "timeout": "8s",
		"query": map[string]any{"bool": map[string]any{"filter": filters}}, "aggs": agg,
	})
	if err != nil {
		return out, backend.EvidenceIncomplete
	}
	path := "/" + p.Source + "/_search?" + targetOptions + "&allow_partial_search_results=false&filter_path=timed_out,terminated_early,_shards,aggregations,hits.total"
	*budget = *budget - 1
	if err := request(ctx, do, http.MethodPost, path, bytes.NewReader(body), &out); err != nil {
		return out, backend.EvidenceUnavailable
	}
	if out.TimedOut == nil || *out.TimedOut || out.TerminatedEarly || !out.Shards.complete() {
		return out, backend.EvidenceIncomplete
	}
	var hits struct {
		Total struct {
			Value    *int64 `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
	}
	if json.Unmarshal(out.Hits, &hits) != nil || hits.Total.Value == nil || *hits.Total.Value < 0 || hits.Total.Relation != "eq" {
		return out, backend.EvidenceIncomplete
	}
	out.totalHits = *hits.Total.Value
	return out, backend.EvidenceAssessed
}

func request(ctx context.Context, do requester, method, path string, body io.Reader, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return do(ctx, method, path, body, out)
}

func params(values map[string]string) string {
	query := make(url.Values, len(values))
	for key, value := range values {
		query.Set(key, value)
	}
	return query.Encode()
}
