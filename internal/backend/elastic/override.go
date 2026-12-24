package elastic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/searchcatalog"
)

// IngestionFreshness observes the strict event.ingested clock and, when
// requested, the clock that falls back to @timestamp on documents without
// an indexed event.ingested value. Both clocks use the same search snapshot.
func (c *Client) IngestionFreshness(ctx context.Context, source backend.Source, includeFallback bool) (backend.FreshnessEvidence, backend.FreshnessEvidence) {
	observed := time.Now().UTC()
	cutoff := observed.Add(backend.FreshnessClockSkew).Truncate(time.Millisecond)
	out, err := c.ingestionMaxima(ctx, source.Name, cutoff, includeFallback)
	var stamp time.Time
	if err == nil {
		stamp, err = overrideMaximum(out.Aggregations.Ingested, cutoff)
	}
	strict := overrideEvidence(observed, "max-event.ingested", stamp, "event.ingested", err)
	if !includeFallback {
		return strict, backend.FreshnessEvidence{}
	}

	field := "event.ingested"
	if err == nil {
		field = "@timestamp fallback"
		var fallbackStamp time.Time
		fallbackStamp, err = overrideMaximum(out.Aggregations.Fallback, cutoff)
		if !fallbackStamp.IsZero() && (stamp.IsZero() || fallbackStamp.After(stamp)) {
			stamp = fallbackStamp
		}
	}
	return strict, overrideEvidence(observed, "max-event.ingested-with-@timestamp-fallback", stamp, field, err)
}

func overrideEvidence(observed time.Time, method string, stamp time.Time, field string, err error) backend.FreshnessEvidence {
	evidence := backend.FreshnessEvidence{Method: method, ObservedAt: observed}
	switch {
	case err != nil:
		evidence.Status = backend.EvidenceIncomplete
		evidence.Detail = field + " " + err.Error()
	case stamp.IsZero():
		evidence.Status = backend.EvidenceUnavailable
		evidence.Detail = "no supported timestamp was observed within the clock-skew limit"
	default:
		evidence.Status = backend.EvidenceAssessed
		evidence.LastEvent = stamp
	}
	return evidence
}

type ingestionMaximaResponse struct {
	searchcatalog.SearchCompletion
	Aggregations struct {
		Ingested json.RawMessage `json:"ingested"`
		Fallback json.RawMessage `json:"fallback"`
	} `json:"aggregations"`
}

func (c *Client) ingestionMaxima(ctx context.Context, source string, cutoff time.Time, includeFallback bool) (ingestionMaximaResponse, error) {
	const bounds = `{"range":{%q:{"lte":%q,"format":"strict_date_optional_time_nanos"}}}`
	const maxBucket = `{"filter":%s,"aggs":{"latest":{"max":{"field":%q}}}}`
	limit := cutoff.Format("2006-01-02T15:04:05.000Z")
	ingested := fmt.Sprintf(bounds, "event.ingested", limit)
	aggs := `"ingested":` + fmt.Sprintf(maxBucket, ingested, "event.ingested")
	filterPath := "timed_out,terminated_early,_shards.total,_shards.successful,_shards.failed,aggregations.ingested.latest.value"
	if includeFallback {
		timestamp := fmt.Sprintf(bounds, "@timestamp", limit)
		fallback := fmt.Sprintf(`{"bool":{"filter":[%s],"must_not":[{"exists":{"field":"event.ingested"}}]}}`, timestamp)
		aggs += `,"fallback":` + fmt.Sprintf(maxBucket, fallback, "@timestamp")
		filterPath += ",aggregations.fallback.latest.value"
	}
	body := strings.NewReader(`{"size":0,"track_total_hits":false,"_source":false,"timeout":"8s","aggs":{` + aggs + "}}")
	path := "/" + url.PathEscape(source) + "/_search?allow_partial_search_results=false&allow_no_indices=false&ignore_unavailable=false&filter_path=" + filterPath
	var out ingestionMaximaResponse
	if err := c.do(ctx, http.MethodPost, c.ESURL, path, body, &out); err != nil {
		return out, errors.New("timestamp search could not be read")
	}
	return out, out.StrictErr()
}

func overrideMaximum(aggregation json.RawMessage, cutoff time.Time) (time.Time, error) {
	var bucket struct {
		Latest struct {
			Value json.RawMessage `json:"value"`
		} `json:"latest"`
	}
	if err := json.Unmarshal(aggregation, &bucket); err != nil {
		return time.Time{}, errors.New("timestamp search returned an invalid maximum")
	}
	value := bucket.Latest.Value
	if string(value) == "null" {
		return time.Time{}, nil
	}
	var millis float64
	oldest := time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	if err := json.Unmarshal(value, &millis); err != nil || millis < float64(oldest) || millis > float64(cutoff.UnixMilli()) || millis != float64(int64(millis)) {
		return time.Time{}, errors.New("timestamp search returned an invalid maximum")
	}
	return time.UnixMilli(int64(millis)).UTC(), nil
}
