package searchfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// Sample reads only occupied event-time buckets for one exact identity field.
func Sample(ctx context.Context, do requester, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	return client{do: do}.sample(ctx, q)
}

// SampleOpenSearch verifies physical fields using OpenSearch's field mappings API.
func SampleOpenSearch(ctx context.Context, do requester, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	return client{do: do, openSearch: true}.sample(ctx, q)
}

func (c client) sample(ctx context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if !localName.MatchString(q.Source) {
		return nil, errors.New("feed sampling requires one literal local index or data stream name")
	}
	if !backend.SearchIdentityField(q.Field) {
		return nil, errors.New("feed sampling supports host.name, agent.id, event.dataset, data_stream.dataset, observer.name, and service.name")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	src := resolve(ctx, c.do, q.Source)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if src.status != backend.EvidenceAssessed {
		return nil, errors.New(src.detail)
	}

	mappings := sampleMapping{}
	checks := mappingChecks{identity: map[string]string{q.Field: ""}, sample: &mappings}
	status, detail := c.schema(ctx, src, []string{q.Field, clockField}, checks)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if status != backend.EvidenceAssessed {
		return nil, errors.New(detail)
	}

	out, err := c.searchSample(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if exceedsIgnoreAbove(out[i].Value, mappings.ignoreAbove) {
			out[i].Unsuitable = true
		}
	}
	if src.dataStream {
		src = recheckDataStream(ctx, c.do, src)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if src.status != backend.EvidenceAssessed {
			return nil, errors.New(src.detail)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type sampleResult struct {
	searchCompletion
	TerminatedEarly json.RawMessage `json:"terminated_early"`
	Aggregations    struct {
		Identities struct {
			CountError *int64 `json:"doc_count_error_upper_bound"`
			OtherCount *int64 `json:"sum_other_doc_count"`
			Buckets    []struct {
				Key      *string `json:"key"`
				Count    int64   `json:"doc_count"`
				Occupied struct {
					Buckets []struct {
						Key   *int64 `json:"key"`
						Count int64  `json:"doc_count"`
					} `json:"buckets"`
				} `json:"occupied"`
			} `json:"buckets"`
		} `json:"identities"`
	} `json:"aggregations"`
}

func (c client) searchSample(ctx context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	start, end := q.Start().UTC(), q.End.UTC()
	agg := map[string]any{
		"identities": map[string]any{
			"terms": map[string]any{
				"field": q.Field, "size": backend.FeedSampleLimit, "order": map[string]string{"_key": "asc"},
				"exclude": []string{""},
			},
			"aggs": map[string]any{
				"occupied": map[string]any{"date_histogram": map[string]any{
					"field": clockField, "fixed_interval": fmt.Sprintf("%dm", backend.FeedBucket/time.Minute), "min_doc_count": 1, "time_zone": "UTC",
					// A document matching the range may have other timestamp values.
					"hard_bounds": map[string]int64{"min": start.UnixMilli(), "max": end.UnixMilli()},
				}},
			},
		},
	}
	body, err := c.aggregateBody([]map[string]any{timestampRange(start, end, "lt")}, agg)
	if err != nil {
		return nil, err
	}
	var result sampleResult
	err = request(ctx, c.do, http.MethodPost, aggregatePath(q.Source, "aggregations"), bytes.NewReader(body), &result)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, errors.New("feed sampling search could not be read")
	}
	if !result.complete() ||
		(len(result.TerminatedEarly) != 0 && !bytes.Equal(result.TerminatedEarly, []byte("false"))) {
		return nil, errors.New("feed sampling search did not return complete results")
	}
	return result.samples(start, end)
}

func (r sampleResult) samples(start, end time.Time) ([]backend.FeedSample, error) {
	identities := r.Aggregations.Identities
	if identities.CountError == nil || *identities.CountError != 0 || identities.OtherCount == nil ||
		*identities.OtherCount < 0 || identities.Buckets == nil || len(identities.Buckets) > backend.FeedSampleLimit ||
		(*identities.OtherCount > 0 && len(identities.Buckets) < backend.FeedSampleLimit) {
		return nil, errors.New("feed sampling search returned incomplete identity buckets")
	}
	out := make([]backend.FeedSample, 0, len(identities.Buckets))
	for i, identity := range identities.Buckets {
		buckets := identity.Occupied.Buckets
		if identity.Key == nil || *identity.Key == "" || (i > 0 && *identity.Key <= out[i-1].Value) || identity.Count <= 0 ||
			len(buckets) == 0 || len(buckets) > int(backend.FeedWindow/backend.FeedBucket) {
			return nil, errors.New("feed sampling search returned invalid identity buckets")
		}
		sample := backend.FeedSample{Value: *identity.Key, Buckets: make([]time.Time, 0, len(buckets))}
		remaining := identity.Count
		for j, bucket := range buckets {
			if bucket.Key == nil || bucket.Count <= 0 || bucket.Count > identity.Count {
				return nil, errors.New("feed sampling search returned an invalid time bucket")
			}
			stamp := time.UnixMilli(*bucket.Key).UTC()
			if stamp.Before(start) || !stamp.Before(end) || !stamp.Equal(stamp.Truncate(backend.FeedBucket)) ||
				(j > 0 && !stamp.After(sample.Buckets[j-1])) {
				return nil, errors.New("feed sampling search returned an invalid time bucket")
			}
			sample.Buckets = append(sample.Buckets, stamp)
			// Every matching document has an in-window timestamp. If counts
			// overlap, one document is filling multiple bins. Its timestamps
			// cannot establish a delivery cadence.
			if bucket.Count > remaining {
				sample.Unsuitable = true
			}
			remaining = max(0, remaining-bucket.Count)
		}
		if remaining > 0 {
			return nil, errors.New("feed sampling time buckets did not cover the identity")
		}
		out = append(out, sample)
	}
	return out, nil
}
