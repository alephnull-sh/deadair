// Package searchcatalog provides common catalog and search handling for
// Elasticsearch and OpenSearch.
package searchcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// ShardResults describes which shards participated in a response.
type ShardResults struct {
	Total      *int `json:"total"`
	Successful *int `json:"successful"`
	Failed     *int `json:"failed"`
}

func (s ShardResults) Incomplete() bool {
	return (s.Failed != nil && *s.Failed != 0) || (s.Total != nil && s.Successful != nil && *s.Successful != *s.Total)
}

// AddDocCount combines CAT backing-index counts, preserving unknown totals.
func AddDocCount(total int64, count string) int64 {
	docs, err := strconv.ParseInt(count, 10, 64)
	if err != nil || total < 0 || docs < 0 || docs > math.MaxInt64-total {
		return -1
	}
	return total + docs
}

// SearchCompletion captures search responses that can contain partial results
// despite a successful HTTP status.
type SearchCompletion struct {
	TimedOut        *bool        `json:"timed_out"`
	TerminatedEarly bool         `json:"terminated_early"`
	Shards          ShardResults `json:"_shards"`
}

func (s SearchCompletion) Err() error {
	switch {
	case s.TimedOut != nil && *s.TimedOut:
		return errors.New("search timed out")
	case s.TerminatedEarly:
		return errors.New("search terminated early")
	case s.Shards.Incomplete():
		return errors.New("search did not complete on all shards")
	default:
		return nil
	}
}

// StrictErr also requires the search response to account for its shards.
func (s SearchCompletion) StrictErr() error {
	if err := s.Err(); err != nil {
		return err
	}
	if s.TimedOut == nil || s.Shards.Total == nil || s.Shards.Successful == nil || s.Shards.Failed == nil {
		return errors.New("search response omitted completion metadata")
	}
	if *s.Shards.Total <= 0 {
		return errors.New("search returned no shard results")
	}
	return nil
}

// MaxTimestampResponse is the result of a search for the latest @timestamp.
type MaxTimestampResponse struct {
	SearchCompletion
	Aggregations struct {
		Latest struct {
			Value json.RawMessage `json:"value"`
		} `json:"latest"`
	} `json:"aggregations"`
}

// Evidence turns the result into a per-source observation with safe details.
func (r MaxTimestampResponse) Evidence(requestErr error) backend.FreshnessEvidence {
	evidence := backend.FreshnessEvidence{
		Status:     backend.EvidenceIncomplete,
		Method:     "max-@timestamp",
		ObservedAt: time.Now().UTC(),
	}
	if requestErr != nil {
		evidence.Status = backend.EvidenceUnavailable
		evidence.Detail = "timestamp search could not be read"
		return evidence
	}
	if err := r.StrictErr(); err != nil {
		evidence.Detail = err.Error()
		return evidence
	}
	value := r.Aggregations.Latest.Value
	if len(value) == 0 {
		evidence.Detail = "search response omitted the @timestamp maximum"
		return evidence
	}
	if string(value) == "null" {
		evidence.Status = backend.EvidenceUnavailable
		evidence.Detail = "no usable @timestamp was returned for this source"
		return evidence
	}
	var millis float64
	oldest := time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	cutoff := evidence.ObservedAt.Add(backend.FreshnessClockSkew).UnixMilli()
	if err := json.Unmarshal(value, &millis); err != nil || millis < float64(oldest) || millis > float64(cutoff) || millis != float64(int64(millis)) {
		evidence.Detail = "timestamp search returned an invalid maximum"
		return evidence
	}
	evidence.Status = backend.EvidenceAssessed
	evidence.LastEvent = time.UnixMilli(int64(millis)).UTC()
	return evidence
}

// FillFreshness uses bounded per-source reads for sources whose freshness
// remains unknown. A failed read leaves only that source unknown.
func FillFreshness(ctx context.Context, sources []backend.Source, concurrency int, measure func(context.Context, string) backend.FreshnessEvidence) error {
	sem := make(chan struct{}, concurrency)
	cutoff := time.Now().Add(backend.FreshnessClockSkew)
	var wg sync.WaitGroup
schedule:
	for i := range sources {
		if ctx.Err() != nil {
			break
		}
		source := &sources[i]
		if source.LastEvent.After(cutoff) {
			source.LastEvent = time.Time{}
		}
		if !source.LastEvent.IsZero() || source.Docs == 0 {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break schedule
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			evidence := measure(ctx, source.Name)
			if ctx.Err() == nil {
				source.Freshness = evidence
				source.LastEvent = evidence.LastEvent
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}
