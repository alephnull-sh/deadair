package backend

import (
	"context"
	"fmt"
	"time"
)

// Feed sampling is opt-in. These aggregates can seed a draft policy, never a
// freshness observation or a proof of a rule's dependency on a particular feed.
const (
	FeedBucket = 5 * time.Minute
	FeedWindow = 24 * time.Hour
	// Request one extra identity so callers can distinguish a full page from a truncated one.
	FeedSampleLimit = MaxProducerQueries + 1
)

// FeedSampleRequest looks at one literal local source over [End-FeedWindow, End).
type FeedSampleRequest struct {
	Source string
	Field  string
	End    time.Time
}

func (q FeedSampleRequest) Start() time.Time { return q.End.Add(-FeedWindow) }

func (q FeedSampleRequest) Validate() error {
	if q.Source == "" || q.Field == "" || q.End.IsZero() || !q.End.Equal(q.End.Truncate(FeedBucket)) {
		return fmt.Errorf("feed sampling requires a source, an identity field and an aligned end time")
	}
	return nil
}

// FeedSample contains the distinct occupied event-time buckets of one identity.
type FeedSample struct {
	Value   string
	Buckets []time.Time
	// Keep this value's place on the page but skip the draft if it cannot
	// be matched across indices or one event spans multiple time buckets.
	Unsuitable bool
}

// FeedSampler returns at most FeedSampleLimit identities in ascending key order.
type FeedSampler interface {
	FeedSamples(context.Context, FeedSampleRequest) ([]FeedSample, error)
}
