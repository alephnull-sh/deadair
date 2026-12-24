package opensearch

import (
	"context"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/searchfeed"
)

var _ backend.ProducerFreshnessProvider = (*Client)(nil)
var _ backend.FeedSampler = (*Client)(nil)

func (c *Client) ProducerFreshnessEvidence(ctx context.Context, producers []backend.ProducerExpectation, _ []backend.Rule) ([]backend.ProducerEvidence, error) {
	return searchfeed.CollectOpenSearch(ctx, c.do, producers)
}

func (c *Client) FeedSamples(ctx context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	return searchfeed.SampleOpenSearch(ctx, c.do, q)
}
