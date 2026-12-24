package elastic

import (
	"context"
	"io"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/searchfeed"
)

var _ backend.ProducerFreshnessProvider = (*Client)(nil)
var _ backend.FeedSampler = (*Client)(nil)

func (c *Client) ProducerFreshnessEvidence(ctx context.Context, producers []backend.ProducerExpectation, _ []backend.Rule) ([]backend.ProducerEvidence, error) {
	return searchfeed.Collect(ctx, c.doSearchFeed, producers)
}

func (c *Client) FeedSamples(ctx context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	return searchfeed.Sample(ctx, c.doSearchFeed, q)
}

func (c *Client) doSearchFeed(ctx context.Context, method, path string, body io.Reader, out any) error {
	return c.do(ctx, method, c.ESURL, path, body, out)
}
