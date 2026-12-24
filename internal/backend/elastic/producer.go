package elastic

import (
	"context"
	"io"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/searchfeed"
)

var _ backend.ProducerFreshnessProvider = (*Client)(nil)

func (c *Client) ProducerFreshnessEvidence(ctx context.Context, producers []backend.ProducerExpectation, _ []backend.Rule) ([]backend.ProducerEvidence, error) {
	return searchfeed.Collect(ctx, func(ctx context.Context, method, path string, body io.Reader, out any) error {
		return c.do(ctx, method, c.ESURL, path, body, out)
	}, producers)
}
