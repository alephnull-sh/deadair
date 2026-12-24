package cli

import (
	"context"
	"fmt"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/searchfeed"
	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
)

func validateProducers(c backend.Backend, expectations []backend.ProducerExpectation) error {
	if len(expectations) == 0 {
		return nil
	}
	for _, p := range expectations {
		var err error
		switch c.Name() {
		case "elastic", "opensearch":
			err = searchfeed.Validate(p)
		case "sentinel":
			_, err = sentinel.ProducerSelector(p)
		default:
			return fmt.Errorf("backend %q does not support producer expectations", c.Name())
		}
		if err != nil {
			return fmt.Errorf("producer %q: %w", p.ID, err)
		}
	}
	return nil
}

func collectProducers(ctx context.Context, c backend.Backend, expectations []backend.ProducerExpectation, rules []backend.Rule) ([]backend.ProducerEvidence, error) {
	if len(expectations) == 0 {
		return nil, nil
	}
	provider, ok := c.(backend.ProducerFreshnessProvider)
	if !ok {
		return nil, fmt.Errorf("backend %q does not support producer expectations", c.Name())
	}
	evidence, err := provider.ProducerFreshnessEvidence(ctx, expectations, rules)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		out := make([]backend.ProducerEvidence, 0, len(expectations))
		for _, p := range expectations {
			out = append(out, backend.ProducerEvidence{ID: p.ID, Source: p.Source, Freshness: backend.FreshnessEvidence{Status: backend.EvidenceUnavailable, Detail: "producer measurements could not be read"}})
		}
		return out, nil
	}
	return evidence, nil
}
