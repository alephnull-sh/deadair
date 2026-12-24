package sentinel

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// ProducerSelector constructs a closed literal filter and then subjects it
// to the same parser as rule-qualified freshness queries.
func ProducerSelector(p backend.ProducerExpectation) (backend.PredicateFreshnessSelector, error) {
	if p.ID == "" || p.MaxStale <= 0 || p.MaxStale > 24*time.Hour {
		return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer requires an ID and max_stale between 0 and 24h")
	}
	if p.Basis != backend.FreshnessEventTime && p.Basis != backend.FreshnessIngestionTime {
		return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer clock must be event_time or ingestion_time")
	}
	if p.FieldPresence != nil {
		if p.MaxStale < time.Second {
			return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer field presence requires max_stale of at least 1s")
		}
		if !backend.ValidPresenceField(p.FieldPresence.Field) {
			return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer field presence requires a valid field name")
		}
	}
	ref, ok := kqlTableReference(p.Source)
	if !ok || len(p.Match) == 0 || len(p.Match) > 3 {
		return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer requires one local table and identity fields")
	}
	fields := make([]string, 0, len(p.Match))
	for field, value := range p.Match {
		if !backend.SentinelIdentityField(field) {
			return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer match supports DeviceVendor, DeviceProduct, DeviceName, Computer, CollectorHostName, and _ResourceId only")
		}
		if len(value) == 0 || len(value) > 256 || !predicateLiteralTextSafe(value) {
			return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer identity must be a nonempty printable value of at most 256 bytes")
		}
		fields = append(fields, field)
	}
	sort.Strings(fields)
	var terms []string
	for _, field := range fields {
		terms = append(terms, field+" == "+quoteKQLString(p.Match[field]))
	}
	selector, ok := ExtractPredicateFreshness(ref + " | where " + strings.Join(terms, " and "))
	if !ok {
		return backend.PredicateFreshnessSelector{}, fmt.Errorf("producer identity cannot be represented as a literal filter")
	}
	return selector, nil
}

func (c *Client) ProducerFreshnessEvidence(ctx context.Context, producers []backend.ProducerExpectation, rules []backend.Rule) ([]backend.ProducerEvidence, error) {
	// The collector sorts by request ID. Preserve priority for primary clocks
	// when the shared Logs budget has already been partly consumed.
	const primaryPrefix, comparisonPrefix = "primary:", "secondary:"
	queryCount := len(producers)
	for _, p := range producers {
		if p.CompareClocks {
			queryCount++
		}
		if p.FieldPresence != nil {
			queryCount++
		}
	}
	if queryCount > backend.MaxProducerQueries {
		return nil, fmt.Errorf("producer expectations reserve more than %d queries", backend.MaxProducerQueries)
	}
	requests := make([]backend.RulePredicateFreshnessRequest, 0, queryCount)
	selectors := make(map[string]backend.PredicateFreshnessSelector, len(producers))
	presenceRequests := make(map[string]producerPresenceRequest)
	for _, p := range producers {
		if _, exists := selectors[p.ID]; exists {
			return nil, fmt.Errorf("producer expectations contain a duplicate ID")
		}
		selector, err := ProducerSelector(p)
		if err != nil {
			return nil, err
		}
		selectors[p.ID] = selector
		request := backend.RulePredicateFreshnessRequest{RuleID: primaryPrefix + p.ID, Source: backend.Source{Name: p.Source}, Basis: p.Basis, Window: p.MaxStale, Selector: selector}
		requests = append(requests, request)
		if p.FieldPresence != nil {
			presenceRequests[p.ID] = producerPresenceRequest{predicate: request, field: p.FieldPresence.Field}
		}
		if p.CompareClocks {
			request.RuleID = comparisonPrefix + p.ID
			request.Basis = backend.ProducerComparisonBasis(p.Basis)
			requests = append(requests, request)
		}
	}
	evidence, err := c.RulePredicateFreshnessEvidenceFor(ctx, requests)
	if err != nil {
		return nil, err
	}
	observations := make(map[string]backend.FreshnessEvidence, len(evidence))
	for _, item := range evidence {
		observations[item.RuleID] = item.Freshness
	}
	out := make([]backend.ProducerEvidence, 0, len(producers))
	for _, p := range producers {
		result := backend.ProducerEvidence{ID: p.ID, Source: p.Source, Freshness: observations[primaryPrefix+p.ID]}
		if comparison, ok := observations[comparisonPrefix+p.ID]; ok {
			result.Comparison = &comparison
		}
		selector := selectors[p.ID]
		for _, rule := range rules {
			if !rule.Enabled || rule.InputStatus == backend.ResolutionUnsupported {
				continue
			}
			for _, filter := range rule.PredicateFreshness {
				// Every configured identity equality must be required by the
				// rule's conjunction. Extra event conditions do not become
				// expectations of their own.
				if filter.Source == selector.Source && producerFilterRequires(filter.Expression, selector.Expression) {
					result.ConfirmedRules = append(result.ConfirmedRules, rule.ID)
					break
				}
			}
		}
		sort.Strings(result.ConfirmedRules)
		out = append(out, result)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(presenceRequests) > 0 {
		c.collectProducerFieldPresence(ctx, presenceRequests, out)
	}
	return out, nil
}

func producerFilterRequires(rule, producer string) bool {
	parse := func(expression string) ([]string, bool) {
		tokens, err := lexKQL(expression)
		if err != nil {
			return nil, false
		}
		p := predicateParser{fields: make(map[string]struct{})}
		return p.parseConjunction(tokens)
	}
	terms, ok := parse(rule)
	if !ok {
		return false
	}
	wanted, ok := parse(producer)
	if !ok {
		return false
	}
	set := make(map[string]bool)
	for _, term := range terms {
		set[term] = true
	}
	for _, term := range wanted {
		if !set[term] {
			return false
		}
	}
	return len(wanted) > 0
}
