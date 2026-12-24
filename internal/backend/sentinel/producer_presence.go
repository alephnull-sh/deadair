package sentinel

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

type producerPresenceRequest struct {
	predicate backend.RulePredicateFreshnessRequest
	field     string
}

func (c *Client) collectProducerFieldPresence(ctx context.Context, requests map[string]producerPresenceRequest, producers []backend.ProducerEvidence) {
	// Freshness has already loaded the table catalog and claimed its Logs
	// queries. Presence can use the same schema and the remaining budget.
	catalog, catalogErr := c.tables(ctx)
	observations := make(map[string]backend.FieldPresenceEvidence, len(requests))
	for i := range producers {
		request, ok := requests[producers[i].ID]
		if !ok {
			continue
		}
		evidence := backend.FieldPresenceEvidence{Status: backend.EvidenceIncomplete, ObservedAt: time.Now().UTC()}
		if catalogErr != nil {
			evidence.Detail = "table inventory could not be read for field presence"
		} else if ctx.Err() != nil {
			evidence.Detail = "field presence query was canceled"
		} else {
			evidence = c.producerFieldPresence(ctx, catalog, request, observations, evidence)
		}
		producers[i].FieldPresence = &evidence
	}
}

func (c *Client) producerFieldPresence(ctx context.Context, catalog map[string]tableInfo, request producerPresenceRequest, observations map[string]backend.FieldPresenceEvidence, evidence backend.FieldPresenceEvidence) backend.FieldPresenceEvidence {
	prepared, freshnessQuery, target := c.preparePredicateFreshness(ctx, catalog, request.predicate)
	if freshnessQuery == "" {
		evidence.Status, evidence.Detail = prepared.Freshness.Status, prepared.Freshness.Detail
		return evidence
	}
	if !catalogHasField(target.info, request.field) {
		evidence.Status = backend.EvidenceUnavailable
		evidence.Detail = "complete table schema does not expose the configured presence field"
		return evidence
	}
	clock := "TimeGenerated"
	if request.predicate.Basis == backend.FreshnessIngestionTime {
		clock = "ingestion_time()"
	}
	window := request.predicate.Window
	span := fmt.Sprintf("%ds", window/time.Second)
	if window%time.Second != 0 {
		// Kusto timestamps have 100ns resolution.
		span = fmt.Sprintf("%dtick", window/(100*time.Nanosecond))
	}
	// ProducerSelector checks the field's identifier alphabet before query
	// assembly. Brackets quote the whole name, including any dots.
	query := fmt.Sprintf("%s | where %s >= ago(%s) and %s <= now() | where %s | summarize Events=count(), WithValue=countif(not(isempty(tostring(['%s']))))",
		target.queryReference, clock, span, clock, request.predicate.Selector.Expression, request.field)
	if prior, ok := observations[query]; ok {
		return prior
	}
	evidence = c.queryProducerFieldPresence(ctx, query, target, evidence)
	observations[query] = evidence
	return evidence
}

func (c *Client) queryProducerFieldPresence(ctx context.Context, query string, target sentinelSourceTarget, evidence backend.FieldPresenceEvidence) backend.FieldPresenceEvidence {
	response, err := c.queryLogsResponse(ctx, query)
	if err != nil {
		evidence.Status, evidence.Detail = evidenceFailure(err)
		return evidence
	}
	if response.Error != nil {
		evidence.Detail = "Log Analytics returned a partial or failed field presence result"
		return evidence
	}
	if err := validateLogsEvidenceForSource(response, target); err != nil {
		evidence.Status, evidence.Detail = evidenceFailure(err)
		return evidence
	}
	if len(response.Tables) != 1 {
		evidence.Detail = "Log Analytics did not return one field presence result table"
		return evidence
	}
	table := response.Tables[0]
	if table.Name != "PrimaryResult" || len(table.Columns) != 2 || len(table.Rows) != 1 || len(table.Rows[0]) != 2 ||
		table.Columns[0].Name != "Events" || table.Columns[0].Type != "long" ||
		table.Columns[1].Name != "WithValue" || table.Columns[1].Type != "long" {
		evidence.Detail = "Log Analytics returned an unexpected field presence result shape"
		return evidence
	}
	events, eventsErr := strconv.ParseInt(string(table.Rows[0][0]), 10, 64)
	withValue, withValueErr := strconv.ParseInt(string(table.Rows[0][1]), 10, 64)
	if eventsErr != nil || withValueErr != nil || events < 0 || withValue < 0 || withValue > events {
		evidence.Detail = "Log Analytics returned invalid field presence counts"
		return evidence
	}
	evidence.Events, evidence.WithValue = events, withValue
	evidence.Status, evidence.Method = backend.EvidenceAssessed, "nonempty"
	return evidence
}
