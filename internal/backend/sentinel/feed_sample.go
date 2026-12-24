package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

const (
	feedBucketsPerWindow = int(backend.FeedWindow / backend.FeedBucket)
	feedSampleMaxBytes   = 1 << 20
)

var _ backend.FeedSampler = (*Client)(nil)

// FeedSamples returns occupied event-time buckets from one Analytics table
// in the configured local workspace.
func (c *Client) FeedSamples(ctx context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	startTime, endTime := q.Start().UTC(), q.End.UTC()
	if startTime.Year() < 1 || endTime.Year() > 9999 {
		return nil, fmt.Errorf("Sentinel feed sampling window is outside the KQL datetime range")
	}
	if _, ok := kqlTableReference(q.Source); !ok {
		return nil, fmt.Errorf("Sentinel feed sampling requires one literal local table name")
	}
	if !backend.SentinelIdentityField(q.Field) {
		return nil, fmt.Errorf("Sentinel feed sampling supports DeviceVendor, DeviceProduct, DeviceName, Computer, CollectorHostName, and _ResourceId")
	}

	catalog, err := c.tables(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("reading the local Sentinel table inventory failed, check workspace access")
	}
	info, found := catalog[q.Source]
	if !found {
		return nil, fmt.Errorf("Sentinel feed sampling table is absent from the local workspace inventory")
	}
	if !strings.EqualFold(info.provisioning, "Succeeded") || !strings.EqualFold(info.plan, "Analytics") {
		return nil, fmt.Errorf("Sentinel feed sampling requires a provisioned Analytics-plan table")
	}
	if !info.schemaComplete {
		return nil, fmt.Errorf("Sentinel feed sampling requires a complete table schema")
	}
	if !feedSampleColumn(info, q.Field, "string") || !feedSampleColumn(info, "TimeGenerated", "datetime") {
		return nil, fmt.Errorf("Sentinel feed sampling requires a string %s column and a datetime TimeGenerated column", q.Field)
	}

	workspaceID, err := c.workspaceID(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("reading the local Sentinel workspace ID failed, check the workspace settings and access")
	}

	start, end := startTime.Format(time.RFC3339), endTime.Format(time.RFC3339)
	// A literal table() lookup gives the table precedence over a same-named
	// stored function. The aligned window fixes the maximum set size.
	query := fmt.Sprintf(
		"table(%s) | where TimeGenerated >= datetime(%s) and TimeGenerated < datetime(%s) "+
			"| where isnotempty(%s) | summarize Buckets=make_set(bin(TimeGenerated, %dm), %d) by Identity=%s "+
			"| top %d by Identity asc | project Identity, Buckets=tostring(Buckets)",
		kqlStringLiteral(q.Source), start, end, q.Field, backend.FeedBucket/time.Minute, feedBucketsPerWindow, q.Field, backend.FeedSampleLimit,
	)
	response, err := c.queryLogsRequest(ctx, logsQueryRequest{Query: query, Timespan: start + "/" + end}, feedSampleMaxBytes)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		_, detail := evidenceFailure(err)
		return nil, fmt.Errorf("sampling Sentinel feed: %s", detail)
	}
	if response.Error != nil {
		return nil, fmt.Errorf("Log Analytics returned a partial or failed feed sample result")
	}
	if err := validateLogsEvidenceForSource(response, sentinelSourceTarget{table: q.Source}); err != nil {
		return nil, fmt.Errorf("sampling Sentinel feed: %w", err)
	}
	local := sentinelSourceTarget{
		expectedResourceID:  canonicalRemoteScope(c.workspaceResourcePath()),
		expectedWorkspaceID: workspaceID,
	}
	for _, source := range response.DataSources {
		if len(source.Tables) != 1 || source.Tables[0] != q.Source ||
			(source.ResourceID != "" && !remoteResourceMatches(source.ResourceID, local)) ||
			(source.Workspace != "" && !remoteResourceMatches(source.Workspace, local)) {
			return nil, fmt.Errorf("Log Analytics feed sample reported an unexpected data source")
		}
	}
	return parseFeedSamples(q, response.Tables)
}

func feedSampleColumn(info tableInfo, name, typ string) bool {
	for _, field := range info.schema.Fields {
		if field.Name == name {
			return slices.Contains(field.Types, typ)
		}
	}
	return false
}

func parseFeedSamples(q backend.FeedSampleRequest, tables []logsTable) ([]backend.FeedSample, error) {
	if len(tables) != 1 {
		return nil, fmt.Errorf("Log Analytics did not return one feed sample result table")
	}
	table := tables[0]
	if table.Name != "PrimaryResult" || len(table.Columns) != 2 ||
		table.Columns[0].Name != "Identity" || table.Columns[0].Type != "string" ||
		table.Columns[1].Name != "Buckets" || table.Columns[1].Type != "string" || table.Rows == nil {
		return nil, fmt.Errorf("Log Analytics returned an unexpected feed sample result shape")
	}
	if len(table.Rows) > backend.FeedSampleLimit {
		return nil, fmt.Errorf("Log Analytics feed sample exceeded the identity limit")
	}

	samples := make([]backend.FeedSample, 0, len(table.Rows))
	seenValues := make(map[string]struct{}, len(table.Rows))
	start := q.Start()
	for _, row := range table.Rows {
		var value, bucketJSON string
		if len(row) != 2 || json.Unmarshal(row[0], &value) != nil || value == "" || json.Unmarshal(row[1], &bucketJSON) != nil {
			return nil, fmt.Errorf("Log Analytics returned an invalid feed sample row")
		}
		if _, duplicate := seenValues[value]; duplicate {
			return nil, fmt.Errorf("Log Analytics returned a duplicate feed sample identity")
		}
		seenValues[value] = struct{}{}

		var timestamps []string
		if err := json.Unmarshal([]byte(bucketJSON), &timestamps); err != nil || len(timestamps) == 0 || len(timestamps) > feedBucketsPerWindow {
			return nil, fmt.Errorf("Log Analytics returned an invalid feed sample bucket set")
		}
		buckets := make([]time.Time, 0, len(timestamps))
		seen := make(map[time.Time]struct{}, len(timestamps))
		for _, timestamp := range timestamps {
			bucket, err := time.Parse(time.RFC3339Nano, timestamp)
			if err != nil {
				return nil, fmt.Errorf("Log Analytics returned an invalid feed sample timestamp")
			}
			bucket = bucket.UTC()
			if bucket.Before(start) || !bucket.Before(q.End) || !bucket.Equal(bucket.Truncate(backend.FeedBucket)) {
				return nil, fmt.Errorf("Log Analytics returned a feed sample bucket outside the aligned sampling window")
			}
			if _, duplicate := seen[bucket]; duplicate {
				return nil, fmt.Errorf("Log Analytics returned a duplicate feed sample bucket")
			}
			seen[bucket] = struct{}{}
			buckets = append(buckets, bucket)
		}
		slices.SortFunc(buckets, time.Time.Compare)
		samples = append(samples, backend.FeedSample{Value: value, Buckets: buckets})
	}
	slices.SortFunc(samples, func(a, b backend.FeedSample) int { return strings.Compare(a.Value, b.Value) })
	return samples, nil
}
