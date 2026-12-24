package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

const sampleInventory = `{"value":[{"name":"CommonSecurityLog","properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"DeviceName","type":"string"}]}}}]}`
const sampleTableName = "CommonSecurityLog"

func feedSampleRequestFixture() backend.FeedSampleRequest {
	return backend.FeedSampleRequest{
		Source: sampleTableName,
		Field:  "DeviceName",
		End:    time.Date(2026, 1, 15, 9, 5, 0, 0, time.FixedZone("local", 3600)),
	}
}

func feedSampleClient(t *testing.T, inventory string, query http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/workspaces/law-lab/tables"):
			fmt.Fprint(w, inventory)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/workspace-id/query":
			if query != nil {
				query(w, r)
				return
			}
			fallthrough
		default:
			t.Errorf("unexpected Azure request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return fixtureClient(server.URL, &recordingCredential{})
}

func feedSampleTable(rows string) string {
	return fmt.Sprintf(`[{"name":"PrimaryResult","columns":[{"name":"Identity","type":"string"},{"name":"Buckets","type":"string"}],"rows":%s}]`, rows)
}

func TestFeedSamplesQueriesLocalAggregateAndPreservesLimit(t *testing.T) {
	var queryCalls atomic.Int32
	client := feedSampleClient(t, sampleInventory, func(w http.ResponseWriter, r *http.Request) {
		queryCalls.Add(1)
		if got := r.Header.Get("Prefer"); got != "include-permissions=true,include-dataSources=true" {
			t.Errorf("Prefer header = %q", got)
		}
		var request logsQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		wantQuery := "table('CommonSecurityLog') | where TimeGenerated >= datetime(2026-01-14T08:05:00Z) and TimeGenerated < datetime(2026-01-15T08:05:00Z)" +
			" | where isnotempty(DeviceName) | summarize Buckets=make_set(bin(TimeGenerated, 5m), 288) by Identity=DeviceName" +
			" | top 21 by Identity asc | project Identity, Buckets=tostring(Buckets)"
		if request.Query != wantQuery || request.Timespan != "2026-01-14T08:05:00Z/2026-01-15T08:05:00Z" {
			t.Errorf("unexpected Logs request %+v", request)
		}
		var rows []string
		for i := backend.FeedSampleLimit; i > 0; i-- {
			rows = append(rows, fmt.Sprintf(`[%q,"[\"2026-01-15T08:00:00.0000000Z\",\"2026-01-14T09:05:00+01:00\"]"]`, fmt.Sprintf("identity-%02d", i)))
		}
		writeAllowedLogsResult(w, sampleTableName, feedSampleTable("["+strings.Join(rows, ",")+"]"))
	})
	q := feedSampleRequestFixture()
	got, err := client.FeedSamples(context.Background(), q)
	if calls := queryCalls.Load(); err != nil || len(got) != backend.FeedSampleLimit || calls != 1 {
		t.Fatalf("got %d samples from %d Logs requests, err %v", len(got), calls, err)
	}
	for i, sample := range got {
		wantValue := fmt.Sprintf("identity-%02d", i+1)
		if sample.Value != wantValue || !slices.Equal(sample.Buckets, []time.Time{q.Start().UTC(), q.End.Add(-backend.FeedBucket).UTC()}) {
			t.Errorf("sample %d = %+v", i, sample)
		}
	}
}

func TestFeedSamplesRejectsInvalidInputsAndSchema(t *testing.T) {
	var noNetwork Client
	for _, q := range []backend.FeedSampleRequest{
		{},
		{Source: "workspace('elsewhere').CommonSecurityLog", Field: "DeviceName", End: feedSampleRequestFixture().End},
		{Source: "CommonSecurityLog | take 1", Field: "DeviceName", End: feedSampleRequestFixture().End},
		{Source: sampleTableName, Field: "DeviceName | take 1", End: feedSampleRequestFixture().End},
		{Source: sampleTableName, Field: "DeviceName", End: feedSampleRequestFixture().End.Add(time.Second)},
	} {
		if got, err := noNetwork.FeedSamples(context.Background(), q); got != nil || err == nil || strings.Contains(err.Error(), "inventory") {
			t.Errorf("input was not rejected before accessing Azure, got %v, %v", got, err)
		}
	}
	for _, test := range []struct {
		old, new, detail string
	}{
		{sampleTableName, "another-table", "inventory"},
		{`"Analytics"`, `"Basic"`, "Analytics-plan"},
		{`"Succeeded"`, `"Updating"`, "provisioned"},
		{`"DeviceName"`, `"devicename"`, "DeviceName column"},
		{`"datetime"`, `"string"`, "TimeGenerated column"},
		{`"string"`, `"dynamic"`, "string DeviceName"},
	} {
		t.Run(test.detail, func(t *testing.T) {
			client := feedSampleClient(t, strings.Replace(sampleInventory, test.old, test.new, 1), nil)
			if got, err := client.FeedSamples(context.Background(), feedSampleRequestFixture()); got != nil || err == nil || !strings.Contains(err.Error(), test.detail) {
				t.Errorf("invalid inventory got %v, %v", got, err)
			}
		})
	}
}

func TestFeedSamplesRejectsPartialMalformedAndInaccessibleResults(t *testing.T) {
	validRow := `["identity","[\"2026-01-14T08:05:00Z\"]"]`
	validTable := feedSampleTable("[" + validRow + "]")
	for _, test := range []struct {
		name, wire, detail string
		status             int
		fullResponse       bool
	}{
		{name: "forbidden", status: http.StatusForbidden, detail: "access is unavailable"},
		{name: "partial HTTP response", status: http.StatusPartialContent, detail: "incomplete HTTP response"},
		{name: "partial query result", wire: `{"error":{"code":"PartialError","message":"untrusted response text"},"tables":` + validTable + `}`, detail: "partial", fullResponse: true},
		{name: "omitted permissions", wire: `{"tables":` + validTable + `}`, detail: "permission evidence", fullResponse: true},
		{name: "denied table", wire: `{"tables":` + validTable + `,"permissions":{"dataSources":[{"denyTables":["CommonSecurityLog"]}]}}`, detail: "explicitly denied", fullResponse: true},
		{name: "remote source", wire: `{"tables":` + validTable + `,"permissions":{"dataSources":[{"allowTables":["CommonSecurityLog"]}]},"dataSources":[{"workspace":"remote-id","tables":["CommonSecurityLog"]}]}`, detail: "unexpected data source", fullResponse: true},
		{name: "missing rows", wire: feedSampleTable("null"), detail: "result shape"},
		{name: "wrong type", wire: strings.Replace(validTable, `"string"`, `"dynamic"`, 1), detail: "result shape"},
		{name: "extra column", wire: feedSampleTable(`[["identity","[]","untrusted response text"]]`), detail: "invalid feed sample row"},
		{name: "null identifier", wire: feedSampleTable(`[[null,"[]"]]`), detail: "invalid feed sample row"},
		{name: "empty bucket set", wire: feedSampleTable(`[["identity","[]"]]`), detail: "invalid feed sample bucket set"},
		{name: "invalid timestamp", wire: feedSampleTable(`[["identity","[null]"]]`), detail: "invalid feed sample timestamp"},
		{name: "end excluded", wire: feedSampleTable(`[["identity","[\"2026-01-15T08:05:00Z\"]"]]`), detail: "outside the aligned"},
		{name: "before start", wire: feedSampleTable(`[["identity","[\"2026-01-14T08:00:00Z\"]"]]`), detail: "outside the aligned"},
		{name: "unaligned bucket", wire: feedSampleTable(`[["identity","[\"2026-01-15T08:04:00Z\"]"]]`), detail: "outside the aligned"},
		{name: "duplicate bucket", wire: feedSampleTable(`[["identity","[\"2026-01-14T08:05:00Z\",\"2026-01-14T09:05:00+01:00\"]"]]`), detail: "duplicate feed sample bucket"},
		{name: "duplicate identity", wire: feedSampleTable("[" + validRow + "," + validRow + "]"), detail: "duplicate feed sample identity"},
		{name: "excess identities", wire: feedSampleTable("[" + strings.Repeat(validRow+",", backend.FeedSampleLimit) + validRow + "]"), detail: "identity limit"},
		{name: "excess bytes", wire: strings.Repeat(" ", feedSampleMaxBytes), detail: "response size limit"},
		{name: "trailing document", wire: `{"tables":` + validTable + `} {}`, detail: "could not be read", fullResponse: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := feedSampleClient(t, sampleInventory, func(w http.ResponseWriter, r *http.Request) {
				if test.status != 0 {
					http.Error(w, "untrusted response text", test.status)
				} else if test.fullResponse {
					fmt.Fprint(w, test.wire)
				} else {
					writeAllowedLogsResult(w, sampleTableName, test.wire)
				}
			})
			got, err := client.FeedSamples(context.Background(), feedSampleRequestFixture())
			if got != nil || err == nil || !strings.Contains(err.Error(), test.detail) || strings.Contains(err.Error(), "untrusted response text") {
				t.Errorf("got %v, %v, want sanitized error containing %q", got, err, test.detail)
			}
		})
	}
}

func TestFeedSamplesAcceptsEmptyResultWithAccessEvidence(t *testing.T) {
	client := feedSampleClient(t, sampleInventory, func(w http.ResponseWriter, r *http.Request) {
		writeAllowedLogsResult(w, sampleTableName, feedSampleTable("[]"))
	})
	got, err := client.FeedSamples(context.Background(), feedSampleRequestFixture())
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty result got %v, %v", got, err)
	}
}

func TestFeedSamplesPreservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := feedSampleClient(t, sampleInventory, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		writeAllowedLogsResult(w, sampleTableName, feedSampleTable("[]"))
	})
	got, err := client.FeedSamples(ctx, feedSampleRequestFixture())
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled result got %v, %v", got, err)
	}
}
