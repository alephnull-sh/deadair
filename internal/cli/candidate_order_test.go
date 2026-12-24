package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
	"github.com/alephnull-sh/deadair/internal/report"
)

type candidateOrderCredential struct{}

func (candidateOrderCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fixture", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestSentinelCandidateInventoryUsesAllFiles(t *testing.T) {
	const homeID = "22222222-2222-2222-2222-222222222222"
	const remoteID = "11111111-1111-1111-1111-111111111111"
	const homeARM = "/subscriptions/sub/resourcegroups/rg/providers/microsoft.operationalinsights/workspaces/home"
	const remoteARM = "/subscriptions/sub/resourcegroups/rg/providers/microsoft.operationalinsights/workspaces/remote"
	const onboardingARM = remoteARM + "/providers/microsoft.securityinsights/onboardingstates/default"
	const localTable = "LocalTable"
	const remoteTable = "RemoteTable"
	const remoteSource = "azure-loganalytics://" + remoteARM + "/tables/" + remoteTable
	stamp := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	var remoteRequests atomic.Int64

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.ToLower(r.URL.Path)
		if strings.HasPrefix(path, remoteARM) {
			remoteRequests.Add(1)
		}
		switch path {
		case homeARM:
			fmt.Fprintf(w, `{"location":"region","properties":{"customerId":%q}}`, homeID)
		case remoteARM:
			fmt.Fprintf(w, `{"id":%q,"location":"region","properties":{"customerId":%q}}`, remoteARM, remoteID)
		case onboardingARM:
			fmt.Fprintf(w, `{"id":%q,"name":"default"}`, onboardingARM)
		case homeARM + "/tables", remoteARM + "/tables":
			table := localTable
			if path == remoteARM+"/tables" {
				table = remoteTable
			}
			fmt.Fprintf(w, `{"value":[{"name":%q,"properties":{"plan":"Analytics","provisioningState":"Succeeded","schema":{"standardColumns":[{"name":"TimeGenerated","type":"datetime"}]}}}]}`, table)
		case "/v1/workspaces/" + homeID + "/metadata":
			fmt.Fprint(w, `{"functions":[]}`)
		case "/v1/workspaces/" + homeID + "/query":
			var body struct {
				Query string `json:"query"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("query body: %v", err)
				http.Error(w, "invalid Logs request", http.StatusBadRequest)
				return
			}
			table, resource := localTable, homeARM
			if strings.HasPrefix(body.Query, "workspace('"+remoteARM+"')."+remoteTable) {
				remoteRequests.Add(1)
				table, resource = remoteTable, remoteARM
			} else if !strings.HasPrefix(body.Query, localTable+" ") {
				t.Errorf("unexpected Logs query %q", body.Query)
				http.Error(w, "unexpected Logs query", http.StatusBadRequest)
				return
			}
			result := `{"name":"PrimaryResult","columns":[],"rows":[]}`
			switch {
			case strings.Contains(body.Query, "summarize LastEvent"):
				result = fmt.Sprintf(`{"name":"PrimaryResult","columns":[{"name":"LastEvent","type":"datetime"}],"rows":[[%q]]}`, stamp)
			case strings.Contains(body.Query, "project TimeGenerated, IngestionTime"):
				result = fmt.Sprintf(`{"name":"PrimaryResult","columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"IngestionTime","type":"datetime"}],"rows":[[%q,%q]]}`, stamp, stamp)
			}
			fmt.Fprintf(w, `{"tables":[%s],"permissions":{"dataSources":[{"resourceId":%q,"allowTables":[%q]}]},"dataSources":[{"resourceId":%q,"tables":[%q]}]}`, result, resource, table, resource, table)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mock.Close)

	client, err := sentinel.NewClient(sentinel.Config{
		SubscriptionID: "sub", ResourceGroup: "rg", WorkspaceName: "home", WorkspaceID: homeID,
		Credential: candidateOrderCredential{}, HTTP: mock.Client(), ARMEndpoint: mock.URL, LogsEndpoint: mock.URL,
		RemoteWorkspaces: []sentinel.RemoteWorkspace{{
			Alias: "remote", SubscriptionID: "sub", ResourceGroup: "rg", WorkspaceName: "remote", WorkspaceID: remoteID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeRule := func(name, query string) string {
		t.Helper()
		path := filepath.Join(dir, name+".json")
		data := fmt.Sprintf(`{"name":%q,"kind":"Scheduled","properties":{"displayName":%q,"enabled":true,"query":%q,"queryFrequency":"PT5M","queryPeriod":"PT10M"}}`, name, name, query)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	local := writeRule("local-rule", localTable+" | take 1")
	remote := writeRule("remote-rule", "workspace('"+remoteID+"')."+remoteTable+" | take 1")
	unmapped := writeRule("unmapped-rule", "workspace('unmapped').UnknownTable | take 1")
	for _, tc := range []struct {
		name        string
		files       patternList
		wantSources []string
		wantExit    int
	}{
		{"remote only", patternList{remote}, []string{remoteSource}, report.ExitHealthy},
		{"local then remote", patternList{local, remote}, []string{localTable, remoteSource}, report.ExitHealthy},
		{"remote then local", patternList{remote, local}, []string{localTable, remoteSource}, report.ExitHealthy},
		{"local only after remote", patternList{local}, []string{localTable}, report.ExitHealthy},
		{"unmapped after local", patternList{local, unmapped}, []string{localTable}, report.ExitError},
		{"unmapped before local", patternList{unmapped, local}, []string{localTable}, report.ExitError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := remoteRequests.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := scanOnce(ctx, client, connOpts{maxStale: time.Hour, ruleFiles: tc.files}, "fixture", "fixture")
			if err != nil {
				t.Fatal(err)
			}
			var sources []string
			for _, source := range got.report.Sources {
				sources = append(sources, source.Name)
			}
			sort.Strings(sources)
			if exit := got.report.CandidateExitCode(); exit != tc.wantExit || !slices.Equal(sources, tc.wantSources) {
				t.Errorf("candidate exit=%d, sources=%v, unmapped=%+v; want exit=%d, sources=%v",
					exit, sources, got.report.UnmappedRules, tc.wantExit, tc.wantSources)
			}
			if !slices.Contains(tc.wantSources, remoteSource) && remoteRequests.Load() != before {
				t.Error("scan contacted a configured remote workspace absent from the candidate batch")
			}
			if tc.wantExit == report.ExitError {
				rules := got.report.RemoteRules
				if len(rules) != 1 || rules[0].RuleID != "unmapped-rule" || rules[0].AssessmentStatus != backend.ResolutionRemote {
					t.Errorf("remote rules = %+v, want external input for unmapped-rule", rules)
				}
			}
		})
	}
}
