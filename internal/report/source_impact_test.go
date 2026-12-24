package report

import (
	"reflect"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
)

func TestSourceImpactUncertainConsumersUseLogicalRuleIdentity(t *testing.T) {
	rules := []backend.Rule{
		{ID: "local", BackendObjectID: "local-object", Enabled: true, Patterns: []string{"table"}},
		{ID: "unmapped", BackendObjectID: "unmapped-object", Enabled: true, Patterns: []string{"table"}},
		{ID: "remote", Enabled: true, Patterns: []string{"table"}},
	}
	g := graph.Build(rules, []backend.Source{{Name: "table", Docs: -1}})
	r := &Report{
		UnmappedRules: []RuleRef{{ID: "unmapped-object", RuleID: "unmapped"}},
		RemoteRules:   []RuleRef{{ID: "remote"}},
	}
	impacts := buildSourceImpacts(r, g, BuildOptions{})
	if len(impacts) != 1 {
		t.Fatalf("got %d source impacts, want 1", len(impacts))
	}
	got := make(map[string]string)
	for _, detection := range impacts[0].Detections {
		got[detection.RuleID] = detection.Status
	}
	want := map[string]string{
		"local":    "consumes_source",
		"unmapped": "unassessed",
		"remote":   "unassessed",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("consumer statuses = %v, want %v", got, want)
	}
}
