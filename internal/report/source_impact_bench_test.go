package report

import (
	"fmt"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
)

func BenchmarkBuildSourceImpactInventory(b *testing.B) {
	for _, test := range []struct {
		name           string
		rules          int
		sources        int
		sourcesPerRule int
		uncertainRules int
	}{
		{name: "500rules_100sources_5pctUncertain", rules: 500, sources: 100, sourcesPerRule: 2, uncertainRules: 25},
		{name: "2000rules_400sources_20pctUncertain", rules: 2000, sources: 400, sourcesPerRule: 4, uncertainRules: 400},
		{name: "2000rules_400sources_fullyAssessed", rules: 2000, sources: 400, sourcesPerRule: 4},
		{name: "5000rules_1000sources_20pctUncertain", rules: 5000, sources: 1000, sourcesPerRule: 6, uncertainRules: 1000},
	} {
		b.Run(test.name, func(b *testing.B) {
			now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
			event := now.Add(-time.Minute)
			sources := make([]backend.Source, test.sources)
			for i := range sources {
				sources[i] = backend.Source{
					Name: fmt.Sprintf("TelemetryTable%04d", i), Docs: -1, LastEvent: event,
					Freshness: backend.FreshnessEvidence{
						Clocks: map[backend.FreshnessBasis]backend.FreshnessEvidence{
							backend.FreshnessEventTime: {Status: backend.EvidenceAssessed, LastEvent: event, ObservedAt: now},
						},
					},
				}
			}
			rules := make([]backend.Rule, test.rules)
			resolutions := make([]backend.InputResolution, 0, test.rules+test.uncertainRules)
			for i := range rules {
				id := fmt.Sprintf("rule-%05d", i)
				rules[i] = backend.Rule{
					ID: id, BackendObjectID: "backend-" + id, Name: fmt.Sprintf("Telemetry rule %05d", i),
					Enabled: true, Severity: "high",
				}
				targets := make([]string, test.sourcesPerRule)
				for j := range targets {
					targets[j] = sources[(i+j)%len(sources)].Name
				}
				resolutions = append(resolutions, backend.InputResolution{
					RuleID: id, Status: backend.ResolutionResolved, ResolvedSources: targets,
				})
				if i < test.uncertainRules {
					status := backend.ResolutionUnavailable
					if i%2 == 0 {
						status = backend.ResolutionRemote
					}
					resolutions = append(resolutions, backend.InputResolution{RuleID: id, Status: status, Diagnostic: true})
				}
			}
			g := graph.BuildResolved(rules, sources, resolutions)
			opts := BuildOptions{
				Check: health.Check{MaxStale: time.Hour, Now: func() time.Time { return now }},
			}
			r := BuildWithOptions("sentinel", g, opts)
			var totalConsumers, uncertainConsumers int
			for _, source := range r.SourceImpacts {
				for _, detection := range source.Detections {
					totalConsumers++
					if detection.Status == "unassessed" {
						uncertainConsumers++
					}
				}
			}
			if totalConsumers != test.rules*test.sourcesPerRule || uncertainConsumers != test.uncertainRules*test.sourcesPerRule {
				b.Fatalf("got %d consumers with %d uncertain", totalConsumers, uncertainConsumers)
			}
			b.ReportAllocs()
			for b.Loop() {
				BuildWithOptions("sentinel", g, opts)
			}
		})
	}
}
