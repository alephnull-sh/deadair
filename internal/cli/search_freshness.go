package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/report"
)

// Resolve patterns against the full catalog before scheduling expensive
// searches. Report filters do not determine which sources a rule needs.
type searchCatalog interface {
	SourceCatalog(context.Context) ([]backend.Source, error)
	CandidateFreshness(context.Context, []backend.Source) error
}

type ingestionReader interface {
	IngestionFreshness(context.Context, backend.Source, bool) (backend.FreshnessEvidence, backend.FreshnessEvidence)
}

type searchClocks struct {
	event, ingestion, fallback, unsupported bool
}

func assessSearchClocks(ctx context.Context, reader searchCatalog, g *graph.Graph, candidate bool) (report.RuntimeAssessment, error) {
	assessment := report.RuntimeAssessment{Name: report.AssessmentSourceFreshness, Status: backend.EvidenceAssessed}
	want := make(map[string]searchClocks)
	for _, rule := range g.Rules {
		if !rule.Enabled {
			continue
		}
		clock := rule.Clock()
		for _, name := range g.SourcesFor(rule.ID) {
			c := want[name]
			switch clock {
			case backend.FreshnessEventTime:
				c.event = true
			case backend.FreshnessIngestionTime:
				c.ingestion = true
			case backend.FreshnessIngestionFallback:
				c.fallback = true
			default:
				c.unsupported = true
			}
			want[name] = c
		}
	}
	if len(want) == 0 {
		assessment.Status = backend.EvidenceDisabled
		assessment.Detail = "no enabled rule resolved to a local source"
		return assessment, nil
	}
	if candidate {
		needed := make([]backend.Source, 0, len(want))
		positions := make([]int, 0, len(want))
		for i, source := range g.Sources {
			if want[source.Name].event && source.Docs != 0 {
				needed = append(needed, source)
				positions = append(positions, i)
			}
		}
		if len(needed) > 0 {
			if err := reader.CandidateFreshness(ctx, needed); err != nil {
				return assessment, err
			}
			for j, i := range positions {
				g.Sources[i].LastEvent = needed[j].LastEvent
				g.Sources[i].Freshness = needed[j].Freshness
			}
		}
	}
	ingest, _ := reader.(ingestionReader)
	observed := time.Now().UTC()
	var missing int
	for i := range g.Sources {
		source := &g.Sources[i]
		c, used := want[source.Name]
		// Zero documents is an observed empty input, whatever the clock.
		if !used || source.Docs == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return assessment, err
		}
		event := source.Freshness
		if event.Status == "" {
			event = backend.FreshnessEvidence{Method: "source-inventory", ObservedAt: observed, LastEvent: source.LastEvent, Status: backend.EvidenceAssessed}
			if source.LastEvent.IsZero() {
				event.Status = backend.EvidenceUnavailable
				event.Detail = "no usable @timestamp was returned for this source"
			}
		}
		if !c.ingestion && !c.fallback && !c.unsupported {
			source.Freshness = event
			if event.Status != backend.EvidenceAssessed {
				missing++
			}
			continue
		}
		unknown := backend.FreshnessEvidence{ObservedAt: observed, Status: backend.EvidenceUnavailable, Detail: "this rule's timestamp override cannot be assessed"}
		clocks := make(map[backend.FreshnessBasis]backend.FreshnessEvidence, 2)
		if c.event {
			clocks[backend.FreshnessEventTime] = event
		}
		if c.unsupported {
			clocks[backend.FreshnessUnsupported] = unknown
		}
		strict, fallback := unknown, unknown
		if ingest != nil && (c.ingestion || c.fallback) {
			strict, fallback = ingest.IngestionFreshness(ctx, *source, c.fallback)
		}
		if c.ingestion {
			clocks[backend.FreshnessIngestionTime] = strict
		}
		if c.fallback {
			clocks[backend.FreshnessIngestionFallback] = fallback
		}
		source.Freshness = backend.FreshnessEvidence{Clocks: clocks, Status: backend.EvidenceAssessed, ObservedAt: observed}
		for _, clock := range clocks {
			if clock.Status != backend.EvidenceAssessed {
				source.Freshness.Status = backend.EvidenceIncomplete
				missing++
				break
			}
		}
	}
	if missing > 0 {
		assessment.Status = backend.EvidenceIncomplete
		assessment.Detail = fmt.Sprintf("could not verify the required timestamp on %d of %s", missing, countLabel(len(want), "consumed source", "consumed sources"))
	}
	return assessment, ctx.Err()
}
