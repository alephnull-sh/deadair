package cli

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	backendpkg "github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/report"
	"github.com/alephnull-sh/deadair/internal/state"
)

// Read-only provenance and lineage enrich a completed health scan. Bound each
// optional provider independently so a slow catalog cannot consume the scan's
// full deadline or turn informational evidence into a gating failure.
var readOnlyEnrichmentTimeout = 10 * time.Second

func collectRequiredFieldEvidence(ctx context.Context, c backendpkg.Backend, rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source) (map[string]backendpkg.FieldEvidence, report.RuntimeAssessment, error) {
	assessment := report.RuntimeAssessment{Name: report.AssessmentRequiredFields}
	provider, ok := c.(backendpkg.RequiredFieldProvider)
	if !ok {
		assessment.Status = backendpkg.EvidenceUnavailable
		assessment.Detail = "backend does not expose targeted required-field evidence"
		return nil, assessment, nil
	}
	fieldSet := map[string]bool{}
	sourceSet := map[string]bool{}
	declared := false
	for _, rule := range rules {
		if !rule.Enabled || len(rule.RequiredFields) == 0 {
			continue
		}
		declared = true
		resolved := false
		for _, source := range g.SourcesFor(rule.ID) {
			sourceSet[source] = true
			resolved = true
		}
		if resolved {
			for _, field := range rule.RequiredFields {
				fieldSet[field] = true
			}
		}
	}
	if !declared {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "enabled rules did not declare required fields"
		return nil, assessment, nil
	}
	if len(sourceSet) == 0 {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "enabled rules with required fields did not resolve to a local source"
		return map[string]backendpkg.FieldEvidence{}, assessment, nil
	}
	fields := make([]string, 0, len(fieldSet))
	for field := range fieldSet {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	sources := make([]backendpkg.Source, 0, len(sourceSet))
	for _, source := range inventory {
		if sourceSet[source.Name] {
			sources = append(sources, source)
		}
	}
	evidence, err := provider.RequiredFieldEvidence(ctx, sources, fields)
	if err != nil {
		return nil, assessment, err
	}
	assessment.Status = backendpkg.EvidenceAssessed
	for _, source := range sources {
		item, found := evidence[source.Name]
		if !found || item.Status != backendpkg.EvidenceAssessed {
			assessment.Status = backendpkg.EvidenceIncomplete
			assessment.Detail = "one or more concrete source mappings could not be read"
			break
		}
	}
	return evidence, assessment, nil
}

func enabledConcreteSources(rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source) []backendpkg.Source {
	wanted := make(map[string]bool)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		for _, source := range g.SourcesFor(rule.ID) {
			wanted[source] = true
		}
	}
	sources := make([]backendpkg.Source, 0, len(wanted))
	for _, source := range inventory {
		if wanted[source.Name] {
			sources = append(sources, source)
		}
	}
	return sources
}

func freshnessRequests(rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source, maxStale time.Duration, policy *report.Policy) []backendpkg.FreshnessRequest {
	type clocks struct{ event, ingestion bool }
	wanted := make(map[string]clocks)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		ingestion := rule.Clock() == backendpkg.FreshnessIngestionTime
		for _, source := range g.SourcesFor(rule.ID) {
			use := wanted[source]
			if ingestion {
				use.ingestion = true
			} else {
				use.event = true
			}
			wanted[source] = use
		}
	}
	requests := make([]backendpkg.FreshnessRequest, 0, len(wanted))
	for _, source := range inventory {
		use, ok := wanted[source.Name]
		if !ok {
			continue
		}
		basis := backendpkg.FreshnessEventTime
		switch {
		case use.event && use.ingestion:
			basis = backendpkg.FreshnessMixed
		case use.ingestion:
			basis = backendpkg.FreshnessIngestionTime
		}
		requests = append(requests, backendpkg.FreshnessRequest{Source: source, Basis: basis, Window: policy.MaxStaleFor(source.Name, maxStale)})
	}
	return requests
}

func collectFreshnessEvidence(ctx context.Context, c backendpkg.Backend, rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source, maxStale time.Duration, policy *report.Policy) (map[string]backendpkg.FreshnessEvidence, report.RuntimeAssessment, error) {
	assessment := report.RuntimeAssessment{Name: report.AssessmentSourceFreshness}
	provider, legacy := c.(backendpkg.FreshnessProvider)
	requestProvider, ruleAware := c.(backendpkg.FreshnessRequestProvider)
	if !legacy && !ruleAware {
		return nil, report.RuntimeAssessment{}, nil
	}
	requests := freshnessRequests(rules, g, inventory, maxStale, policy)
	if len(requests) == 0 {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "no enabled rule resolved to a local source"
		return map[string]backendpkg.FreshnessEvidence{}, assessment, nil
	}
	sources := make([]backendpkg.Source, 0, len(requests))
	for _, request := range requests {
		sources = append(sources, request.Source)
	}
	var evidence map[string]backendpkg.FreshnessEvidence
	var err error
	if ruleAware {
		evidence, err = requestProvider.FreshnessEvidenceFor(ctx, requests)
	} else {
		evidence, err = provider.FreshnessEvidence(ctx, sources)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, assessment, ctx.Err()
		}
		assessment.Status = backendpkg.EvidenceIncomplete
		assessment.Detail = "bounded freshness evidence could not be collected"
		return map[string]backendpkg.FreshnessEvidence{}, assessment, nil
	}

	assessed, unavailable, incomplete := 0, 0, 0
	for _, request := range requests {
		item, found := evidence[request.Source.Name]
		if !found {
			incomplete++
			continue
		}
		if len(item.Clocks) > 0 {
			for basis, clock := range item.Clocks {
				if clock.Status == backendpkg.EvidenceAssessed && clock.LastEvent.IsZero() && request.Window > clock.Window {
					clock.Status = backendpkg.EvidenceIncomplete
					clock.Detail = "the measured window is shorter than the source freshness threshold"
					item.Clocks[basis] = clock
				}
				if clock.Status != backendpkg.EvidenceAssessed {
					item.Status = backendpkg.EvidenceIncomplete
				}
			}
			evidence[request.Source.Name] = item
		} else if item.Status == backendpkg.EvidenceAssessed && item.LastEvent.IsZero() && request.Window > 0 && item.Window < request.Window {
			item.Status = backendpkg.EvidenceIncomplete
			item.Detail = fmt.Sprintf("bounded freshness window %s is shorter than max-stale %s", item.Window, request.Window)
			evidence[request.Source.Name] = item
		}
		switch item.Status {
		case backendpkg.EvidenceAssessed:
			assessed++
		case backendpkg.EvidenceUnavailable:
			unavailable++
		default:
			incomplete++
		}
	}
	switch {
	case unavailable == len(sources):
		assessment.Status = backendpkg.EvidenceUnavailable
		assessment.Detail = fmt.Sprintf("freshness is unavailable for %s", countLabel(unavailable, "consumed source", "consumed sources"))
	case unavailable > 0 || incomplete > 0:
		assessment.Status = backendpkg.EvidenceIncomplete
		assessment.Detail = fmt.Sprintf("freshness evidence incomplete for %d of %s", unavailable+incomplete, countLabel(len(sources), "consumed source", "consumed sources"))
	default:
		assessment.Status = backendpkg.EvidenceAssessed
		assessment.Detail = fmt.Sprintf("bounded freshness evidence collected for %s", countLabel(assessed, "consumed source", "consumed sources"))
	}
	return evidence, assessment, nil
}

func collectIngestLagEvidence(ctx context.Context, c backendpkg.Backend, rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source) (map[string]backendpkg.IngestLagEvidence, report.RuntimeAssessment, error) {
	assessment := report.RuntimeAssessment{Name: report.AssessmentIngestLag}
	provider, ok := c.(backendpkg.IngestLagProvider)
	if !ok {
		assessment.Status = backendpkg.EvidenceUnavailable
		assessment.Detail = "backend does not provide paired ingest-lag evidence"
		return nil, assessment, nil
	}
	wanted := map[string]bool{}
	for _, rule := range rules {
		if !rule.Enabled || rule.Clock() != backendpkg.FreshnessEventTime ||
			rule.Interval <= 0 || rule.Lookback < rule.Interval {
			continue
		}
		for _, source := range g.SourcesFor(rule.ID) {
			wanted[source] = true
		}
	}
	if len(wanted) == 0 {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "no resolved source is used by an event-time rule with a measurable window margin"
		return map[string]backendpkg.IngestLagEvidence{}, assessment, nil
	}
	sources := make([]backendpkg.Source, 0, len(wanted))
	for _, source := range inventory {
		if wanted[source.Name] {
			sources = append(sources, source)
		}
	}
	evidence, err := provider.IngestLagEvidence(ctx, sources)
	if err != nil {
		return nil, assessment, err
	}
	assessment.Status = backendpkg.EvidenceAssessed
	assessedSources := 0
	for _, source := range sources {
		item, found := evidence[source.Name]
		if found && item.Status == backendpkg.EvidenceAssessed {
			assessedSources++
		}
		if !found || (item.Status != backendpkg.EvidenceAssessed && item.Status != backendpkg.EvidenceDisabled) {
			assessment.Status = backendpkg.EvidenceIncomplete
			assessment.Detail = "one or more paired recent-event samples could not be collected"
			break
		}
	}
	if assessment.Status == backendpkg.EvidenceAssessed && assessedSources == 0 {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "relevant sources had no documents to sample"
	} else if assessment.Status == backendpkg.EvidenceAssessed {
		assessment.Detail = fmt.Sprintf("paired recent-event samples requested for %s", countLabel(len(sources), "relevant source", "relevant sources"))
	}
	return evidence, assessment, nil
}

func predicateFreshnessRequests(rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source, maxStale time.Duration, policy *report.Policy) []backendpkg.RulePredicateFreshnessRequest {
	sources := make(map[string]backendpkg.Source, len(inventory))
	for _, source := range inventory {
		sources[source.Name] = source
	}
	var requests []backendpkg.RulePredicateFreshnessRequest
	for _, rule := range rules {
		if !rule.Enabled || len(rule.PredicateFreshness) == 0 {
			continue
		}
		resolved := make(map[string]bool)
		for _, source := range g.SourcesFor(rule.ID) {
			resolved[source] = true
		}
		basis := rule.Clock()
		for _, selector := range rule.PredicateFreshness {
			if selector.ProducerOnly {
				continue
			}
			source, ok := sources[selector.Source]
			if !ok || !resolved[selector.Source] {
				continue
			}
			window := maxStale
			if policy != nil {
				window = policy.MaxStaleFor(source.Name, maxStale)
			}
			requests = append(requests, backendpkg.RulePredicateFreshnessRequest{
				RuleID: rule.ID, BackendObjectID: rule.BackendObjectID, Source: source,
				Basis: basis, Window: window, Selector: selector,
			})
		}
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].RuleID != requests[j].RuleID {
			return requests[i].RuleID < requests[j].RuleID
		}
		if requests[i].Source.Name != requests[j].Source.Name {
			return requests[i].Source.Name < requests[j].Source.Name
		}
		return requests[i].Selector.Expression < requests[j].Selector.Expression
	})
	return requests
}

func collectPredicateFreshnessEvidence(ctx context.Context, c backendpkg.Backend, rules []backendpkg.Rule, g *graph.Graph, inventory []backendpkg.Source, maxStale time.Duration, policy *report.Policy) ([]backendpkg.RulePredicateFreshnessEvidence, report.RuntimeAssessment, error) {
	provider, ok := c.(backendpkg.RulePredicateFreshnessProvider)
	if !ok {
		return nil, report.RuntimeAssessment{}, nil
	}
	assessment := report.RuntimeAssessment{Name: report.AssessmentPredicateFreshness}
	requests := predicateFreshnessRequests(rules, g, inventory, maxStale, policy)
	if len(requests) == 0 {
		assessment.Status = backendpkg.EvidenceDisabled
		assessment.Detail = "no enabled, fully resolved rule exposed a supported closed source predicate"
		return nil, assessment, nil
	}
	evidence, err := provider.RulePredicateFreshnessEvidenceFor(ctx, requests)
	if err != nil {
		if ctx.Err() != nil {
			return nil, assessment, ctx.Err()
		}
		assessment.Status = backendpkg.EvidenceIncomplete
		assessment.Detail = "predicate-qualified freshness evidence could not be collected"
		return nil, assessment, nil
	}
	assessed, incomplete, unavailable := 0, 0, 0
	for i := range evidence {
		item := &evidence[i]
		effectiveMaxStale := maxStale
		if policy != nil {
			effectiveMaxStale = policy.MaxStaleFor(item.Source, maxStale)
		}
		if item.Freshness.Status == backendpkg.EvidenceAssessed && item.Freshness.LastEvent.IsZero() &&
			effectiveMaxStale > 0 && item.Freshness.Window < effectiveMaxStale {
			item.Freshness.Status = backendpkg.EvidenceIncomplete
			item.Freshness.Detail = "bounded predicate query window is shorter than the stale threshold"
		}
		switch item.Freshness.Status {
		case backendpkg.EvidenceAssessed:
			assessed++
		case backendpkg.EvidenceUnavailable:
			unavailable++
		default:
			incomplete++
		}
	}
	missing := len(requests) - len(evidence)
	if missing > 0 {
		incomplete += missing
	}
	switch {
	case unavailable == len(requests):
		assessment.Status = backendpkg.EvidenceUnavailable
		assessment.Detail = "predicate-qualified freshness is unavailable for " + countLabel(unavailable, "rule/source check", "rule/source checks")
	case unavailable > 0 || incomplete > 0:
		assessment.Status = backendpkg.EvidenceIncomplete
		assessment.Detail = fmt.Sprintf("predicate-qualified freshness is incomplete for %d of %d rule/source checks", unavailable+incomplete, len(requests))
	default:
		assessment.Status = backendpkg.EvidenceAssessed
		assessment.Detail = "bounded predicate-qualified freshness collected for " + countLabel(assessed, "rule/source check", "rule/source checks")
	}
	return evidence, assessment, nil
}

func runtimeAssessments(o connOpts, g *graph.Graph, scoped []backendpkg.Source, schemaEvidence map[string]state.SchemaAssessment, fields, lag report.RuntimeAssessment, extra ...report.RuntimeAssessment) []report.RuntimeAssessment {
	resolution := report.RuntimeAssessment{Name: report.AssessmentSourceResolution, Status: backendpkg.EvidenceAssessed}
	enabledRules := make(map[string]bool, len(g.Rules))
	for _, rule := range g.Rules {
		if rule.Enabled {
			enabledRules[rule.ID] = true
		}
	}
	if len(enabledRules) == 0 {
		resolution.Status = backendpkg.EvidenceDisabled
		resolution.Detail = "no enabled rules to resolve"
	} else {
		authoritative := make(map[string]bool, len(enabledRules))
		for _, item := range g.Resolutions {
			if !enabledRules[item.RuleID] {
				continue
			}
			if !item.Diagnostic {
				authoritative[item.RuleID] = true
			}
			switch item.Status {
			case backendpkg.ResolutionResolved, backendpkg.ResolutionEmpty, backendpkg.ResolutionIncompatible:
			default:
				resolution.Status = backendpkg.EvidenceIncomplete
				resolution.Detail = "one or more rule inputs could not be assessed locally"
			}
		}
		for ruleID := range enabledRules {
			if !authoritative[ruleID] {
				resolution.Status = backendpkg.EvidenceIncomplete
				resolution.Detail = "one or more enabled rules have no authoritative input-resolution evidence"
				break
			}
		}
	}

	schema := report.RuntimeAssessment{Name: report.AssessmentSchemaDrift, Status: backendpkg.EvidenceDisabled, Detail: "enable with --schema and --state-file"}
	if o.hasCandidateRules() && o.schemaTrack {
		schema.Detail = "candidate scans do not update installed source schema history"
	} else if o.schemaTrack {
		if len(scoped) == 0 {
			schema.Detail = "no sources are in scope"
		} else {
			schema.Status = backendpkg.EvidenceAssessed
			schema.Detail = "compared with the saved schema snapshot"
			for _, source := range scoped {
				evidence, found := schemaEvidence[source.Name]
				if !found || evidence.Status == state.SchemaUnknown {
					schema.Status = backendpkg.EvidenceIncomplete
					schema.Detail = "one or more scoped source schemas could not be read"
					break
				}
			}
		}
	}
	candidate := report.RuntimeAssessment{Name: report.AssessmentCandidateParsing, Status: backendpkg.EvidenceDisabled, Detail: "no candidate rule file was supplied"}
	if o.hasCandidateRules() {
		candidate.Status = backendpkg.EvidenceAssessed
		candidate.Detail = "candidate rule file parsed without installation"
	}
	assessments := []report.RuntimeAssessment{resolution}
	for _, assessment := range extra {
		if assessment.Name != "" {
			assessments = append(assessments, assessment)
		}
	}
	return append(assessments, fields, lag, schema, candidate)
}

func collectReadOnlyEnrichment(ctx context.Context, c backendpkg.Backend, rules []backendpkg.Rule, candidate bool) ([]backendpkg.ProvenanceEvidence, []backendpkg.LineageEvidence, []backendpkg.SummaryRuleRunEvidence, error) {
	if candidate {
		return nil, nil, nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	var (
		provenance  []backendpkg.ProvenanceEvidence
		lineage     []backendpkg.LineageEvidence
		summaryRuns []backendpkg.SummaryRuleRunEvidence
		wg          sync.WaitGroup
	)
	if provider, ok := c.(backendpkg.ProvenanceProvider); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enrichmentCtx, cancel := context.WithTimeout(ctx, readOnlyEnrichmentTimeout)
			items, err := provider.ProvenanceEvidence(enrichmentCtx, rules)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				observedAt := time.Now().UTC()
				items = make([]backendpkg.ProvenanceEvidence, 0, len(rules))
				for _, rule := range rules {
					items = append(items, backendpkg.ProvenanceEvidence{
						RuleID: rule.ID, BackendObjectID: rule.BackendObjectID,
						Provenance: backendpkg.ProvenanceRef{Kind: "backend_rule_provenance"},
						Status:     backendpkg.EvidenceUnavailable, Method: "backend-provenance",
						ObservedAt: observedAt, Detail: "rule provenance could not be read",
					})
				}
			}
			provenance = items
		}()
	}
	if provider, ok := c.(backendpkg.LineageProvider); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enrichmentCtx, cancel := context.WithTimeout(ctx, readOnlyEnrichmentTimeout)
			items, err := provider.LineageEvidence(enrichmentCtx, rules)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				items = []backendpkg.LineageEvidence{{
					Kind:   "backend_lineage_inventory",
					Input:  backendpkg.DependencyRef{Kind: "unavailable_lineage_input"},
					Output: backendpkg.DependencyRef{Kind: "unavailable_lineage_output"},
					Status: backendpkg.EvidenceUnavailable, Method: "backend-lineage",
					ObservedAt: time.Now().UTC(), Detail: "source lineage could not be read",
				}}
			}
			lineage = items
		}()
	}
	if provider, ok := c.(backendpkg.SummaryRuleRunProvider); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enrichmentCtx, cancel := context.WithTimeout(ctx, readOnlyEnrichmentTimeout)
			items, err := provider.SummaryRuleRunEvidence(enrichmentCtx, rules)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				items = []backendpkg.SummaryRuleRunEvidence{{
					ID:     "backend-summary-rule-runs",
					Rule:   backendpkg.DependencyRef{Kind: "unavailable_summary_rule"},
					Output: backendpkg.DependencyRef{Kind: "unavailable_summary_output"},
					Status: backendpkg.EvidenceUnavailable, Method: "backend-summary-rule-runs",
					ObservedAt: time.Now().UTC(), Detail: "summary-rule runtime evidence could not be read",
				}}
			}
			summaryRuns = items
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	return provenance, lineage, summaryRuns, nil
}
