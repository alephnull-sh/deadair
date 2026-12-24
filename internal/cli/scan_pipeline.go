package cli

import (
	"context"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	backendpkg "github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/report"
	"github.com/alephnull-sh/deadair/internal/state"
)

const sentinelUnusedTelemetryUnavailableDetail = "Sentinel lacks authoritative source storage and document-count inventory"

type stateAssessments struct {
	volume map[string]state.VolumeAssessment
	schema map[string]state.SchemaAssessment
}

func (o *connOpts) stateAssessments(ctx context.Context, c backendpkg.Backend, sources []backendpkg.Source, check health.Check, targetID string) (stateAssessments, *state.Store, error) {
	if o.stateFile == "" {
		if o.schemaTrack {
			return stateAssessments{}, nil, fmt.Errorf("--schema requires --state-file")
		}
		return stateAssessments{}, nil, nil
	}
	store, err := state.Load(o.stateFile)
	if err != nil {
		return stateAssessments{}, nil, err
	}
	if err := store.BindTarget(targetID); err != nil {
		return stateAssessments{}, nil, err
	}
	// Candidate scans may retain finding lifecycle in their own scope, but
	// source history belongs to the installed assessment. Updating volume or
	// schema state here could consume a drift or alter the next installed
	// baseline even though candidate exit status ignores source findings.
	if o.hasCandidateRules() {
		return stateAssessments{}, store, nil
	}
	now := time.Now().UTC()
	volume := store.AssessVolumes(sources, state.VolumeOptions{
		Now:        now,
		Warmup:     o.volumeWarmup,
		Hysteresis: o.volumeHysteresis,
		MinSamples: o.volumeMinSamples,
		ZThreshold: o.volumeZThreshold,
		InDowntime: func(name string) bool { return check.InDowntime(name, now) },
	})
	var schema map[string]state.SchemaAssessment
	if o.schemaTrack {
		current, err := c.Schemas(ctx, sources)
		if err != nil {
			return stateAssessments{}, nil, err
		}
		schema = store.AssessSchemas(sources, current, now)
	}
	return stateAssessments{volume: volume, schema: schema}, store, nil
}

// scanResult carries the report plus the deferred state commit: the state
// file is saved only after the report has actually been delivered, so a
// failed render can never consume a one-shot drift finding or a hysteresis
// streak.
type scanResult struct {
	report            *report.Report
	store             *state.Store
	path              string
	findingsOnlyState bool
	ruleLocations     map[string]report.RuleLocation
}

func loadCandidateRules(ctx context.Context, parser backendpkg.CandidateParser, rawPaths []string) ([]backendpkg.Rule, map[string]report.RuleLocation, error) {
	var files []string
	seenFiles := make(map[string]struct{})
	addFile := func(p string) {
		cleaned := filepath.Clean(p)
		if _, exists := seenFiles[cleaned]; exists {
			return
		}
		seenFiles[cleaned] = struct{}{}
		files = append(files, p)
	}
	for _, raw := range rawPaths {
		info, err := os.Stat(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("reading rule file: %w", err)
		}
		if !info.IsDir() {
			addFile(raw)
			continue
		}
		var dirFiles []string
		walkErr := filepath.WalkDir(raw, func(p string, d iofs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != raw && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
				return nil
			}
			switch strings.ToLower(filepath.Ext(d.Name())) {
			case ".json", ".ndjson", ".yaml", ".yml":
				dirFiles = append(dirFiles, p)
			}
			return nil
		})
		if walkErr != nil {
			return nil, nil, fmt.Errorf("reading rule directory %q: %w", raw, walkErr)
		}
		sort.Strings(dirFiles)
		if len(dirFiles) == 0 {
			return nil, nil, fmt.Errorf("reading rule directory %q: no .json, .ndjson, .yaml, or .yml files found", raw)
		}
		for _, f := range dirFiles {
			addFile(f)
		}
	}

	var allRules []backendpkg.Rule
	locations := make(map[string]report.RuleLocation)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, fmt.Errorf("reading rule file: %w", err)
		}
		parsed, err := parser.ParseCandidates(ctx, data)
		if err != nil {
			if len(files) > 1 {
				return nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			return nil, nil, err
		}
		relPath := candidateLocation(file)
		for _, rule := range parsed {
			if rule.ID != "" {
				locations[rule.ID] = report.RuleLocation{
					Path:       relPath,
					RuleLine:   rule.SourceLocation.RuleLine,
					InputLine:  rule.SourceLocation.InputLine,
					FieldsLine: rule.SourceLocation.FieldsLine,
					TimingLine: rule.SourceLocation.TimingLine,
				}
			}
		}
		allRules = append(allRules, parsed...)
	}
	return allRules, locations, nil
}

func (s scanResult) commitState() error {
	if s.store == nil {
		return nil
	}
	if s.findingsOnlyState {
		return s.store.SaveFindingUpdates(s.path)
	}
	return s.store.Save(s.path)
}

func scanOnce(ctx context.Context, c backendpkg.Backend, o connOpts, instance, targetID string) (scanResult, error) {
	if refresher, ok := c.(backendpkg.ScanRefresher); ok {
		if err := refresher.RefreshForScan(ctx); err != nil {
			return scanResult{}, fmt.Errorf("refreshing backend scan metadata: %w", err)
		}
	}
	config, err := loadAssessmentConfiguration(o, c)
	if err != nil {
		return scanResult{}, err
	}
	candidateMode := o.hasCandidateRules()
	var producerExpectations []backendpkg.ProducerExpectation
	if !candidateMode {
		producerExpectations = config.policy.ProducerExpectations()
		if err := validateProducers(c, producerExpectations); err != nil {
			return scanResult{}, err
		}
	}
	var (
		observedVersion string
		rules           []backendpkg.Rule
		ruleLocations   map[string]report.RuleLocation
		rulesErr        error
		all             []backendpkg.Source
		sourcesErr      error
		sourcesLoaded   bool
		invWG           sync.WaitGroup
	)
	if provider, ok := c.(backendpkg.VersionProvider); ok {
		// Product version is useful report evidence, but a restricted root API
		// must not turn an otherwise valid scan into an error.
		invWG.Add(1)
		go func() {
			defer invWG.Done()
			versionCtx, versionCancel := context.WithTimeout(ctx, 5*time.Second)
			version, verr := provider.Version(versionCtx)
			versionCancel()
			if verr == nil {
				observedVersion = version
			}
		}()
	}
	// Sentinel Sources() inspects remote workspace references discovered during
	// Rules(), whereas Elastic and OpenSearch source stats are independent of
	// rule inventory and can run concurrently.
	parallelSources := !candidateMode && c.Name() != "sentinel"
	if parallelSources {
		sourcesLoaded = true
		invWG.Add(1)
		go func() {
			defer invWG.Done()
			all, sourcesErr = c.Sources(ctx)
		}()
	}
	if candidateMode {
		// Candidate mode: evaluate rules from files or directories against the
		// live environment instead of the installed inventory.
		parser, ok := c.(backendpkg.CandidateParser)
		if !ok {
			invWG.Wait()
			return scanResult{}, fmt.Errorf("candidate-rule parsing is unavailable for backend %q", c.Name())
		}
		rules, ruleLocations, rulesErr = loadCandidateRules(ctx, parser, o.effectiveRulePaths())
	} else {
		rules, rulesErr = c.Rules(ctx)
	}
	invWG.Wait()
	if rulesErr != nil {
		return scanResult{}, rulesErr
	}
	if err := backendpkg.ValidateRuleIDs(rules); err != nil {
		return scanResult{}, fmt.Errorf("invalid rule inventory: %w", err)
	}
	if candidateMode {
		// A single file can reference only part of the inventory. Replace the
		// parser's per-file state with this scan's complete, validated batch.
		if planner, ok := c.(interface{ PrepareCandidateInventory([]backendpkg.Rule) }); ok {
			planner.PrepareCandidateInventory(rules)
		}
	}
	search, isSearch := c.(searchCatalog)
	if candidateMode && isSearch {
		all, sourcesErr = search.SourceCatalog(ctx)
	} else if !sourcesLoaded {
		all, sourcesErr = c.Sources(ctx)
	}
	if sourcesErr != nil {
		return scanResult{}, sourcesErr
	}
	resolver, ok := c.(backendpkg.Resolver)
	if !ok {
		return scanResult{}, fmt.Errorf("backend %q does not provide native input resolution", c.Name())
	}
	resolutions, err := resolver.ResolveInputs(ctx, rules)
	if err != nil {
		return scanResult{}, fmt.Errorf("resolving rule inputs: %w", err)
	}
	// BuildResolved retains the catalog slice. Attach measurements in place
	// so every verdict sees the full inventory without rebuilding the graph.
	g := graph.BuildResolved(rules, all, resolutions)
	var freshnessEvidence map[string]backendpkg.FreshnessEvidence
	var freshnessAssessment report.RuntimeAssessment
	if isSearch {
		freshnessAssessment, err = assessSearchClocks(ctx, search, g, candidateMode)
	} else {
		freshnessEvidence, freshnessAssessment, err = collectFreshnessEvidence(ctx, c, rules, g, all, o.maxStale, config.policy)
	}
	if err != nil {
		return scanResult{}, fmt.Errorf("reading source-freshness evidence: %w", err)
	}
	// Search clocks are already attached in place. Avoid walking the entire
	// catalog again for a candidate that only reads one source.
	if len(freshnessEvidence) > 0 {
		for i := range all {
			if evidence, found := freshnessEvidence[all[i].Name]; found {
				all[i].Freshness = evidence
				if evidence.Status == backendpkg.EvidenceAssessed && !evidence.LastEvent.IsZero() {
					all[i].LastEvent = evidence.LastEvent
				}
			}
		}
	}
	// Filters scope what the report lists and which sources get stateful
	// assessments; verdicts always see the full inventory, so scoping can
	// never manufacture a dead detection (report.BuildOptions.Scope).
	filtersSet := len(o.include) > 0 || len(o.exclude) > 0
	scoped := all
	var scope map[string]bool
	if filtersSet {
		scoped = graph.FilterSources(all, o.include, o.exclude)
	} else if c.Name() == "sentinel" || candidateMode && isSearch {
		scoped = enabledConcreteSources(rules, g, all)
	}
	if filtersSet || c.Name() == "sentinel" || candidateMode && isSearch {
		scope = make(map[string]bool, len(scoped))
		for _, source := range scoped {
			scope[source.Name] = true
		}
	}
	check := config.check
	stateAssess, store, err := o.stateAssessments(ctx, c, scoped, check, targetID)
	if err != nil {
		return scanResult{}, err
	}
	lagEvidence, lagAssessment, err := collectIngestLagEvidence(ctx, c, rules, g, all)
	if err != nil {
		return scanResult{}, fmt.Errorf("reading ingest-lag evidence: %w", err)
	}
	for i := range all {
		if evidence, found := lagEvidence[all[i].Name]; found {
			all[i].IngestLag = evidence
		}
	}
	predicateFreshnessEvidence, predicateFreshnessAssessment, err := collectPredicateFreshnessEvidence(ctx, c, rules, g, all, o.maxStale, config.policy)
	if err != nil {
		return scanResult{}, fmt.Errorf("reading predicate-qualified freshness evidence: %w", err)
	}
	fieldEvidence, fieldAssessment, err := collectRequiredFieldEvidence(ctx, c, rules, g, all)
	if err != nil {
		return scanResult{}, fmt.Errorf("reading required-field evidence: %w", err)
	}
	provenanceEvidence, lineageEvidence, summaryRunEvidence, err := collectReadOnlyEnrichment(ctx, c, rules, candidateMode)
	if err != nil {
		return scanResult{}, fmt.Errorf("reading backend enrichment evidence: %w", err)
	}
	suppressUnused := candidateMode
	var producerEvidence []backendpkg.ProducerEvidence
	if !suppressUnused {
		producerEvidence, err = collectProducers(ctx, c, producerExpectations, rules)
		if err != nil {
			return scanResult{}, err
		}
	}
	unusedTelemetryUnavailableDetail := ""
	if c.Name() == "sentinel" && !suppressUnused {
		// The v1 unused-telemetry result requires a source document inventory.
		// Sentinel exposes bounded freshness queries, not a cheap table total,
		// so absence of a consumer is not enough to claim stored unused data.
		unusedTelemetryUnavailableDetail = sentinelUnusedTelemetryUnavailableDetail
	}
	r := report.BuildWithOptions(c.Name(), g, report.BuildOptions{
		Check:                            check,
		Volume:                           stateAssess.volume,
		Schema:                           stateAssess.schema,
		Scope:                            scope,
		FieldEvidence:                    fieldEvidence,
		PredicateFreshnessEvidence:       predicateFreshnessEvidence,
		ProvenanceEvidence:               provenanceEvidence,
		LineageEvidence:                  lineageEvidence,
		SummaryRuleRunEvidence:           summaryRunEvidence,
		ProducerEvidence:                 producerEvidence,
		Assessments:                      runtimeAssessments(o, g, scoped, stateAssess.schema, fieldAssessment, lagAssessment, freshnessAssessment, predicateFreshnessAssessment),
		SkipUnused:                       suppressUnused,
		UnusedTelemetryUnavailableDetail: unusedTelemetryUnavailableDetail,
		ProducerVersion:                  Version,
		BackendObservedVersion:           observedVersion,
		ScanScope: report.ScanScope{
			Mode: func() string {
				if candidateMode {
					return "candidate"
				}
				return "installed"
			}(),
			Include: append([]string(nil), o.include...), Exclude: append([]string(nil), o.exclude...),
			SchemaTracking: o.schemaTrack, Stateful: o.stateFile != "", ConfigurationID: config.id,
			CandidateRuleIDs: func() []string {
				if !candidateMode {
					return nil
				}
				ids := make([]string, 0, len(rules))
				for _, rule := range rules {
					ids = append(ids, rule.ID)
				}
				return ids
			}(),
		},
		Policy: config.policy, Store: store, TargetID: targetID, Instance: instance,
		SourceURL: o.navigationFor(c).sourceURL, RuleURL: o.navigationFor(c).ruleURL,
	})
	return scanResult{
		report: r, store: store, path: o.stateFile,
		findingsOnlyState: candidateMode && store != nil,
		ruleLocations:     ruleLocations,
	}, nil
}
