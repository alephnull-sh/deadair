package report

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/state"
)

// ScanScope records the configured assessment boundary, not the concrete
// sources discovered during a scan. This lets diff reject reports produced
// with different filters while still reporting sources that appeared or
// disappeared inside the same scope.
type ScanScope struct {
	Mode             string   `json:"mode"` // installed | candidate
	Include          []string `json:"include,omitempty"`
	Exclude          []string `json:"exclude,omitempty"`
	SchemaTracking   bool     `json:"schema_tracking,omitempty"`
	Stateful         bool     `json:"stateful,omitempty"`
	ConfigurationID  string   `json:"configuration_id,omitempty"`
	CandidateRuleIDs []string `json:"candidate_rule_ids,omitempty"`
}

func (s ScanScope) includesCandidateRule(ruleID string) bool {
	return ruleID != "" && (len(s.CandidateRuleIDs) == 0 || slices.Contains(s.CandidateRuleIDs, ruleID))
}

// Finding is the stable, reason-level representation used for lifecycle,
// policy, and safe diffs. The older finding arrays remain in reports for
// compatibility and terminal rendering.
type Finding struct {
	ID                   string                   `json:"id"`
	Class                string                   `json:"class"`
	Reason               string                   `json:"reason,omitempty"`
	RuleID               string                   `json:"rule_id,omitempty"`
	BackendObjectID      string                   `json:"backend_object_id,omitempty"`
	RuleName             string                   `json:"rule_name,omitempty"`
	Severity             string                   `json:"severity,omitempty"`
	Source               string                   `json:"source,omitempty"`
	Dependency           string                   `json:"dependency,omitempty"`
	FirstSeen            time.Time                `json:"first_seen"`
	LastSeen             time.Time                `json:"last_seen"`
	Occurrences          int                      `json:"occurrences"`
	RecoveredAt          *time.Time               `json:"recovered_at,omitempty"`
	Accepted             *FindingAcceptance       `json:"accepted,omitempty"`
	Gates                bool                     `json:"gates"`
	Suppressed           bool                     `json:"suppressed,omitempty"`
	IngestLagBaseline    *state.IngestLagBaseline `json:"ingest_lag_baseline,omitempty"`
	PredicateFingerprint string                   `json:"predicate_fingerprint,omitempty"`
}

type FindingAcceptance struct {
	Status    string    `json:"status"` // active | expired
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

func stableFindingID(targetID, instance, backendName, class, ruleID, reason, source, dependency string) string {
	parts := []string{targetID, instance, backendName, class, ruleID, reason, source, dependency}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "finding-" + hex.EncodeToString(sum[:])[:20]
}

func (r *Report) buildFindings(store *state.Store, policy *Policy, predicates map[string]rulePredicate) {
	findings := make([]Finding, 0, len(r.DeadDetections)+len(r.ImpairedDetections)+len(r.Sources)+len(r.UnusedTelemetry)+len(r.PartialInputCoverage))
	var lagBaselines map[ruleSource]*state.IngestLagBaseline
	findings = append(findings, r.monitoringFindings()...)
	for _, dead := range r.DeadDetections {
		ruleID := logicalDetectionRuleID(dead.ID, dead.RuleID)
		var fingerprint string
		if predicate := predicates[ruleID]; dead.Reason == ReasonStarved && len(dead.Sources) == 1 &&
			predicate.source == dead.Sources[0] {
			fingerprint = predicate.fingerprint
		}
		findings = append(findings, Finding{
			ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingDead, ruleID, dead.Reason, "", ""),
			Class: FindingDead, Reason: dead.Reason, RuleID: ruleID,
			BackendObjectID: dead.BackendObjectID, RuleName: dead.Name, Severity: dead.Severity,
			PredicateFingerprint: fingerprint,
		})
	}
	for _, impaired := range r.ImpairedDetections {
		ruleID := logicalDetectionRuleID(impaired.ID, impaired.RuleID)
		for _, reason := range impaired.Reasons {
			switch reason {
			case ReasonMissingFields:
				findings = append(findings, r.missingFieldFindings(impaired)...)
			case ReasonLagBlindWindow:
				if lagBaselines == nil {
					lagBaselines = r.ingestLagBaselines()
				}
				for _, source := range impaired.LagSources {
					findings = append(findings, Finding{
						ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingImpaired, ruleID, reason, source, ""),
						Class: FindingImpaired, Reason: reason, RuleID: ruleID,
						BackendObjectID: impaired.BackendObjectID, RuleName: impaired.Name,
						Severity: impaired.Severity, Source: source,
						IngestLagBaseline: lagBaselines[ruleSource{ruleID, source}],
					})
				}
			case ReasonSourcePlanIncompatible:
				if len(impaired.IncompatibleSources) == 0 {
					findings = append(findings, Finding{
						ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingImpaired, ruleID, reason, "", ""),
						Class: FindingImpaired, Reason: reason, RuleID: ruleID,
						BackendObjectID: impaired.BackendObjectID, RuleName: impaired.Name, Severity: impaired.Severity,
					})
					break
				}
				for _, source := range impaired.IncompatibleSources {
					findings = append(findings, Finding{
						ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingImpaired, ruleID, reason, source, ""),
						Class: FindingImpaired, Reason: reason, RuleID: ruleID,
						BackendObjectID: impaired.BackendObjectID, RuleName: impaired.Name,
						Severity: impaired.Severity, Source: source,
					})
				}
			default:
				findings = append(findings, Finding{
					ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingImpaired, ruleID, reason, "", ""),
					Class: FindingImpaired, Reason: reason, RuleID: ruleID,
					BackendObjectID: impaired.BackendObjectID, RuleName: impaired.Name, Severity: impaired.Severity,
				})
			}
		}
	}
	for _, source := range r.Sources {
		if source.Status == "stale" || source.Status == "empty" {
			findings = append(findings, Finding{
				ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingSourceDegraded, "", source.Status, source.Name, ""),
				Class: FindingSourceDegraded, Reason: source.Status, Source: source.Name,
			})
		}
		if source.Volume != nil && source.Volume.Status == state.VolumeLow {
			findings = append(findings, Finding{
				ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingVolumeLow, "", state.VolumeLow, source.Name, ""),
				Class: FindingVolumeLow, Reason: state.VolumeLow, Source: source.Name,
			})
		}
		if source.Schema != nil && source.Schema.Status == state.SchemaDrift {
			findings = append(findings, Finding{
				ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingSchemaDrift, "", state.SchemaDrift, source.Name, ""),
				Class: FindingSchemaDrift, Reason: state.SchemaDrift, Source: source.Name,
			})
		}
	}
	for _, unused := range r.UnusedTelemetry {
		findings = append(findings, Finding{
			ID:    stableFindingID(r.TargetID, r.Instance, r.Backend, FindingUnused, "", "unused", unused.Name, ""),
			Class: FindingUnused, Reason: "unused", Source: unused.Name,
		})
	}
	for _, partial := range r.PartialInputCoverage {
		dependency := partial.Expression
		if dependency == "" {
			dependency = partial.Selector
		}
		findings = append(findings, Finding{
			ID: stableFindingID(r.TargetID, r.Instance, r.Backend, FindingPartialInput,
				partial.RuleID, ReasonSelectorEmpty, "", dependency),
			Class: FindingPartialInput, Reason: ReasonSelectorEmpty, RuleID: partial.RuleID,
			BackendObjectID: partial.BackendObjectID, RuleName: partial.RuleName,
			Severity: partial.Severity, Dependency: dependency,
		})
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	r.applyFindingLifecycle(findings, store)
	if policy != nil {
		summary := policy.apply(r.Findings, r.Scope)
		r.Policy = &summary
	} else {
		for i := range r.Findings {
			r.Findings[i].Gates = r.FindingGates(r.Findings[i])
		}
	}
	r.Summary.GatedFindings = 0
	for _, finding := range r.Findings {
		if finding.Gates {
			r.Summary.GatedFindings++
		}
	}
}

// Assessment outcomes shared across CLI, GitHub summaries, and Action outputs.
const (
	OutcomePassed     = "passed"
	OutcomeBlocked    = "blocked"
	OutcomeIncomplete = "incomplete"
)

// Outcome maps the report's exit status to the canonical CI assessment outcome.
func (r *Report) Outcome() string {
	if r == nil {
		return OutcomeIncomplete
	}
	switch r.ExitCode() {
	case ExitHealthy:
		return OutcomePassed
	case ExitFindings:
		return OutcomeBlocked
	default:
		return OutcomeIncomplete
	}
}

// FindingGates is the authoritative rule for whether finding gates this report.
// When a custom policy was applied it trusts the policy decision; otherwise it
// applies deadair's default gate classes for the scan mode. Historical reports
// written before v1.1.0 left finding.Gates unset on default installed scans, so
// normalizing here keeps summaries, SARIF, HTML, and diffs consistent.
func (r *Report) FindingGates(finding Finding) bool {
	if r == nil || finding.RecoveredAt != nil || finding.Suppressed ||
		(finding.Accepted != nil && finding.Accepted.Status == "active") {
		return false
	}
	if r.Scope.Mode == "candidate" {
		if !r.Scope.includesCandidateRule(finding.RuleID) {
			return false
		}
		if r.Policy != nil {
			return finding.Gates
		}
		return finding.Gates || finding.Class == FindingDead || finding.Class == FindingImpaired
	}
	if r.Policy != nil {
		return finding.Gates
	}
	return finding.Gates || defaultInstalledFindingGates(finding.Class)
}

func defaultInstalledFindingGates(class string) bool {
	switch class {
	case FindingDead, FindingImpaired, FindingSourceDegraded, FindingVolumeLow, FindingSchemaDrift:
		return true
	default:
		return false
	}
}

// EffectiveGatedFindings counts active findings that gate this report,
// normalizing historical reports that left finding.Gates unset.
func (r *Report) EffectiveGatedFindings() int {
	if r == nil {
		return 0
	}
	if len(r.Findings) == 0 {
		return r.Summary.GatedFindings
	}
	count := 0
	for _, finding := range r.Findings {
		if r.FindingGates(finding) {
			count++
		}
	}
	return count
}

func (r *Report) missingFieldFindings(impaired ImpairedDetection) []Finding {
	ruleID := logicalDetectionRuleID(impaired.ID, impaired.RuleID)
	wanted := make(map[string]bool, len(impaired.MissingFields))
	for _, field := range impaired.MissingFields {
		wanted[field] = true
	}
	seen := make(map[string]bool)
	var findings []Finding
	for _, assessment := range r.RequiredFieldEvidence {
		if assessment.RuleID != ruleID {
			continue
		}
		for _, source := range assessment.Sources {
			if source.Status != backend.EvidenceAssessed {
				continue
			}
			for _, field := range source.Missing {
				if !wanted[field] {
					continue
				}
				key := source.Source + "\x00" + field
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, Finding{
					ID: stableFindingID(r.TargetID, r.Instance, r.Backend, FindingImpaired,
						ruleID, ReasonMissingFields, source.Source, field),
					Class: FindingImpaired, Reason: ReasonMissingFields, RuleID: ruleID,
					BackendObjectID: impaired.BackendObjectID, RuleName: impaired.Name,
					Severity: impaired.Severity, Source: source.Source, Dependency: field,
				})
			}
		}
	}
	return findings
}

func (r *Report) applyFindingLifecycle(findings []Finding, store *state.Store) {
	now := r.GeneratedAt.UTC()
	if store == nil {
		for i := range findings {
			findings[i].FirstSeen = now
			findings[i].LastSeen = now
			findings[i].Occurrences = 1
		}
		r.Findings = findings
		return
	}
	if store.Findings == nil {
		store.Findings = map[string]state.FindingState{}
	}
	scopeID := findingLifecycleScopeID(r.Scope)
	current := make(map[string]bool, len(findings))
	for i := range findings {
		finding := &findings[i]
		current[finding.ID] = true
		stateKey := scopeID + "/" + finding.ID
		previous := store.Findings[stateKey]
		if previous.FirstSeen.IsZero() {
			previous.FirstSeen = now
		}
		previous.LastSeen = now
		previous.Occurrences++
		previous.Active = true
		copyFindingToState(finding, &previous, r, scopeID)
		finding.FirstSeen = previous.FirstSeen
		finding.LastSeen = previous.LastSeen
		finding.Occurrences = previous.Occurrences
		store.Findings[stateKey] = previous
	}
	recovery := findingRecovery{report: r}
	for stateKey, previous := range store.Findings {
		if previous.ScopeID != scopeID || current[previous.FindingID] || !previous.Active ||
			previous.TargetID != r.TargetID || previous.Instance != r.Instance || previous.Backend != r.Backend {
			continue
		}
		previousFinding := findingFromState(previous.FindingID, previous)
		if !recovery.confirmed(previousFinding) {
			continue
		}
		recoveredAt := now
		recovered := previousFinding
		recovered.RecoveredAt = &recoveredAt
		r.RecoveredFindings = append(r.RecoveredFindings, recovered)
		previous.Active = false
		store.Findings[stateKey] = previous
	}
	sort.Slice(r.RecoveredFindings, func(i, j int) bool { return r.RecoveredFindings[i].ID < r.RecoveredFindings[j].ID })
	r.Findings = findings
}

func copyFindingToState(f *Finding, out *state.FindingState, r *Report, scopeID string) {
	out.FindingID, out.ScopeID = f.ID, scopeID
	out.Class, out.Reason = f.Class, f.Reason
	out.RuleID, out.BackendObjectID = f.RuleID, f.BackendObjectID
	out.RuleName, out.Severity = f.RuleName, f.Severity
	out.Source, out.Dependency = f.Source, f.Dependency
	out.IngestLagBaseline = f.IngestLagBaseline
	out.PredicateFingerprint = f.PredicateFingerprint
	out.TargetID, out.Instance, out.Backend = r.TargetID, r.Instance, r.Backend
}

func findingLifecycleScopeID(scope ScanScope) string {
	include := append([]string(nil), scope.Include...)
	exclude := append([]string(nil), scope.Exclude...)
	candidates := append([]string(nil), scope.CandidateRuleIDs...)
	sort.Strings(include)
	sort.Strings(exclude)
	sort.Strings(candidates)
	parts := []string{scope.Mode, scope.ConfigurationID}
	if scope.SchemaTracking {
		parts = append(parts, "schema=1")
	} else {
		parts = append(parts, "schema=0")
	}
	if scope.Stateful {
		parts = append(parts, "stateful=1")
	} else {
		parts = append(parts, "stateful=0")
	}
	for _, value := range include {
		parts = append(parts, "include="+value)
	}
	for _, value := range exclude {
		parts = append(parts, "exclude="+value)
	}
	for _, value := range candidates {
		parts = append(parts, "candidate="+value)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "scope-" + hex.EncodeToString(sum[:])[:20]
}

// findingRecovery indexes current evidence only when a recovery needs it.
type findingRecovery struct {
	report                   *Report
	previousReport           *Report
	predicates               map[string]*RuleSourceFreshness
	previousPredicates       map[string]*RuleSourceFreshness
	predicateSourceFreshness map[string]time.Time
	impacts                  map[string]*SourceImpact
	ruleFreshness            map[string]time.Time
	lagBySource              map[string]lagRecovery
	lagResolvedAt            map[ruleSource]time.Time
}

type ruleSource struct {
	ruleID string
	source string
}

type lagRecovery struct {
	measurement *IngestLagHealth
	rules       map[string]time.Time
}

// confirmed requires class-specific evidence for the affected entity in the
// current report. A finding can disappear when its inputs become unassessed.
func (recovery *findingRecovery) confirmed(previous Finding) bool {
	current := recovery.report
	switch previous.Class {
	case FindingProducerStale, FindingSummaryPipeline:
		return monitoringRecoveryConfirmed(current, previous)
	case FindingDead:
		if !assessmentSupportsRecovery(current, AssessmentSourceResolution) || ruleInputUncertain(current, previous.RuleID) {
			return false
		}
		switch previous.Reason {
		case ReasonDisconnected:
			return ruleHasAuthoritativeResolved(current, previous.RuleID)
		case ReasonStarved:
			return recovery.starvedConfirmed(previous)
		case ReasonSourcePlanIncompatible:
			return ruleHasAuthoritativeResolved(current, previous.RuleID)
		default:
			return false
		}
	case FindingImpaired:
		if previous.Reason == ReasonLagBlindWindow {
			return recovery.ingestLagConfirmed(previous)
		}
		if ruleInputUncertain(current, previous.RuleID) {
			return false
		}
		switch previous.Reason {
		case ReasonMissingFields:
			return requiredFieldRecoveryConfirmed(current, previous)
		case ReasonSourcePlanIncompatible:
			return incompatibleSourceRecoveryConfirmed(current, previous)
		default:
			return false
		}
	case FindingSourceDegraded:
		return sourceHealthStatus(current, previous.Source) == "ok"
	case FindingVolumeLow:
		for i := range current.Sources {
			source := &current.Sources[i]
			if source.Name == previous.Source && source.Volume != nil {
				return source.Volume.Status == state.VolumeOK
			}
		}
		return false
	case FindingSchemaDrift:
		if !assessmentSupportsRecovery(current, AssessmentSchemaDrift) {
			return false
		}
		for i := range current.Sources {
			source := &current.Sources[i]
			if source.Name == previous.Source && source.Schema != nil {
				return source.Schema.Status == state.SchemaOK
			}
		}
		return false
	case FindingUnused:
		if current.Summary.UnusedTelemetryAssessment != UnusedAssessmentComplete &&
			current.Summary.UnusedTelemetryAssessment != UnusedAssessmentLegacy {
			return false
		}
		for _, source := range current.Sources {
			if source.Name == previous.Source {
				return source.Consumers > 0
			}
		}
		return false
	case FindingPartialInput:
		if !assessmentSupportsRecovery(current, AssessmentSourceResolution) || ruleInputUncertain(current, previous.RuleID) {
			return false
		}
		for _, resolution := range current.InputResolutions {
			if resolution.Diagnostic && logicalInputResolutionRuleID(resolution) == previous.RuleID &&
				resolution.Expression == previous.Dependency {
				return resolution.Status == backend.ResolutionResolved
			}
		}
		return false
	default:
		return false
	}
}

// assessmentSupportsRecovery requires an explicit successful assessment.
// Missing, disabled, incomplete, or unavailable evidence is not proof of
// recovery.
func assessmentSupportsRecovery(r *Report, name string) bool {
	found := false
	for _, assessment := range r.Assessments {
		if assessment.Name != name {
			continue
		}
		found = true
		if assessment.Status != backend.EvidenceAssessed {
			return false
		}
	}
	return found
}

func ruleInputUncertain(r *Report, ruleID string) bool {
	for _, rule := range r.UnmappedRules {
		if logicalDetectionRuleID(rule.ID, rule.RuleID) == ruleID {
			return true
		}
	}
	for _, rule := range r.RemoteRules {
		if logicalDetectionRuleID(rule.ID, rule.RuleID) == ruleID {
			return true
		}
	}
	return false
}

func ruleHasAuthoritativeResolved(r *Report, ruleID string) bool {
	for _, resolution := range r.InputResolutions {
		if logicalInputResolutionRuleID(resolution) == ruleID && !resolution.Diagnostic && resolution.Status == backend.ResolutionResolved &&
			len(resolution.ResolvedSources) > 0 {
			return true
		}
	}
	return false
}

func (recovery *findingRecovery) starvedConfirmed(previous Finding) bool {
	if previous.LastSeen.IsZero() {
		return false
	}
	if recovery.ruleFreshness == nil {
		recovery.ruleFreshness = make(map[string]time.Time)
		recovery.predicates = recovery.report.indexRulePredicates()
		if recovery.previousReport != nil {
			recovery.previousPredicates = recovery.previousReport.indexRulePredicates()
		}
		recovery.predicateSourceFreshness = make(map[string]time.Time, len(recovery.predicates))
		for source := range recovery.report.recoverySourceImpacts {
			eventTime := recovery.freshClockObservation(source, backend.FreshnessEventTime)
			ingestionTime := recovery.freshClockObservation(source, backend.FreshnessIngestionTime)
			fallbackTime := recovery.freshClockObservation(source, backend.FreshnessIngestionFallback)
			if eventTime.IsZero() && ingestionTime.IsZero() && fallbackTime.IsZero() {
				continue
			}
			for _, consumer := range source.Detections {
				if !consumerCanRecover(consumer) {
					continue
				}
				var observed time.Time
				switch consumer.Clock() {
				case backend.FreshnessEventTime:
					observed = eventTime
				case backend.FreshnessIngestionTime:
					observed = ingestionTime
				case backend.FreshnessIngestionFallback:
					observed = fallbackTime
				}
				if observed.After(recovery.ruleFreshness[consumer.RuleID]) {
					recovery.ruleFreshness[consumer.RuleID] = observed
				}
				predicate := recovery.predicates[consumer.RuleID]
				if predicate != nil && predicate.Source == source.Source && predicateFreshnessClock(predicate.Method) == consumer.Clock() &&
					observed.After(recovery.predicateSourceFreshness[consumer.RuleID]) {
					recovery.predicateSourceFreshness[consumer.RuleID] = observed
				}
			}
		}
	}
	predicate, isFiltered := recovery.predicates[previous.RuleID]
	if previous.PredicateFingerprint == "" {
		// Legacy reports can identify a filtered rule without identifying the
		// slice. Either report's filtered evidence precludes table-only proof.
		_, wasFiltered := recovery.previousPredicates[previous.RuleID]
		return !isFiltered && !wasFiltered && recovery.ruleFreshness[previous.RuleID].After(previous.LastSeen)
	}
	return predicate != nil && predicate.PredicateFingerprint == previous.PredicateFingerprint &&
		(previous.BackendObjectID == "" || predicate.BackendObjectID == "" || predicate.BackendObjectID == previous.BackendObjectID) &&
		recovery.predicateSourceFreshness[previous.RuleID].After(previous.LastSeen) &&
		predicate.Status == backend.EvidenceAssessed && predicate.FreshnessStatus == "ok" && !predicate.ExpectedDowntime &&
		predicate.ObservedAt.After(previous.LastSeen) && !predicate.ObservedAt.After(recovery.report.GeneratedAt) &&
		predicate.LastEvent != nil && predicate.LastEvent.After(previous.LastSeen) &&
		!predicate.LastEvent.After(recovery.report.GeneratedAt) &&
		!predicate.LastEvent.After(predicate.ObservedAt.Add(backend.FreshnessClockSkew))
}

// A nil value records a known filtered input without one unambiguous sample.
func (r *Report) indexRulePredicates() map[string]*RuleSourceFreshness {
	out := make(map[string]*RuleSourceFreshness, len(r.RuleSourceFreshness))
	for i := range r.RuleSourceFreshness {
		item := &r.RuleSourceFreshness[i]
		if _, found := out[item.RuleID]; found {
			out[item.RuleID] = nil
		} else {
			out[item.RuleID] = item
		}
	}
	for _, impact := range r.SourceImpacts {
		for _, consumer := range impact.Detections {
			if _, sampled := out[consumer.RuleID]; consumer.FilteredInput && !sampled {
				out[consumer.RuleID] = nil
			}
		}
	}
	for _, input := range r.ScopedRuleInputs {
		for _, consumer := range input.Consumers {
			if _, sampled := out[consumer.RuleID]; consumer.FilteredInput && !sampled {
				out[consumer.RuleID] = nil
			}
		}
	}
	return out
}

const (
	predicateEventTimeMethod     = "bounded-predicate-max-event-time"
	predicateIngestionTimeMethod = "bounded-predicate-max-ingestion-time"
)

func predicateFreshnessMethod(clock backend.FreshnessBasis) string {
	switch clock {
	case backend.FreshnessEventTime:
		return predicateEventTimeMethod
	case backend.FreshnessIngestionTime:
		return predicateIngestionTimeMethod
	default:
		return ""
	}
}

func predicateFreshnessClock(method string) backend.FreshnessBasis {
	switch method {
	case predicateEventTimeMethod:
		return backend.FreshnessEventTime
	case predicateIngestionTimeMethod:
		return backend.FreshnessIngestionTime
	default:
		return backend.FreshnessUnsupported
	}
}

func incompatibleSourceRecoveryConfirmed(r *Report, previous Finding) bool {
	if !assessmentSupportsRecovery(r, AssessmentSourceResolution) || ruleInputUncertain(r, previous.RuleID) {
		return false
	}
	for _, resolution := range r.InputResolutions {
		if resolution.Diagnostic || logicalInputResolutionRuleID(resolution) != previous.RuleID ||
			resolution.Status != backend.ResolutionResolved {
			continue
		}
		for _, source := range resolution.ResolvedSources {
			if source == previous.Source {
				return true
			}
		}
	}
	return false
}

func requiredFieldRecoveryConfirmed(r *Report, previous Finding) bool {
	if !assessmentSupportsRecovery(r, AssessmentRequiredFields) {
		return false
	}
	foundRule := false
	foundSource := previous.Source == ""
	for _, assessment := range r.RequiredFieldEvidence {
		if assessment.RuleID != previous.RuleID {
			continue
		}
		foundRule = true
		if len(assessment.Sources) == 0 {
			return false
		}
		for _, source := range assessment.Sources {
			if previous.Source != "" && source.Source != previous.Source {
				continue
			}
			foundSource = true
			if source.Status != backend.EvidenceAssessed || recoverySliceContains(source.Missing, previous.Dependency) {
				return false
			}
		}
	}
	return foundRule && foundSource
}

func (recovery *findingRecovery) ingestLagConfirmed(previous Finding) bool {
	baseline := previous.IngestLagBaseline
	if previous.RuleID == "" || previous.Source == "" || previous.LastSeen.IsZero() ||
		baseline == nil || baseline.SampleCount <= 0 || baseline.WindowSeconds <= 0 ||
		!nonnegativeFinite(baseline.WindowSeconds) || baseline.MarginSeconds == nil || !nonnegativeFinite(*baseline.MarginSeconds) {
		return false
	}
	if recovery.impacts == nil {
		recovery.indexLagEvidence()
	}
	proof, found := recovery.lagBySource[previous.Source]
	if !found {
		proof = recovery.sourceLagRecovery(recovery.impacts[previous.Source])
		recovery.lagBySource[previous.Source] = proof
	}
	lag := proof.measurement
	// Twenty pairs are enough to distinguish a nearest-rank p95 from the
	// maximum. For smaller baselines, require at least the old sample size.
	return lag != nil && lag.WindowSeconds == baseline.WindowSeconds &&
		lag.SampleCount >= min(20, baseline.SampleCount) && lag.P95Seconds <= *baseline.MarginSeconds &&
		proof.rules[previous.RuleID].After(previous.LastSeen)
}

func (recovery *findingRecovery) indexLagEvidence() {
	r := recovery.report
	recovery.impacts = make(map[string]*SourceImpact, len(r.SourceImpacts)+len(r.ScopedRuleInputs))
	recovery.lagBySource = make(map[string]lagRecovery)
	recovery.lagResolvedAt = make(map[ruleSource]time.Time)
	// An incomplete aggregate can cover unrelated rules and sources. The
	// positive proof below is specific to the finding's rule and source.
	for _, assessment := range r.Assessments {
		if (assessment.Name == AssessmentSourceResolution || assessment.Name == AssessmentIngestLag) &&
			assessment.Status != backend.EvidenceAssessed && assessment.Status != backend.EvidenceIncomplete {
			return
		}
	}
	for source := range r.recoverySourceImpacts {
		if _, duplicate := recovery.impacts[source.Source]; duplicate {
			recovery.impacts[source.Source] = nil
		} else {
			recovery.impacts[source.Source] = source
		}
	}
	uncertain := make(map[string]bool, len(r.UnmappedRules)+len(r.RemoteRules))
	for _, rules := range [][]RuleRef{r.UnmappedRules, r.RemoteRules} {
		for _, rule := range rules {
			uncertain[logicalDetectionRuleID(rule.ID, rule.RuleID)] = true
		}
	}
	for _, resolution := range r.InputResolutions {
		switch resolution.Status {
		case backend.ResolutionResolved, backend.ResolutionEmpty, backend.ResolutionIncompatible:
		default:
			uncertain[logicalInputResolutionRuleID(resolution)] = true
		}
	}
	for _, resolution := range r.InputResolutions {
		ruleID := logicalInputResolutionRuleID(resolution)
		if resolution.Diagnostic || resolution.Status != backend.ResolutionResolved || uncertain[ruleID] ||
			resolution.ObservedAt.IsZero() || resolution.ObservedAt.After(r.GeneratedAt) {
			continue
		}
		for _, source := range resolution.ResolvedSources {
			key := ruleSource{ruleID, source}
			if resolution.ObservedAt.After(recovery.lagResolvedAt[key]) {
				recovery.lagResolvedAt[key] = resolution.ObservedAt
			}
		}
	}
}

func (recovery *findingRecovery) sourceLagRecovery(source *SourceImpact) lagRecovery {
	if source == nil || !validLagMeasurement(source.IngestLag, recovery.report.GeneratedAt) {
		return lagRecovery{}
	}
	lag := source.IngestLag
	observedAt := recovery.freshClockObservation(source, backend.FreshnessEventTime)
	if observedAt.IsZero() {
		return lagRecovery{}
	}
	// All observations supporting a recovery must postdate the finding.
	if lag.ObservedAt.Before(observedAt) {
		observedAt = *lag.ObservedAt
	}
	proof := lagRecovery{measurement: lag, rules: make(map[string]time.Time)}
	for _, consumer := range source.Detections {
		var provedAt time.Time
		resolvedAt := recovery.lagResolvedAt[ruleSource{consumer.RuleID, source.Source}]
		if margin, ok := lagConsumerMargin(consumer); ok && lag.P95Seconds <= margin && !resolvedAt.IsZero() {
			provedAt = resolvedAt
			if observedAt.Before(provedAt) {
				provedAt = observedAt
			}
		}
		if _, duplicate := proof.rules[consumer.RuleID]; duplicate {
			provedAt = time.Time{}
		}
		proof.rules[consumer.RuleID] = provedAt
	}
	return proof
}

func validLagMeasurement(lag *IngestLagHealth, generatedAt time.Time) bool {
	return lag != nil && lag.Status == backend.EvidenceAssessed && lag.SampleCount > 0 &&
		lag.WindowSeconds > 0 && nonnegativeFinite(lag.WindowSeconds) &&
		lag.ObservedAt != nil && !lag.ObservedAt.IsZero() && !lag.ObservedAt.After(generatedAt) &&
		nonnegativeFinite(lag.P95Seconds)
}

func nonnegativeFinite(value float64) bool {
	return value >= 0 && !math.IsInf(value, 0)
}

func lagConsumerMargin(consumer SourceConsumer) (float64, bool) {
	if !consumerCanRecover(consumer) || consumer.Clock() != backend.FreshnessEventTime || consumer.IngestLagMarginSeconds == nil {
		return 0, false
	}
	margin := *consumer.IngestLagMarginSeconds
	return margin, nonnegativeFinite(margin)
}

func consumerCanRecover(consumer SourceConsumer) bool {
	return consumer.RuleID != "" && (consumer.Status == "consumes_source" || consumer.Status == "impaired")
}

func (recovery *findingRecovery) freshClockObservation(source *SourceImpact, basis backend.FreshnessBasis) time.Time {
	var latest time.Time
	for _, observation := range source.Freshness {
		if observation.Clock() != basis || observation.Status != backend.EvidenceAssessed || observation.FreshnessStatus != "ok" ||
			observation.ExpectedDowntime || observation.LastEvent == nil || observation.LastEvent.IsZero() ||
			observation.ObservedAt.After(recovery.report.GeneratedAt) || observation.LastEvent.After(recovery.report.GeneratedAt) ||
			observation.LastEvent.After(observation.ObservedAt.Add(backend.FreshnessClockSkew)) {
			continue
		}
		// Older reports could label inventory timestamps using the first
		// consumer's clock. Inventory alone cannot establish ingestion time.
		if basis != backend.FreshnessEventTime && observation.Method == "source-inventory" {
			continue
		}
		if observation.ObservedAt.After(latest) {
			latest = observation.ObservedAt
		}
	}
	return latest
}

func sourceHealthStatus(r *Report, name string) string {
	for _, source := range r.Sources {
		if source.Name == name {
			return source.Status
		}
	}
	return ""
}

func recoverySliceContains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func findingFromState(id string, in state.FindingState) Finding {
	return Finding{
		ID: id, Class: in.Class, Reason: in.Reason, RuleID: in.RuleID,
		BackendObjectID: in.BackendObjectID, RuleName: in.RuleName, Severity: in.Severity,
		Source: in.Source, Dependency: in.Dependency, FirstSeen: in.FirstSeen,
		LastSeen: in.LastSeen, Occurrences: in.Occurrences,
		IngestLagBaseline: in.IngestLagBaseline, PredicateFingerprint: in.PredicateFingerprint,
	}
}
