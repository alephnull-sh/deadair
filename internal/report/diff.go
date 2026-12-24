package report

import (
	"fmt"
	"slices"
	"sort"
	"time"
)

// DiffResult is what changed between two comparable scan reports.
type DiffResult struct {
	NewFindings       []Finding `json:"new_findings,omitempty"`
	RecoveredFindings []Finding `json:"recovered_findings,omitempty"`
	// These findings disappeared from the current snapshot without enough
	// evidence to close them. Their fields describe the earlier observation.
	UnverifiedRecoveries    []Finding                  `json:"unverified_recoveries,omitempty"`
	FieldPresenceChanges    []FieldPresenceChange      `json:"field_presence_changes,omitempty"`
	NewlyGatedFindings      []Finding                  `json:"newly_gated_findings,omitempty"`
	NoLongerGated           []Finding                  `json:"no_longer_gated_findings,omitempty"`
	NewlyDead               []DeadDetection            `json:"newly_dead,omitempty"`
	RecoveredDead           []RuleRef                  `json:"recovered_dead,omitempty"`
	NewlyImpaired           []ImpairedDetection        `json:"newly_impaired,omitempty"`
	RecoveredImpaired       []RuleRef                  `json:"recovered_impaired,omitempty"`
	NewlyDegraded           []SourceHealth             `json:"newly_degraded,omitempty"`
	RecoveredSources        []SourceHealth             `json:"recovered_sources,omitempty"`
	NewSources              []string                   `json:"new_sources,omitempty"`
	RemovedSources          []string                   `json:"removed_sources,omitempty"`
	NewlyUnused             []UnusedSource             `json:"newly_unused,omitempty"`
	ProducerRecoveries      []ProducerRecoveryEvidence `json:"producer_recoveries,omitempty"`
	FilteredActivityChanges []FilteredActivityChange   `json:"filtered_activity_changes,omitempty"`
	LatestOutstanding       *DiffOutstanding           `json:"latest_outstanding,omitempty"`
	RegressionFindings      int                        `json:"regression_findings"`
}

// Regressions counts reason-level findings that should fail a gate.
func (d *DiffResult) Regressions() int { return d.RegressionFindings }

// HasChanges covers findings, advisory measurements and inventory changes.
// The legacy per-class slices are projections of the same findings.
func (d *DiffResult) HasChanges() bool {
	return len(d.NewFindings)+len(d.RecoveredFindings)+len(d.UnverifiedRecoveries)+
		len(d.NewlyGatedFindings)+len(d.NoLongerGated)+len(d.FieldPresenceChanges)+
		len(d.NewSources)+len(d.RemovedSources)+len(d.FilteredActivityChanges) > 0
}

// FieldPresenceChange retains both samples. A change in field coverage
// cannot gate deployment or establish recovery of a finding.
type FieldPresenceChange struct {
	Producer string              `json:"producer"`
	Source   string              `json:"source"`
	Before   FieldPresenceHealth `json:"before"`
	After    FieldPresenceHealth `json:"after"`
}

func fieldPresenceChanges(older, newer []ProducerHealth) []FieldPresenceChange {
	type key struct{ id, source string }
	previous := make(map[key]ProducerHealth, len(older))
	for _, p := range older {
		if p.FieldPresence != nil {
			previous[key{p.ID, p.Source}] = p
		}
	}
	var changes []FieldPresenceChange
	for _, p := range newer {
		old := previous[key{p.ID, p.Source}]
		a, b := old.FieldPresence, p.FieldPresence
		if a == nil || b == nil || a.Verdict == b.Verdict || old.Observation.Clock() != p.Observation.Clock() ||
			a.Field != b.Field || a.WindowSeconds != b.WindowSeconds || a.MinEvents != b.MinEvents || a.MinPercent != b.MinPercent ||
			(a.Method != "" && b.Method != "" && a.Method != b.Method) {
			continue
		}
		changes = append(changes, FieldPresenceChange{Producer: p.ID, Source: p.Source, Before: *a, After: *b})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Producer < changes[j].Producer })
	return changes
}

// ValidateComparable rejects report pairs whose findings do not describe the
// same assessment boundary. A diff across targets or scopes is misleading,
// not an empty or healthy result.
func ValidateComparable(older, newer *Report) error {
	if older == nil || newer == nil {
		return fmt.Errorf("both reports are required")
	}
	if !older.GeneratedAt.IsZero() && !newer.GeneratedAt.IsZero() && newer.GeneratedAt.Before(older.GeneratedAt) {
		return fmt.Errorf("the second report was generated before the first; pass the older report first")
	}
	if older.SchemaVersion == "" || newer.SchemaVersion == "" || older.SchemaVersion != newer.SchemaVersion {
		return fmt.Errorf("schema versions differ or are missing (%q vs %q)", older.SchemaVersion, newer.SchemaVersion)
	}
	if older.Backend == "" || newer.Backend == "" || older.Backend != newer.Backend {
		return fmt.Errorf("backends differ or are missing (%q vs %q)", older.Backend, newer.Backend)
	}
	if older.Instance == "" || newer.Instance == "" || older.Instance != newer.Instance {
		return fmt.Errorf("instances differ or are missing (%q vs %q)", older.Instance, newer.Instance)
	}
	if older.TargetID == "" || newer.TargetID == "" || older.TargetID != newer.TargetID {
		return fmt.Errorf("target identities differ or are missing")
	}
	if older.Redacted != newer.Redacted {
		return fmt.Errorf("redaction modes differ")
	}
	if older.Redacted {
		if older.Redaction == nil || newer.Redaction == nil || older.Redaction.Algorithm == "" || older.Redaction.KeyID == "" ||
			older.Redaction.Algorithm != newer.Redaction.Algorithm || older.Redaction.KeyID != newer.Redaction.KeyID {
			return fmt.Errorf("redaction keys or algorithms differ or are missing")
		}
	}
	if err := validateFindingIDs(older); err != nil {
		return fmt.Errorf("older report: %w", err)
	}
	if err := validateFindingIDs(newer); err != nil {
		return fmt.Errorf("newer report: %w", err)
	}
	oldScope, newScope := normalizedScope(older.Scope), normalizedScope(newer.Scope)
	if oldScope.Mode == "" || newScope.Mode == "" || oldScope.ConfigurationID == "" || newScope.ConfigurationID == "" ||
		oldScope.Mode != newScope.Mode || oldScope.ConfigurationID != newScope.ConfigurationID ||
		oldScope.SchemaTracking != newScope.SchemaTracking || oldScope.Stateful != newScope.Stateful ||
		!slices.Equal(oldScope.Include, newScope.Include) || !slices.Equal(oldScope.Exclude, newScope.Exclude) ||
		!slices.Equal(oldScope.CandidateRuleIDs, newScope.CandidateRuleIDs) {
		return fmt.Errorf("scan scopes differ or are missing")
	}
	if newScope.Mode == "candidate" {
		if older.CandidateExitCode() == ExitError {
			return fmt.Errorf("older candidate report has incomplete assessment; rerun the candidate scan before comparing")
		}
		if newer.CandidateExitCode() == ExitError {
			return fmt.Errorf("newer candidate report has incomplete assessment; rerun the candidate scan before comparing")
		}
	}
	return nil
}

func normalizedScope(in ScanScope) ScanScope {
	out := in
	out.Include = append([]string(nil), in.Include...)
	out.Exclude = append([]string(nil), in.Exclude...)
	out.CandidateRuleIDs = append([]string(nil), in.CandidateRuleIDs...)
	sort.Strings(out.Include)
	sort.Strings(out.Exclude)
	sort.Strings(out.CandidateRuleIDs)
	return out
}

// Diff compares an older report with a newer report after checking that the
// pair is safe to compare.
func Diff(older, newer *Report) (*DiffResult, error) {
	if err := ValidateComparable(older, newer); err != nil {
		return nil, err
	}
	d := &DiffResult{FieldPresenceChanges: fieldPresenceChanges(older.Producers, newer.Producers)}
	oldFindings := findingsByID(older)
	newFindings := findingsByID(newer)
	for id, finding := range newFindings {
		previous, existed := oldFindings[id]
		if existed {
			if finding.Gates && !previous.Gates {
				d.NewlyGatedFindings = append(d.NewlyGatedFindings, finding)
				d.RegressionFindings++
			}
			continue
		}
		d.NewFindings = append(d.NewFindings, finding)
		if newer.NewFindingFailsGate(finding) {
			d.RegressionFindings++
		}
		appendLegacyRegression(d, newer, finding)
	}
	recovery := findingRecovery{report: newer, previousReport: older}
	for id, finding := range oldFindings {
		current, remains := newFindings[id]
		if remains {
			if finding.Gates && !current.Gates {
				d.NoLongerGated = append(d.NoLongerGated, current)
			}
			continue
		}
		previous := finding
		if previous.LastSeen.IsZero() {
			previous.LastSeen = older.GeneratedAt
		}
		if !recovery.confirmed(previous) {
			d.UnverifiedRecoveries = append(d.UnverifiedRecoveries, finding)
			continue
		}
		d.RecoveredFindings = append(d.RecoveredFindings, finding)
		appendLegacyRecovery(d, older, finding)
	}
	// A stateful scan can close a finding across a gap in visibility.
	// The intermediate report has no active finding to match. Require
	// positive evidence again, dated after that intermediate snapshot.
	if newer.Scope.Stateful && !older.GeneratedAt.IsZero() && newer.GeneratedAt.After(older.GeneratedAt) {
		closedAt := make(map[string]time.Time, len(older.RecoveredFindings))
		for _, f := range older.RecoveredFindings {
			if f.RecoveredAt != nil && !f.RecoveredAt.After(older.GeneratedAt) && f.RecoveredAt.After(closedAt[f.ID]) {
				closedAt[f.ID] = *f.RecoveredAt
			}
		}
		for _, f := range newer.RecoveredFindings {
			if f.ID == "" || f.LastSeen.IsZero() || f.LastSeen.After(older.GeneratedAt) ||
				!f.LastSeen.After(closedAt[f.ID]) ||
				f.RecoveredAt == nil || !f.RecoveredAt.Equal(newer.GeneratedAt) {
				continue
			}
			if _, present := oldFindings[f.ID]; present {
				continue
			}
			if _, active := newFindings[f.ID]; active {
				continue
			}
			check := f
			check.LastSeen = older.GeneratedAt
			if recovery.confirmed(check) {
				oldFindings[f.ID] = f
				d.RecoveredFindings = append(d.RecoveredFindings, f)
				appendLegacyRecovery(d, older, f)
			}
		}
	}
	sort.Slice(d.NewFindings, func(i, j int) bool { return d.NewFindings[i].ID < d.NewFindings[j].ID })
	sort.Slice(d.RecoveredFindings, func(i, j int) bool { return d.RecoveredFindings[i].ID < d.RecoveredFindings[j].ID })
	sort.Slice(d.UnverifiedRecoveries, func(i, j int) bool { return d.UnverifiedRecoveries[i].ID < d.UnverifiedRecoveries[j].ID })
	sort.Slice(d.NewlyGatedFindings, func(i, j int) bool { return d.NewlyGatedFindings[i].ID < d.NewlyGatedFindings[j].ID })
	sort.Slice(d.NoLongerGated, func(i, j int) bool { return d.NoLongerGated[i].ID < d.NoLongerGated[j].ID })

	oldSources := map[string]SourceHealth{}
	for _, source := range older.Sources {
		oldSources[source.Name] = source
	}
	newSources := map[string]SourceHealth{}
	for _, source := range newer.Sources {
		newSources[source.Name] = source
		if _, existed := oldSources[source.Name]; !existed {
			d.NewSources = append(d.NewSources, source.Name)
		}
	}
	for _, source := range older.Sources {
		if _, remains := newSources[source.Name]; !remains {
			d.RemovedSources = append(d.RemovedSources, source.Name)
		}
	}
	sort.Strings(d.NewSources)
	sort.Strings(d.RemovedSources)
	d.ProducerRecoveries = producerRecoveryEvidence(older, newer, d.RecoveredFindings, d.UnverifiedRecoveries)
	d.FilteredActivityChanges = filteredActivityChanges(older, newer, d.ProducerRecoveries)
	d.LatestOutstanding = latestDiffOutstanding(newer)
	return d, nil
}

func validateFindingIDs(r *Report) error {
	seen := make(map[string]bool, len(r.Findings))
	for _, finding := range r.Findings {
		if finding.ID == "" {
			return fmt.Errorf("finding ID is missing")
		}
		if seen[finding.ID] {
			return fmt.Errorf("duplicate finding ID %q", finding.ID)
		}
		seen[finding.ID] = true
	}
	return nil
}

func findingsByID(r *Report) map[string]Finding {
	out := make(map[string]Finding, len(r.Findings))
	for _, finding := range r.Findings {
		if r.Scope.Mode == "candidate" {
			finding.Gates = r.candidateFindingGates(finding)
		}
		out[finding.ID] = finding
	}
	return out
}

// NewFindingFailsGate is the diff decision for a finding that wasn't in the
// earlier scan. Older installed scans without a policy use the default classes.
func (r *Report) NewFindingFailsGate(finding Finding) bool {
	if r.Policy != nil || r.Scope.Mode == "candidate" {
		return finding.Gates
	}
	switch finding.Class {
	case FindingDead, FindingImpaired, FindingSourceDegraded, FindingVolumeLow, FindingSchemaDrift:
		return true
	default:
		return false
	}
}

func appendLegacyRegression(d *DiffResult, r *Report, finding Finding) {
	switch finding.Class {
	case FindingDead:
		for _, dead := range r.DeadDetections {
			if logicalDetectionRuleID(dead.ID, dead.RuleID) == finding.RuleID && dead.Reason == finding.Reason {
				d.NewlyDead = append(d.NewlyDead, dead)
				return
			}
		}
	case FindingImpaired:
		for _, impaired := range r.ImpairedDetections {
			if logicalDetectionRuleID(impaired.ID, impaired.RuleID) != finding.RuleID {
				continue
			}
			impaired.Reasons = []string{finding.Reason}
			if finding.Reason == ReasonMissingFields {
				impaired.MissingFields = []string{finding.Dependency}
				impaired.LagSources = nil
				if finding.Source != "" {
					impaired.Sources = []string{finding.Source}
				}
			} else if finding.Reason == ReasonLagBlindWindow {
				impaired.LagSources = []string{finding.Source}
				impaired.MissingFields = nil
			} else if finding.Reason == ReasonSourcePlanIncompatible {
				impaired.IncompatibleSources = []string{finding.Source}
				impaired.LagSources = nil
				impaired.MissingFields = nil
			}
			d.NewlyImpaired = append(d.NewlyImpaired, impaired)
			return
		}
	case FindingSourceDegraded:
		for _, source := range r.Sources {
			if source.Name == finding.Source && source.Status == finding.Reason {
				d.NewlyDegraded = append(d.NewlyDegraded, source)
				return
			}
		}
	case FindingUnused:
		for _, source := range r.UnusedTelemetry {
			if source.Name == finding.Source {
				d.NewlyUnused = append(d.NewlyUnused, source)
				return
			}
		}
	}
}

func appendLegacyRecovery(d *DiffResult, older *Report, finding Finding) {
	legacyID := finding.RuleID
	if finding.BackendObjectID != "" {
		legacyID = finding.BackendObjectID
	}
	for _, dead := range older.DeadDetections {
		if logicalDetectionRuleID(dead.ID, dead.RuleID) == finding.RuleID && dead.Reason == finding.Reason {
			legacyID = dead.ID
			break
		}
	}
	for _, impaired := range older.ImpairedDetections {
		if logicalDetectionRuleID(impaired.ID, impaired.RuleID) == finding.RuleID {
			legacyID = impaired.ID
			break
		}
	}
	ref := RuleRef{
		ID: legacyID, RuleID: finding.RuleID, BackendObjectID: finding.BackendObjectID,
		FindingID: finding.ID, Reason: finding.Reason, Dependency: finding.Dependency,
		Name: finding.RuleName, Severity: finding.Severity,
	}
	switch finding.Class {
	case FindingDead:
		d.RecoveredDead = append(d.RecoveredDead, ref)
	case FindingImpaired:
		d.RecoveredImpaired = append(d.RecoveredImpaired, ref)
	case FindingSourceDegraded:
		d.RecoveredSources = append(d.RecoveredSources, SourceHealth{Name: finding.Source, Status: "ok"})
	}
}
