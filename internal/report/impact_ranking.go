package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// RankedInput groups dead detections that each point to a single failing
// concrete source or unmatched input selector, ordered by blast radius.
type RankedInput struct {
	Input    string
	Source   *SourceImpact
	Severity string
	Dead     int
	Example  string
	Gated    int
}

type rankedInputKey struct {
	name   string
	source *SourceImpact
}

type rankedInputRule struct {
	input    rankedInputKey
	severity string
	example  string
	gated    bool
}

// RankedDeadInputs groups dead detections by their single responsible source
// or missing selector, sorted by affected rule count descending, then highest
// severity, then input name. It works identically on unredacted and redacted
// reports because HMAC pseudonyms preserve equality within a scan.
func (r *Report) RankedDeadInputs() (rows []RankedInput, ungrouped int) {
	if r == nil || len(r.DeadDetections) == 0 {
		return nil, 0
	}
	sources := make(map[string]*SourceImpact, len(r.SourceImpacts))
	for i := range r.SourceImpacts {
		source := &r.SourceImpacts[i]
		if _, duplicate := sources[source.Source]; duplicate {
			sources[source.Source] = nil
		} else {
			sources[source.Source] = source
		}
	}
	// Old reports use the backend object ID as the rule ID. Reconcile a
	// legacy record with a logical ID only when the object alias is unique.
	logicalIDs := make(map[string]bool)
	aliases := make(map[string]string)
	identifiedNames := make(map[string]bool)
	for _, dead := range r.DeadDetections {
		if dead.RuleID != "" || dead.ID != "" || dead.BackendObjectID != "" {
			identifiedNames[dead.Name] = true
		}
		if dead.RuleID == "" {
			continue
		}
		logicalIDs[dead.RuleID] = true
		for _, id := range []string{dead.ID, dead.BackendObjectID} {
			if id == "" {
				continue
			}
			if other, exists := aliases[id]; exists && other != dead.RuleID {
				aliases[id] = ""
			} else {
				aliases[id] = dead.RuleID
			}
		}
	}
	resolveID := func(id string) string {
		if !logicalIDs[id] && aliases[id] != "" {
			return aliases[id]
		}
		return id
	}
	gated := r.rankedDeadGates(resolveID)
	sentinel := strings.EqualFold(r.Backend, "sentinel")
	var diagnostics map[string][]backend.InputResolution
	var failedDependencies map[string]bool
	if sentinel {
		diagnostics = make(map[string][]backend.InputResolution)
		for _, resolution := range r.InputResolutions {
			if resolution.Diagnostic {
				id := firstNonEmptyString(resolution.LogicalRuleID, resolveID(firstNonEmptyString(resolution.RuleID, resolution.BackendObjectID)))
				diagnostics[id] = append(diagnostics[id], resolution)
			}
		}
		failedDependencies = make(map[string]bool)
		for _, dependency := range r.DependencyEvidence {
			if dependency.Status != backend.ResolutionResolved {
				id := resolveID(firstNonEmptyString(dependency.RuleID, dependency.BackendObjectID))
				failedDependencies[id] = true
			}
		}
	}

	rules := make(map[string]rankedInputRule, len(r.DeadDetections))
	for _, dead := range r.DeadDetections {
		id := dead.RuleID
		if id == "" {
			id = resolveID(firstNonEmptyString(dead.ID, dead.BackendObjectID))
		}
		if id == "" && dead.Name == "" {
			ungrouped++
			continue
		}
		key := rankedRuleKey(id, "", dead.Name)
		example := id
		if example == "" && !identifiedNames[dead.Name] {
			example = dead.Name
		}
		var input rankedInputKey
		if sentinel && dead.Reason == ReasonDisconnected {
			if id != "" && len(dead.Sources) == 0 && !failedDependencies[id] {
				input.name = rankedSentinelMissingInput(dead.Patterns, diagnostics[id], r.Redacted)
			}
		} else {
			input = rankedFailedInput(dead, sources)
		}
		rule := rankedInputRule{
			input:    input,
			severity: strings.ToLower(strings.TrimSpace(dead.Severity)),
			example:  example,
			gated:    len(r.Findings) == 0 && r.Policy == nil || gated[key],
		}
		if prior, exists := rules[key]; exists {
			if prior.input != rule.input {
				// Conflicting verdicts do not identify a single failed input.
				rule.input = rankedInputKey{}
			}
			rule.severity = rankedHigherSeverity(prior.severity, rule.severity)
			rule.gated = prior.gated || rule.gated
		}
		rules[key] = rule
	}

	type group struct {
		row     RankedInput
		example rankedInputRule
	}
	groups := make(map[rankedInputKey]*group)
	for _, rule := range rules {
		if rule.input.name == "" {
			ungrouped++
			continue
		}
		g := groups[rule.input]
		if g == nil {
			g = &group{row: RankedInput{Input: rule.input.name, Source: rule.input.source}}
			groups[rule.input] = g
		}
		g.row.Dead++
		if rule.gated {
			g.row.Gated++
		}
		g.row.Severity = rankedHigherSeverity(g.row.Severity, rule.severity)
		if rule.example != "" && (g.example.example == "" || rankedExampleLess(rule, g.example)) {
			g.example = rule
			g.row.Example = rule.example
		}
	}
	for _, g := range groups {
		rows = append(rows, g.row)
	}
	slices.SortFunc(rows, func(a, b RankedInput) int {
		if order := cmp.Compare(b.Dead, a.Dead); order != 0 {
			return order
		}
		if order := cmp.Compare(rankedSeverityRank(b.Severity), rankedSeverityRank(a.Severity)); order != 0 {
			return order
		}
		if order := cmp.Compare(a.Input, b.Input); order != 0 {
			return order
		}
		if a.Source != nil && b.Source == nil {
			return -1
		}
		if a.Source == nil && b.Source != nil {
			return 1
		}
		return 0
	})
	return rows, ungrouped
}

// RankedOverviewInputs returns blast-radius groups when the report qualifies
// for the ranked input overview (an installed failing scan where at least two
// gated dead detections each attribute cleanly to a single input). Both
// unredacted and redacted reports qualify.
func (r *Report) RankedOverviewInputs() ([]RankedInput, int) {
	if r == nil || r.Scope.Mode != "installed" || r.ExitCode() != ExitFindings || len(r.DeadDetections) < 2 ||
		r.Summary.EnabledRules < len(r.DeadDetections) || r.Summary.DeadDetections != len(r.DeadDetections) {
		return nil, 0
	}
	if r.Policy != nil {
		dead, gated := 0, 0
		for _, f := range r.Findings {
			if !r.FindingGates(f) {
				continue
			}
			gated++
			switch f.Class {
			case FindingDead:
				dead++
			case FindingImpaired, FindingSourceDegraded, FindingProducerStale:
			default:
				return nil, 0
			}
		}
		if dead != len(r.DeadDetections) || gated != r.EffectiveGatedFindings() {
			return nil, 0
		}
	}
	rows, other := r.RankedDeadInputs()
	total := other
	for _, row := range rows {
		if row.Gated != row.Dead {
			return nil, 0
		}
		total += row.Dead
	}
	if total != len(r.DeadDetections) || total-other < 2 {
		return nil, 0
	}
	return rows, other
}

func rankedFailedInput(dead DeadDetection, sources map[string]*SourceImpact) rankedInputKey {
	switch dead.Reason {
	case ReasonStarved:
		if len(dead.Sources) == 1 && dead.Sources[0] != "" {
			if source := sources[dead.Sources[0]]; source != nil {
				return rankedInputKey{name: source.Source, source: source}
			}
		}
	case ReasonDisconnected:
		if len(dead.Sources) != 0 || len(dead.Patterns) == 0 {
			break
		}
		first := dead.Patterns[0]
		if strings.TrimSpace(first) != "" && !slices.ContainsFunc(dead.Patterns[1:], func(pattern string) bool { return pattern != first }) {
			return rankedInputKey{name: first}
		}
	}
	return rankedInputKey{}
}

func rankedSentinelMissingInput(patterns []string, diagnostics []backend.InputResolution, redacted bool) string {
	// A disconnected verdict can include dependencies omitted from Patterns.
	// Require evidence for every listed table and a single failed diagnostic.
	assessed := make(map[string]backend.ResolutionStatus, len(patterns))
	var missing string
	for _, diagnostic := range diagnostics {
		table := diagnostic.Selector
		local := diagnostic.SelectorKind == "log_analytics_table" && rankedSentinelTableName(table, redacted) && slices.Contains(patterns, table)
		switch diagnostic.Status {
		case backend.ResolutionResolved:
			if !local {
				continue
			}
			if len(diagnostic.ResolvedSources) != 1 || diagnostic.ResolvedSources[0] != table {
				return ""
			}
		case backend.ResolutionEmpty:
			if !local || len(diagnostic.ResolvedSources)+len(diagnostic.ResolvedDependencies) != 0 ||
				(missing != "" && missing != table) {
				return ""
			}
			missing = table
		default:
			return ""
		}
		if prior := assessed[table]; prior != "" && prior != diagnostic.Status {
			return ""
		}
		assessed[table] = diagnostic.Status
	}
	for _, pattern := range patterns {
		if assessed[pattern] == "" {
			return ""
		}
	}
	return missing
}

func rankedSentinelTableName(name string, redacted bool) bool {
	if redacted && strings.HasPrefix(name, "pat-") && len(name) > len("pat-") {
		return true
	}
	for i, c := range name {
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return name != ""
}

func (r *Report) rankedDeadGates(resolveID func(string) string) map[string]bool {
	gated := make(map[string]bool)
	for _, finding := range r.Findings {
		if finding.Class != FindingDead || !r.FindingGates(finding) {
			continue
		}
		id := resolveID(firstNonEmptyString(finding.RuleID, finding.BackendObjectID))
		gated[rankedRuleKey(id, "", finding.RuleName)] = true
	}
	return gated
}

func rankedRuleKey(ruleID, objectID, name string) string {
	if id := firstNonEmptyString(ruleID, objectID); id != "" {
		return "id:" + id
	}
	return "name:" + name
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func rankedExampleLess(a, b rankedInputRule) bool {
	if order := cmp.Compare(rankedSeverityRank(a.severity), rankedSeverityRank(b.severity)); order != 0 {
		return order > 0
	}
	return a.example < b.example
}

func rankedHigherSeverity(a, b string) string {
	rankA, rankB := rankedSeverityRank(a), rankedSeverityRank(b)
	if a == "" || rankA < rankB || rankA == rankB && b != "" && b < a {
		return b
	}
	return a
}

func rankedSeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
