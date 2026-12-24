package cli

import (
	"cmp"
	"slices"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

type terminalImpact struct {
	Input    string
	Source   *report.SourceImpact
	Severity string
	Dead     int
	Example  string
	Gated    int
}

type terminalImpactInput struct {
	name   string
	source *report.SourceImpact
}

type terminalImpactRule struct {
	input    terminalImpactInput
	severity string
	example  string
	gated    bool
}

func terminalImpacts(r *report.Report) (rows []terminalImpact, ungrouped int) {
	sources := make(map[string]*report.SourceImpact, len(r.SourceImpacts))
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
	var gated map[string]bool
	if r.Policy != nil {
		gated = terminalImpactGates(r.Findings, resolveID)
	}
	sentinel := strings.EqualFold(r.Backend, "sentinel")
	var diagnostics map[string][]backend.InputResolution
	var failedDependencies map[string]bool
	if sentinel {
		diagnostics = make(map[string][]backend.InputResolution)
		for _, resolution := range r.InputResolutions {
			if resolution.Diagnostic {
				id := firstNonEmpty(resolution.LogicalRuleID, resolveID(firstNonEmpty(resolution.RuleID, resolution.BackendObjectID)))
				diagnostics[id] = append(diagnostics[id], resolution)
			}
		}
		failedDependencies = make(map[string]bool)
		for _, dependency := range r.DependencyEvidence {
			if dependency.Status != backend.ResolutionResolved {
				id := resolveID(firstNonEmpty(dependency.RuleID, dependency.BackendObjectID))
				failedDependencies[id] = true
			}
		}
	}

	rules := make(map[string]terminalImpactRule, len(r.DeadDetections))
	for _, dead := range r.DeadDetections {
		id := dead.RuleID
		if id == "" {
			id = resolveID(firstNonEmpty(dead.ID, dead.BackendObjectID))
		}
		if id == "" && dead.Name == "" {
			ungrouped++
			continue
		}
		key := canonicalRuleKey(id, "", dead.Name)
		example := id
		if example == "" && !identifiedNames[dead.Name] {
			example = dead.Name
		}
		var input terminalImpactInput
		if sentinel && dead.Reason == report.ReasonDisconnected {
			if id != "" && len(dead.Sources) == 0 && !failedDependencies[id] {
				input.name = terminalSentinelMissingInput(dead.Patterns, diagnostics[id])
			}
		} else {
			input = terminalFailedInput(dead, sources)
		}
		rule := terminalImpactRule{
			input:    input,
			severity: strings.ToLower(strings.TrimSpace(dead.Severity)),
			example:  example,
			gated:    r.Policy == nil || gated[key],
		}
		if prior, exists := rules[key]; exists {
			if prior.input != rule.input {
				// Conflicting verdicts do not identify a single failed input.
				rule.input = terminalImpactInput{}
			}
			rule.severity = terminalHigherSeverity(prior.severity, rule.severity)
			rule.gated = prior.gated || rule.gated
		}
		rules[key] = rule
	}

	type group struct {
		row     terminalImpact
		example terminalImpactRule
	}
	groups := make(map[terminalImpactInput]*group)
	for _, rule := range rules {
		if rule.input.name == "" {
			ungrouped++
			continue
		}
		g := groups[rule.input]
		if g == nil {
			g = &group{row: terminalImpact{Input: rule.input.name, Source: rule.input.source}}
			groups[rule.input] = g
		}
		g.row.Dead++
		if rule.gated {
			g.row.Gated++
		}
		g.row.Severity = terminalHigherSeverity(g.row.Severity, rule.severity)
		if rule.example != "" && (g.example.example == "" || terminalImpactExampleLess(rule, g.example)) {
			g.example = rule
			g.row.Example = rule.example
		}
	}
	for _, g := range groups {
		rows = append(rows, g.row)
	}
	slices.SortFunc(rows, func(a, b terminalImpact) int {
		if order := cmp.Compare(b.Dead, a.Dead); order != 0 {
			return order
		}
		if order := cmp.Compare(terminalImpactSeverity(b.Severity), terminalImpactSeverity(a.Severity)); order != 0 {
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

func terminalFailedInput(dead report.DeadDetection, sources map[string]*report.SourceImpact) terminalImpactInput {
	switch dead.Reason {
	case report.ReasonStarved:
		if len(dead.Sources) == 1 && dead.Sources[0] != "" {
			if source := sources[dead.Sources[0]]; source != nil {
				return terminalImpactInput{name: source.Source, source: source}
			}
		}
	case report.ReasonDisconnected:
		if len(dead.Sources) != 0 || len(dead.Patterns) == 0 {
			break
		}
		first := dead.Patterns[0]
		if strings.TrimSpace(first) != "" && !slices.ContainsFunc(dead.Patterns[1:], func(pattern string) bool { return pattern != first }) {
			return terminalImpactInput{name: first}
		}
	}
	return terminalImpactInput{}
}

func terminalSentinelMissingInput(patterns []string, diagnostics []backend.InputResolution) string {
	// A disconnected verdict can include dependencies omitted from Patterns.
	// Require evidence for every listed table and a single failed diagnostic.
	assessed := make(map[string]backend.ResolutionStatus, len(patterns))
	var missing string
	for _, diagnostic := range diagnostics {
		table := diagnostic.Selector
		local := diagnostic.SelectorKind == "log_analytics_table" && terminalLiteralTable(table) && slices.Contains(patterns, table)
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

func terminalLiteralTable(name string) bool {
	for i, c := range name {
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return name != ""
}

func terminalImpactGates(findings []report.Finding, resolveID func(string) string) map[string]bool {
	gated := make(map[string]bool)
	for _, finding := range findings {
		if finding.Class != report.FindingDead || !finding.Gates || finding.RecoveredAt != nil || finding.Suppressed ||
			(finding.Accepted != nil && finding.Accepted.Status == "active") {
			continue
		}
		id := resolveID(firstNonEmpty(finding.RuleID, finding.BackendObjectID))
		gated[canonicalRuleKey(id, "", finding.RuleName)] = true
	}
	return gated
}

func terminalImpactExampleLess(a, b terminalImpactRule) bool {
	if order := cmp.Compare(terminalImpactSeverity(a.severity), terminalImpactSeverity(b.severity)); order != 0 {
		return order > 0
	}
	return a.example < b.example
}

func terminalHigherSeverity(a, b string) string {
	rankA, rankB := terminalImpactSeverity(a), terminalImpactSeverity(b)
	if a == "" || rankA < rankB || rankA == rankB && b != "" && b < a {
		return b
	}
	return a
}

func terminalImpactSeverity(severity string) int {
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
