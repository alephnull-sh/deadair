package cli

import (
	"fmt"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

type ruleInspection struct {
	ruleID       string
	objectID     string
	name         string
	severity     string
	status       string
	statusColor  string
	url          string
	dead         *report.DeadDetection
	impaired     *report.ImpairedDetection
	unmapped     *report.RuleRef
	remote       *report.RuleRef
	resolutions  []backend.InputResolution
	fields       *report.RequiredFieldAssessment
	deps         []report.DependencyEvidence
	provenance   []report.RuleProvenance
	slices       []report.RuleSourceFreshness
	partials     []report.PartialInputCoverage
	sources      []string
	sourceClocks map[string]backend.FreshnessBasis
}

func matchesRuleQuery(query string, fold bool, values ...string) bool {
	for _, v := range values {
		if v == "" {
			continue
		}
		if v == query || (fold && strings.EqualFold(v, query)) {
			return true
		}
	}
	return false
}

func canonicalRuleKey(ruleID, id, name string) string {
	if ruleID != "" {
		return "id:" + ruleID
	}
	if id != "" {
		return "id:" + id
	}
	return "name:" + name
}

func collectRuleSuggestions(r *report.Report, query string) []string {
	needle := strings.ToLower(query)
	if needle == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(name, id string) {
		if len(out) >= 5 {
			return
		}
		label := name
		if label == "" {
			label = id
		}
		if label == "" || seen[label] {
			return
		}
		if strings.Contains(strings.ToLower(name), needle) || strings.Contains(strings.ToLower(id), needle) {
			seen[label] = true
			out = append(out, terminalText(label))
		}
	}
	for _, d := range r.DeadDetections {
		add(d.Name, firstNonEmpty(d.RuleID, d.ID))
	}
	for _, d := range r.ImpairedDetections {
		add(d.Name, firstNonEmpty(d.RuleID, d.ID))
	}
	for _, u := range r.UnmappedRules {
		add(u.Name, firstNonEmpty(u.RuleID, u.ID))
	}
	for _, rem := range r.RemoteRules {
		add(rem.Name, firstNonEmpty(rem.RuleID, rem.ID))
	}
	for _, s := range r.SourceImpacts {
		for _, c := range s.Detections {
			add(c.Name, c.RuleID)
		}
	}
	return out
}

func inspectRules(v terminalView, printHeader func(), r *report.Report, query string, links bool) (bool, []string) {
	collect := func(fold bool) ([]string, map[string]*ruleInspection) {
		var order []string
		byKey := make(map[string]*ruleInspection)
		aliasKey := make(map[string]string)

		ensure := func(ruleID, id, objectID, name, severity string) *ruleInspection {
			for _, candidate := range []string{ruleID, id, objectID} {
				if candidate != "" {
					if existing, ok := aliasKey["id:"+candidate]; ok {
						item := byKey[existing]
						item.mergeIdentity(ruleID, id, objectID, name, severity)
						return item
					}
				}
			}
			if name != "" {
				if existing, ok := aliasKey["name:"+name]; ok && ruleID == "" && id == "" {
					item := byKey[existing]
					item.mergeIdentity(ruleID, id, objectID, name, severity)
					return item
				}
			}
			key := canonicalRuleKey(ruleID, id, name)
			item, ok := byKey[key]
			if !ok {
				item = &ruleInspection{status: "ok", statusColor: toneGood, sourceClocks: make(map[string]backend.FreshnessBasis)}
				byKey[key] = item
				order = append(order, key)
			}
			item.mergeIdentity(ruleID, id, objectID, name, severity)
			for _, candidate := range []string{item.ruleID, id, item.objectID} {
				if candidate != "" {
					aliasKey["id:"+candidate] = key
				}
			}
			if item.name != "" {
				if _, exists := aliasKey["name:"+item.name]; !exists {
					aliasKey["name:"+item.name] = key
				}
			}
			return item
		}

		for i := range r.DeadDetections {
			d := &r.DeadDetections[i]
			if matchesRuleQuery(query, fold, d.RuleID, d.ID, d.BackendObjectID, d.Name) {
				item := ensure(d.RuleID, d.ID, d.BackendObjectID, d.Name, d.Severity)
				item.status, item.statusColor, item.dead = "cannot fire", toneFailure, d
			}
		}
		for i := range r.ImpairedDetections {
			d := &r.ImpairedDetections[i]
			if matchesRuleQuery(query, fold, d.RuleID, d.ID, d.BackendObjectID, d.Name) {
				item := ensure(d.RuleID, d.ID, d.BackendObjectID, d.Name, d.Severity)
				if item.dead == nil {
					item.status, item.statusColor = "reduced visibility", toneWarning
				}
				item.impaired = d
			}
		}
		for i := range r.UnmappedRules {
			u := &r.UnmappedRules[i]
			if matchesRuleQuery(query, fold, u.RuleID, u.ID, u.BackendObjectID, u.Name) {
				item := ensure(u.RuleID, u.ID, u.BackendObjectID, u.Name, u.Severity)
				if item.dead == nil && item.impaired == nil {
					item.status, item.statusColor = "assessment incomplete", toneWarning
				}
				item.unmapped = u
			}
		}
		for i := range r.RemoteRules {
			rem := &r.RemoteRules[i]
			if matchesRuleQuery(query, fold, rem.RuleID, rem.ID, rem.BackendObjectID, rem.Name) {
				item := ensure(rem.RuleID, rem.ID, rem.BackendObjectID, rem.Name, rem.Severity)
				if item.dead == nil && item.impaired == nil && item.unmapped == nil {
					item.status, item.statusColor = "remote dependency", toneWarning
				}
				item.remote = rem
			}
		}
		for _, s := range r.SourceImpacts {
			for _, c := range s.Detections {
				knownID := aliasKey["id:"+c.RuleID] != "" || aliasKey["id:"+c.BackendObjectID] != ""
				knownName := c.RuleID == "" && c.BackendObjectID == "" && aliasKey["name:"+c.Name] != ""
				if !matchesRuleQuery(query, fold, c.RuleID, c.BackendObjectID, c.Name) && !knownID && !knownName {
					continue
				}
				item := ensure(c.RuleID, "", c.BackendObjectID, c.Name, c.Severity)
				if item.status == "ok" && c.Status == "unassessed" {
					item.status, item.statusColor = "assessment incomplete", toneWarning
				}
				if item.url == "" {
					item.url = c.URL
				}
				item.addSource(s.Source)
				if c.Basis != "" {
					item.sourceClocks[s.Source] = c.Clock()
				}
			}
		}

		knownOrMatches := func(ruleID, id, objectID, name, severity string) *ruleInspection {
			if matchesRuleQuery(query, fold, ruleID, id, objectID, name, severity) {
				return ensure(ruleID, id, objectID, name, severity)
			}
			for _, candidate := range []string{ruleID, id, objectID} {
				if candidate != "" {
					if key := aliasKey["id:"+candidate]; key != "" {
						return byKey[key]
					}
				}
			}
			if ruleID == "" && id == "" && objectID == "" && name != "" {
				return byKey[aliasKey["name:"+name]]
			}
			return nil
		}

		for _, res := range r.InputResolutions {
			if item := knownOrMatches(res.LogicalRuleID, res.RuleID, res.BackendObjectID, "", ""); item != nil {
				item.resolutions = append(item.resolutions, res)
				for _, src := range res.ResolvedSources {
					item.addSource(src)
				}
			}
		}
		for i := range r.RequiredFieldEvidence {
			fe := &r.RequiredFieldEvidence[i]
			if item := knownOrMatches(fe.RuleID, "", "", fe.RuleName, ""); item != nil {
				item.fields = fe
			}
		}
		for _, dep := range r.DependencyEvidence {
			if item := knownOrMatches(dep.RuleID, "", dep.BackendObjectID, dep.RuleName, dep.Severity); item != nil {
				item.deps = append(item.deps, dep)
			}
		}
		for _, prov := range r.RuleProvenance {
			if item := knownOrMatches(prov.RuleID, "", prov.BackendObjectID, prov.RuleName, ""); item != nil {
				item.provenance = append(item.provenance, prov)
			}
		}
		for _, slice := range r.RuleSourceFreshness {
			if item := knownOrMatches(slice.RuleID, "", slice.BackendObjectID, slice.RuleName, ""); item != nil {
				item.slices = append(item.slices, slice)
			}
		}
		for _, p := range r.PartialInputCoverage {
			if item := knownOrMatches(p.RuleID, "", p.BackendObjectID, p.RuleName, p.Severity); item != nil {
				item.partials = append(item.partials, p)
			}
		}
		return order, byKey
	}

	order, byKey := collect(false)
	if len(order) == 0 {
		order, byKey = collect(true)
	}
	if len(order) == 0 {
		return false, collectRuleSuggestions(r, query)
	}
	sourceByName := make(map[string]report.SourceImpact, len(r.SourceImpacts))
	for _, s := range r.SourceImpacts {
		sourceByName[s.Source] = s
	}
	healthByName := make(map[string]report.SourceHealth, len(r.Sources))
	for _, s := range r.Sources {
		healthByName[s.Name] = s
	}
	printHeader()
	feeds := r.ProducerInvestigations()
	for _, key := range order {
		printRuleInspection(v, byKey[key], sourceByName, healthByName, r.Backend == "sentinel", links)
		printRuleFeeds(v, byKey[key], feeds)
	}
	return true, nil
}

func (ri *ruleInspection) mergeIdentity(ruleID, id, objectID, name, severity string) {
	if ri.ruleID == "" {
		if ruleID != "" {
			ri.ruleID = ruleID
		} else if id != "" {
			ri.ruleID = id
		}
	}
	if ri.objectID == "" && objectID != "" {
		ri.objectID = objectID
	}
	if ri.name == "" && name != "" {
		ri.name = name
	}
	if ri.severity == "" && severity != "" {
		ri.severity = severity
	}
}

func (ri *ruleInspection) addSource(source string) {
	if source == "" {
		return
	}
	for _, existing := range ri.sources {
		if existing == source {
			return
		}
	}
	ri.sources = append(ri.sources, source)
}

func sourceHealthNote(basis backend.FreshnessBasis, impact report.SourceImpact, health report.SourceHealth, sentinel bool) (note string, incomplete bool) {
	if health.Status == "empty" && health.Docs == 0 {
		return "empty", false
	}
	if basis == backend.FreshnessUnsupported {
		return "timestamp override unassessed", true
	}
	observations := len(impact.Freshness)
	if basis != "" && (sentinel || basis != backend.FreshnessEventTime || observations > 1 ||
		observations == 1 && impact.Freshness[0].Basis != "" && impact.Freshness[0].Clock() != basis) {
		hasClockEvidence := false
		for _, obs := range impact.Freshness {
			if obs.Clock() == basis {
				note := ruleFreshnessNote(obs.Status, obs.FreshnessStatus, obs.AgeSeconds, obs.AgeLowerBound, obs.Detail, freshnessEventLabel(basis))
				return freshnessClockLabel(basis) + " · " + note, obs.Status != "" && obs.Status != backend.EvidenceAssessed
			}
			hasClockEvidence = hasClockEvidence || obs.Basis != ""
		}
		// Summary-only reports may omit all per-clock observations.
		return freshnessClockLabel(basis) + " · freshness unavailable in saved report", hasClockEvidence
	}
	if observations > 1 {
		return "rule freshness clock unavailable in saved report", false
	}
	for _, obs := range impact.Freshness {
		if sentinel {
			note := ruleFreshnessNote(obs.Status, obs.FreshnessStatus, obs.AgeSeconds, obs.AgeLowerBound, obs.Detail, freshnessEventLabel(obs.Basis))
			if obs.Basis != "" {
				return "table " + freshnessClockLabel(obs.Basis) + " · " + note, false
			}
			return note, false
		}
		if obs.Status != "" && obs.Status != backend.EvidenceAssessed {
			note := ruleFreshnessNote(obs.Status, obs.FreshnessStatus, obs.AgeSeconds, obs.AgeLowerBound, obs.Detail, freshnessEventLabel(obs.Basis))
			return note, basis != "" && obs.Clock() == basis
		}
		if obs.FreshnessStatus != "" {
			return legacyFreshnessNote(obs.FreshnessStatus, obs.AgeSeconds, obs.AgeLowerBound), false
		}
	}
	if health.Status != "" {
		return legacyFreshnessNote(health.Status, health.AgeSeconds, health.AgeLowerBound), false
	}
	if sentinel && impact.Status == "" {
		return "freshness unavailable in saved report", false
	}
	return impact.Status, false
}

func legacyFreshnessNote(status string, ageSeconds float64, lowerBound bool) string {
	if lowerBound {
		return ruleFreshnessNote("", status, ageSeconds, true, "", "event")
	}
	if ageSeconds > 0 {
		return fmt.Sprintf("%s, %s old", status, humanDuration(ageSeconds))
	}
	return status
}

func humanDependencyKind(kind string) string {
	switch kind {
	case "sentinel_watchlist":
		return "Watchlist"
	case "sentinel_function":
		return "Workspace function"
	case "sentinel_asim":
		return "ASIM parser"
	case "sentinel_workspace":
		return "Workspace"
	default:
		return "Dependency"
	}
}

func humanProvenanceKind(kind string) string {
	switch kind {
	case "sentinel_content_package":
		return "Content package"
	case "sentinel_alert_rule_template":
		return "Rule template"
	default:
		return "Origin"
	}
}

func printRuleInspection(v terminalView, ri *ruleInspection, impacts map[string]report.SourceImpact, health map[string]report.SourceHealth, sentinel, links bool) {
	paragraph := func(value string) { printInvestigationParagraph(v, value) }
	status, statusColor := ri.status, ri.statusColor
	sourceNotes := make(map[string]string, len(ri.sources))
	for _, source := range ri.sources {
		note, incomplete := sourceHealthNote(ri.sourceClocks[source], impacts[source], health[source], sentinel)
		sourceNotes[source] = note
		if status == "ok" && incomplete {
			status, statusColor = "assessment incomplete", toneWarning
		}
	}
	title := ri.name
	if title == "" {
		title = ri.ruleID
	}
	printInvestigationHeading(v, title, toneNeutral, " — ", status, statusColor)
	switch {
	case ri.severity != "" && ri.ruleID != "":
		paragraph(fmt.Sprintf("[%s] Rule ID: %s", strings.ToLower(ri.severity), ri.ruleID))
	case ri.ruleID != "":
		paragraph("Rule ID: " + ri.ruleID)
	case ri.severity != "":
		paragraph("[" + strings.ToLower(ri.severity) + "]")
	}
	var firstCheck string
	if ri.dead != nil {
		verdict := report.DeadReasonLabel(ri.dead.Reason)
		if ri.dead.Reason == report.ReasonDisconnected && len(ri.dead.Patterns) > 0 {
			paragraph("Verdict: " + verdict + " · " + strings.Join(ri.dead.Patterns, ", "))
			firstCheck = "Check whether the expected integration or index pattern is onboarded in this environment."
		} else if len(ri.dead.Sources) > 0 {
			paragraph("Verdict: " + verdict + " · " + strings.Join(ri.dead.Sources, ", "))
		} else {
			paragraph("Verdict: " + verdict)
		}
	}
	if ri.impaired != nil {
		if len(ri.impaired.MissingFields) > 0 {
			paragraph("Missing declared fields: " + strings.Join(ri.impaired.MissingFields, ", "))
		}
		if len(ri.impaired.LagSources) > 0 {
			window := "lookback " + humanDuration(ri.impaired.LookbackSeconds)
			if ri.impaired.IntervalSeconds > 0 && ri.impaired.LookbackSeconds >= ri.impaired.IntervalSeconds {
				margin := ri.impaired.LookbackSeconds - ri.impaired.IntervalSeconds
				window = fmt.Sprintf("%s margin (lookback %s, interval %s)", humanDuration(margin), humanDuration(ri.impaired.LookbackSeconds), humanDuration(ri.impaired.IntervalSeconds))
			}
			paragraph(fmt.Sprintf("Ingest lag: p95 %s (max %s) exceeds %s on %s",
				humanDuration(ri.impaired.P95LagSeconds),
				humanDuration(ri.impaired.MaxLagSeconds),
				window,
				strings.Join(ri.impaired.LagSources, ", ")))
			if len(ri.slices) > 0 {
				paragraph("This sample covers the whole source. Delay for this rule's matching events is unknown.")
			}
		}
		if len(ri.impaired.IncompatibleSources) > 0 {
			paragraph("Incompatible sources: " + strings.Join(ri.impaired.IncompatibleSources, ", "))
		}
	}
	if ri.unmapped != nil {
		detail := strings.ReplaceAll(string(ri.unmapped.AssessmentStatus), "-", " ")
		if ri.unmapped.Detail != "" {
			detail += ": " + ri.unmapped.Detail
		}
		paragraph("Input assessment: " + detail)
	}
	if ri.remote != nil {
		detail := "remote input"
		if ri.remote.Detail != "" {
			detail += ": " + ri.remote.Detail
		}
		paragraph("Remote dependency: " + detail)
	}
	formatSource := func(source string) string {
		if note := sourceNotes[source]; note != "" {
			return fmt.Sprintf("%s (%s)", source, note)
		}
		return source
	}
	coveredSources := make(map[string]bool)
	if sentinel {
		for _, res := range ri.resolutions {
			if !res.Diagnostic && res.Status == backend.ResolutionResolved {
				for _, src := range res.ResolvedSources {
					coveredSources[src] = true
				}
			}
		}
	}
	printedSources := false
	for _, res := range ri.resolutions {
		target := res.Selector
		if target == "" {
			target = res.Expression
		}
		switch res.Status {
		case backend.ResolutionResolved:
			if len(res.ResolvedSources) == 0 {
				if target != "" {
					paragraph(fmt.Sprintf("Input %s: resolved", target))
				}
				continue
			}
			// Plain local table diagnostics repeat the authoritative source list.
			if res.Diagnostic && len(res.ResolvedSources) == 1 && len(res.ResolvedDependencies) == 0 &&
				(target == res.ResolvedSources[0] || res.SelectorKind == "log_analytics_table") && coveredSources[res.ResolvedSources[0]] {
				continue
			}
			printedSources = true
			rendered := make([]string, 0, len(res.ResolvedSources))
			for _, src := range res.ResolvedSources {
				rendered = append(rendered, formatSource(src))
			}
			if len(res.ResolvedSources) == 1 && target == res.ResolvedSources[0] {
				paragraph("Source: " + rendered[0])
			} else if target != "" {
				paragraph(fmt.Sprintf("Input %s → %s", target, strings.Join(rendered, ", ")))
			} else {
				paragraph("Sources: " + strings.Join(rendered, ", "))
			}
		case backend.ResolutionEmpty:
			if ri.dead == nil && target != "" {
				paragraph(fmt.Sprintf("Input %s: no matching source", target))
			}
		default:
			status := strings.ReplaceAll(string(res.Status), "-", " ")
			if target != "" {
				line := fmt.Sprintf("Input %s: %s", target, status)
				if res.Detail != "" {
					line += " — " + res.Detail
				}
				paragraph(line)
			}
		}
	}
	if !printedSources && len(ri.sources) > 0 && ri.dead == nil {
		rendered := make([]string, 0, len(ri.sources))
		for _, src := range ri.sources {
			rendered = append(rendered, formatSource(src))
		}
		paragraph("Sources: " + strings.Join(rendered, ", "))
	}
	if ri.fields != nil && len(ri.fields.Sources) > 1 {
		for _, src := range ri.fields.Sources {
			if len(src.Missing) > 0 {
				paragraph(fmt.Sprintf("Fields on %s: missing %s", src.Source, strings.Join(src.Missing, ", ")))
			} else if src.Status != backend.EvidenceAssessed && src.Detail != "" {
				paragraph(fmt.Sprintf("Fields on %s: %s", src.Source, src.Detail))
			}
		}
	} else if ri.fields != nil && len(ri.fields.Sources) == 1 && ri.impaired == nil {
		src := ri.fields.Sources[0]
		if len(src.Present) > 0 {
			paragraph("Fields in the source mapping · " + strings.Join(src.Present, ", "))
		} else if src.Status != backend.EvidenceAssessed && src.Detail != "" {
			paragraph("Field check: " + src.Detail)
		}
	}
	for _, dep := range ri.deps {
		status := strings.ReplaceAll(string(dep.Status), "-", " ")
		line := fmt.Sprintf("%s %s: %s", humanDependencyKind(dep.Dependency.Kind), dep.Dependency.Name, status)
		if dep.Detail != "" {
			line += " — " + dep.Detail
		}
		paragraph(line)
	}
	for _, prov := range ri.provenance {
		if prov.Provenance.Name != "" || prov.Provenance.ID != "" {
			name := prov.Provenance.Name
			if name == "" {
				name = prov.Provenance.ID
			}
			paragraph(fmt.Sprintf("%s: %s", humanProvenanceKind(prov.Provenance.Kind), name))
		}
	}
	for _, slice := range ri.slices {
		paragraph(fmt.Sprintf("Filtered slice on %s: %s", slice.Source, filterObservation(slice, ri.sourceClocks[slice.Source])))
	}
	for _, p := range ri.partials {
		sel := p.Selector
		if sel == "" {
			sel = p.Expression
		}
		paragraph("Missing selector in combined input: " + sel)
	}
	// A source-level check can be driven by another rule's clock.
	if firstCheck == "" && (!sentinel || ri.dead != nil || ri.impaired != nil) {
		var candidates []string
		if ri.dead != nil {
			candidates = append(candidates, ri.dead.Sources...)
		}
		if ri.impaired != nil {
			candidates = append(candidates, ri.impaired.LagSources...)
			candidates = append(candidates, ri.impaired.Sources...)
		}
		candidates = append(candidates, ri.sources...)
		for _, src := range candidates {
			if imp, ok := impacts[src]; ok && imp.FirstCheck != "" {
				if len(imp.Freshness) > 1 && ri.dead == nil && ri.impaired == nil {
					continue
				}
				firstCheck = imp.FirstCheck
				break
			}
		}
	}
	if firstCheck != "" {
		paragraph(firstCheck)
	}
	if links && ri.url != "" {
		fmt.Fprintf(v.w, "  Rule: %s\n", terminalText(ri.url))
	}
}
