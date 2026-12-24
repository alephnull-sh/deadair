package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

func reorderInspectArgs(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		switch arg {
		case "-source", "--source", "-producer", "--producer", "-rule", "--rule", "-instance", "--instance":
			flags = append(flags, arg)
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		default:
			if strings.HasPrefix(arg, "-") {
				flags = append(flags, arg)
			} else {
				positional = append(positional, arg)
			}
		}
	}
	return append(flags, positional...)
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	source := fs.String("source", "", "exact source name to investigate")
	producer := fs.String("producer", "", "expected producer ID to investigate")
	rule := fs.String("rule", "", "rule ID or exact rule name to investigate")
	all := fs.Bool("all", false, "show all source and feed records")
	verbose := fs.Bool("verbose", false, "expand the selected view, or show all records without a filter")
	fs.BoolVar(verbose, "v", false, "alias for --verbose")
	instance := fs.String("instance", "", "instance name in a saved fleet report")
	links := fs.Bool("links", false, "include native SIEM and runbook links")
	fs.Usage = func() { inspectUsage(stderr) }
	if ok, code := parseFlags(fs, reorderInspectArgs(args)); !ok {
		return code
	}
	filters := 0
	for _, f := range []string{*source, *producer, *rule} {
		if f != "" {
			filters++
		}
	}
	if fs.NArg() != 1 || filters > 1 || (*all && filters > 0) {
		fs.Usage()
		return report.ExitError
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "deadair: report could not be opened")
		return report.ExitError
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Size() > 64<<20 {
		fmt.Fprintln(stderr, "deadair: report could not be read or exceeds 64 MiB")
		return report.ExitError
	}
	var saved struct {
		report.Report
		Instances []*report.Report       `json:"instances"`
		Errors    []report.InstanceError `json:"errors"`
	}
	dec := json.NewDecoder(io.LimitReader(f, 64<<20))
	if err := dec.Decode(&saved); err != nil || (saved.SchemaVersion != report.ReportSchemaVersion && saved.SchemaVersion != report.FleetReportSchemaVersion) {
		fmt.Fprintln(stderr, "deadair: expected a deadair report JSON file")
		return report.ExitError
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		fmt.Fprintln(stderr, "deadair: report contains trailing data")
		return report.ExitError
	}
	r := &saved.Report
	if saved.SchemaVersion == report.FleetReportSchemaVersion {
		r = nil
		var names []string
		for _, member := range saved.Instances {
			if member == nil {
				continue
			}
			names = append(names, terminalText(member.Instance))
			if member.Instance == *instance && *instance != "" {
				if r != nil || member.SchemaVersion != report.ReportSchemaVersion {
					fmt.Fprintln(stderr, "deadair: fleet report contains an invalid or duplicate instance")
					return report.ExitError
				}
				r = member
			}
		}
		for _, failed := range saved.Errors {
			if failed.Instance == *instance && *instance != "" {
				fmt.Fprintln(stderr, "deadair: this instance's scan failed; no investigation report is available")
				return report.ExitError
			}
		}
		if r == nil {
			fmt.Fprintln(stderr, "deadair: select a saved instance with --instance NAME")
			printParagraph(stderr, "  ", "Available: "+strings.Join(names, ", "))
			return report.ExitError
		}
	} else if *instance != "" && *instance != r.Instance {
		fmt.Fprintln(stderr, "deadair: this report does not contain the requested instance")
		return report.ExitError
	}
	ruleView := terminalView{w: stdout}
	if *rule != "" {
		if *links {
			ruleView.colors = supportsColor(stdout)
		} else if interactiveOutput(stdout) {
			ruleView = newTerminalView(stdout)
		}
	}
	printHeaderLine := func(line string) {
		if ruleView.width > 0 {
			ruleView.heading(line, "", "")
		} else {
			fmt.Fprintln(stdout, line)
		}
	}
	headerPrinted := false
	printHeader := func() {
		if headerPrinted {
			return
		}
		headerPrinted = true
		if r.Instance != "" && (saved.SchemaVersion == report.FleetReportSchemaVersion || !strings.EqualFold(r.Instance, r.Backend)) {
			printHeaderLine("Instance: " + terminalText(r.Instance))
		}
		if !r.GeneratedAt.IsZero() {
			printHeaderLine("Saved scan · " + terminalText(r.Backend) + " · " + r.GeneratedAt.UTC().Format("2 Jan 2006, 15:04 UTC"))
		}
	}
	found := false
	var suggestions []string
	if filters == 0 && !*all && !*verbose && !*links {
		if r.Backend == "" && r.GeneratedAt.IsZero() && len(r.SourceImpacts)+len(r.Producers)+len(r.DeadDetections)+len(r.UnmappedRules)+len(r.RemoteRules)+len(r.ImpairedDetections) == 0 {
			fmt.Fprintln(stderr, "deadair: no scan evidence in this report")
			return report.ExitError
		}
		if interactiveOutput(stdout) {
			printTerminalOverview(stdout, r, fs.Arg(0), *instance)
			return report.ExitHealthy
		}
		printHeader()
		printSavedOverview(stdout, r)
		return report.ExitHealthy
	}
	if *rule != "" {
		found, suggestions = inspectRules(ruleView, printHeader, r, *rule, *links)
	} else {
		exact := false
		var sourceView terminalView
		var expandSource string
		if *source != "" && !*links && interactiveOutput(stdout) {
			sourceView = newTerminalView(stdout)
			if !*verbose {
				expandSource = sourceReaderExpansion(r.SourceImpacts, fs.Arg(0), *instance, *source, sourceView.width)
			}
		}
		renderSource := func(item report.SourceImpact) {
			if sourceView.w != nil {
				if expandSource == "" {
					printTerminalSource(sourceView, r, item)
				} else {
					printTerminalSourceReaders(sourceView, r, item, expandSource)
				}
			} else {
				printHeader()
				printSourceImpact(stdout, item, 0, *links)
			}
		}
		if *producer == "" {
			for _, item := range r.SourceImpacts {
				if *source == "" || item.Source == *source {
					renderSource(item)
					found, exact = true, true
				}
			}
			if !exact && *source != "" {
				for _, item := range r.SourceImpacts {
					if strings.EqualFold(item.Source, *source) {
						renderSource(item)
						found = true
					}
				}
				if !found {
					needle := strings.ToLower(*source)
					for _, item := range r.SourceImpacts {
						if strings.Contains(strings.ToLower(item.Source), needle) && len(suggestions) < 5 {
							suggestions = append(suggestions, terminalText(item.Source))
						}
					}
				}
			}
		}
		feedHeading := false
		for _, item := range r.ProducerInvestigations() {
			if *source != "" {
				if item.Source == *source || (!exact && strings.EqualFold(item.Source, *source)) {
					if sourceView.w != nil {
						if !feedHeading {
							if !found {
								sourceView.header("", "", item.Source, terminalContext(r, scanTimeUTC(r)))
							}
							sourceView.section("Expected feeds", "")
							feedHeading = true
						}
						printSourceFeed(sourceView, item)
					} else {
						printHeader()
						printFeedBrief(stdout, item, true)
					}
					found = true
				}
			} else if *producer == "" || strings.EqualFold(item.ID, *producer) {
				if *producer != "" && !*links && interactiveOutput(stdout) {
					printTerminalFeedDetail(stdout, r, item)
				} else {
					printHeader()
					printProducerInvestigation(stdout, item, true, *links)
				}
				found = true
			} else if len(suggestions) < 5 && strings.Contains(strings.ToLower(item.ID), strings.ToLower(*producer)) {
				suggestions = append(suggestions, terminalText(item.ID))
			}
		}
	}
	if filters == 0 && r.SentinelSignalCount() > 0 {
		printHeader()
		printSentinelSignals(stdout, r, len(r.RuleSourceFreshness)+len(r.SummaryRuleRuns))
		found = true
	}
	if !found {
		fmt.Fprintln(stderr, "deadair: no matching investigation record; check the name or create a new scan report")
		if len(suggestions) > 0 {
			printParagraph(stderr, "  ", "Matching names: "+strings.Join(suggestions, ", "))
		}
		return report.ExitError
	}
	return 0
}

func sourceReaderExpansion(sources []report.SourceImpact, path, instance, name string, width int) string {
	exact, folded := 0, 0
	selected := name
	for _, source := range sources {
		switch {
		case source.Source == name:
			exact++
		case strings.EqualFold(source.Source, name):
			folded++
			selected = source.Source
		}
	}
	switch {
	case exact == 1:
		selected = name
	case exact > 0 || folded != 1:
		return ""
	}
	command := inspectCommand(path, instance, "--verbose --source", selected)
	if terminalColumns(command) > width {
		command = inspectCommand(path, instance, "-v --source", selected)
	}
	return command
}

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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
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

func ruleFreshnessNote(evidence backend.EvidenceStatus, status string, ageSeconds float64, lowerBound bool, detail, event string) string {
	if evidence != "" && evidence != backend.EvidenceAssessed {
		note := "freshness " + string(evidence)
		if detail != "" {
			note += " · " + detail
		}
		return note
	}
	if status == "" || status == "unknown" {
		return "freshness unknown"
	}
	if ageSeconds <= 0 {
		return status
	}
	if lowerBound {
		return fmt.Sprintf("%s, no %s observed for at least %s", status, event, humanDuration(ageSeconds))
	}
	return fmt.Sprintf("%s, latest %s is %s old", status, event, humanDuration(ageSeconds))
}

func freshnessClockLabel(basis backend.FreshnessBasis) string {
	switch basis {
	case backend.FreshnessIngestionFallback:
		return "event.ingested with @timestamp fallback"
	case backend.FreshnessUnsupported:
		return "unsupported timestamp override"
	}
	return strings.ReplaceAll(string(basis), "_", " ")
}

func freshnessEventLabel(basis backend.FreshnessBasis) string {
	if basis == backend.FreshnessIngestionFallback {
		return "matching timestamp"
	}
	if basis == backend.FreshnessIngestionTime {
		return "arrival"
	}
	return "event"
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

func printInvestigationHeading(v terminalView, left, leftTone, separator, right, rightTone string) {
	left, right = terminalText(left), terminalText(right)
	fmt.Fprintln(v.w)
	if v.width == 0 || terminalColumns(left)+terminalColumns(separator)+terminalColumns(right) <= v.width {
		fmt.Fprintln(v.w, applyColor(v.colors, leftTone, left)+separator+applyColor(v.colors, rightTone, right))
		return
	}
	v.heading(left, leftTone, "")
	v.heading(right, rightTone, "")
}

func printInvestigationParagraph(v terminalView, value string) {
	if v.width == 0 {
		printParagraph(v.w, "  ", value)
		return
	}
	value = terminalText(value)
	indent := min(2, v.width-1)
	if strings.HasPrefix(value, "deadair ") || strings.HasPrefix(value, "./deadair ") {
		indent = min(indent, max(0, v.width-terminalColumns(value)))
		fmt.Fprintln(v.w, strings.Repeat(" ", indent)+value)
		return
	}
	for _, word := range strings.Fields(value) {
		if columns := terminalColumns(word); columns <= v.width {
			indent = min(indent, v.width-columns)
		}
	}
	for _, line := range terminalWrap(value, v.width-indent) {
		fmt.Fprintln(v.w, strings.Repeat(" ", indent)+line)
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

func terminalText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value)
}

func findingSubject(f report.Finding) string {
	if (f.Class == report.FindingProducerStale || f.Class == report.FindingSummaryPipeline) && f.Dependency != "" {
		return terminalText(f.Dependency + " · " + f.Source)
	}
	if f.Source != "" {
		return terminalText(f.Source)
	}
	return terminalText(f.RuleName)
}

func printSourceImpact(w io.Writer, s report.SourceImpact, limit int, links bool) {
	status := s.Status
	if len(s.MissingFields) > 0 {
		status = "missing fields"
	} else if s.Schema != nil && s.Schema.Status == "drift" {
		status = "schema changed"
	} else if s.Volume != nil && s.Volume.Status == "low" {
		status = "volume below baseline"
	} else if s.Status == "ok" && s.FirstCheck != "" {
		status = "delayed"
	}
	fmt.Fprintf(w, "\n%s — %s\n", color(w, toneNeutral, terminalText(s.Source)), color(w, observationColor(status), terminalText(status)))
	for _, o := range s.Freshness {
		printObservation(w, o)
	}
	if len(s.MissingFields) > 0 {
		printParagraph(w, "  ", "Missing declared fields: "+strings.Join(s.MissingFields, ", "))
	}
	if lag := s.IngestLag; lag != nil && lag.Status == "assessed" {
		fmt.Fprintf(w, "  Ingest lag: p95 %s · max %s (%s)\n", humanDuration(lag.P95Seconds), humanDuration(lag.MaxSeconds), countLabel(lag.SampleCount, "paired event", "paired events"))
	}
	if s.Volume != nil && s.Volume.Status == "low" {
		fmt.Fprintf(w, "  Volume: %.1f events/hour; baseline %.1f (%s)\n", s.Volume.RatePerHour, s.Volume.BaselineMean, countLabel(s.Volume.SampleCount, "sample", "samples"))
	}
	if s.Schema != nil && s.Schema.Status == "drift" {
		if len(s.Schema.Removed) > 0 {
			printParagraph(w, "  ", "Removed fields: "+strings.Join(s.Schema.Removed, ", "))
		}
		if len(s.Schema.Added) > 0 {
			printParagraph(w, "  ", "Added fields: "+strings.Join(s.Schema.Added, ", "))
		}
		for _, field := range s.Schema.TypeChanged {
			printParagraph(w, "  ", "Changed type: "+field.Name+" ("+strings.Join(field.Before, ", ")+" → "+strings.Join(field.After, ", ")+")")
		}
	}
	if s.Owner != "" {
		fmt.Fprintf(w, "  Owner: %s\n", terminalText(s.Owner))
	}
	fmt.Fprintf(w, "  %s:\n", countLabel(len(s.Detections), "enabled detection reads this source", "enabled detections read this source"))
	printConsumers(w, s.Detections, limit, links)
	if s.FirstCheck != "" {
		printParagraph(w, "  ", s.FirstCheck)
	}
	if links && s.Runbook != "" {
		fmt.Fprintf(w, "  Runbook: %s\n", terminalText(s.Runbook))
	}
	if links && s.URL != "" {
		fmt.Fprintf(w, "  Source: %s\n", terminalText(s.URL))
	}
}

func printObservation(w io.Writer, o report.SourceObservation) {
	basis := freshnessClockLabel(o.Clock())
	var line strings.Builder
	fmt.Fprintf(&line, "%s: %s", terminalText(basis), terminalText(o.FreshnessStatus))
	if o.AgeSeconds > 0 {
		prefix := ""
		if o.AgeLowerBound {
			prefix = "at least "
		}
		event := freshnessEventLabel(o.Clock())
		fmt.Fprintf(&line, ", %s%s since the last %s", prefix, humanDuration(o.AgeSeconds), event)
	}
	if o.ExpectedDowntime {
		fmt.Fprint(&line, " (maintenance; alert suppressed)")
	}
	var wrapped strings.Builder
	printParagraph(&wrapped, "  ", line.String())
	status := terminalText(o.FreshnessStatus)
	// Colour the status, not the timestamps and other evidence beside it.
	text := strings.Replace(wrapped.String(), ": "+status, ": "+color(w, sourceClockTone(o), status), 1)
	fmt.Fprint(w, text)
	if o.Status != "assessed" && o.Detail != "" {
		printParagraph(w, "    ", o.Detail)
	}
}

func consumerStatus(status string) string {
	switch status {
	case "cannot_fire":
		return "cannot fire"
	case "impaired":
		return "reduced visibility"
	case "unassessed":
		return "assessment incomplete"
	default:
		return "reads this source"
	}
}

func printConsumers(w io.Writer, rules []report.SourceConsumer, limit int, links bool) {
	for i, d := range rules {
		if limit > 0 && i >= limit {
			fmt.Fprintf(w, "    … %d more in the saved report\n", len(rules)-i)
			break
		}
		printParagraph(w, "    ", fmt.Sprintf("[%s] %s — %s", d.Severity, d.Name, consumerStatus(d.Status)))
		if links && d.URL != "" {
			fmt.Fprintf(w, "      %s\n", terminalText(d.URL))
		}
	}
}

func printProducer(w io.Writer, p report.ProducerHealth, detail, links bool) {
	fmt.Fprintf(w, "\n%s · %s\n", color(w, toneNeutral, terminalText(p.ID)), terminalText(p.Source))
	printObservation(w, p.Observation)
	fmt.Fprintf(w, "  Expected at least once every %s", humanDuration(p.MaxStaleSeconds))
	if p.Comparison != nil {
		fmt.Fprintf(w, " by %s\n", terminalText(freshnessClockLabel(p.Observation.Basis)))
		c := *p.Comparison
		printParagraph(w, "  ", fmt.Sprintf("Comparison only · %s · %s", freshnessClockLabel(c.Basis),
			ruleFreshnessNote(c.Status, c.FreshnessStatus, c.AgeSeconds, c.AgeLowerBound, c.Detail, freshnessEventLabel(c.Basis))))
	} else {
		fmt.Fprintln(w)
	}
	if field := p.FieldPresence; field != nil {
		printParagraph(w, "  ", "Advisory · "+field.FieldSummary())
		if detail && field.Detail != "" {
			printParagraph(w, "    ", field.Detail)
		}
	}
	if p.Owner != "" {
		fmt.Fprintf(w, "  Owner: %s\n", terminalText(p.Owner))
	}
	if len(p.ConfirmedDetections) > 0 {
		fmt.Fprintf(w, "  %s:\n", countLabel(len(p.ConfirmedDetections), "detection filters on this feed", "detections filter on this feed"))
	} else if detail && len(p.OtherTableConsumers) == 0 {
		fmt.Fprintln(w, "  No rule dependency on this feed was confirmed.")
	}
	for i, rule := range p.ConfirmedDetections {
		if !detail && i == 3 {
			fmt.Fprintf(w, "    %d more in the saved report\n", len(p.ConfirmedDetections)-i)
			break
		}
		line := fmt.Sprintf("[%s] %s", rule.Severity, rule.Name)
		if rule.Basis != "" {
			line += " · " + freshnessClockLabel(rule.Clock())
		}
		printParagraph(w, "    ", line)
		if links && rule.URL != "" {
			fmt.Fprintf(w, "      %s\n", terminalText(rule.URL))
		}
	}
	if len(p.OtherTableConsumers) > 0 {
		printParagraph(w, "  ", countLabel(len(p.OtherTableConsumers), "other detection reads this source.", "other detections read this source.")+" Feed dependency unconfirmed.")
		if detail {
			printConsumers(w, p.OtherTableConsumers, 0, false)
		}
	}
	if links && p.Runbook != "" {
		fmt.Fprintf(w, "  Runbook: %s\n", terminalText(p.Runbook))
	}
}

func printProducerInvestigation(w io.Writer, p report.ProducerInvestigation, detail, links bool) {
	printProducer(w, p.ProducerHealth, detail, links)
	if t := p.Table; t != nil && (detail || p.Observation.FreshnessStatus != t.FreshnessStatus) {
		printParagraph(w, "  ", fmt.Sprintf("Whole source · %s · %s", freshnessClockLabel(t.Clock()),
			ruleFreshnessNote(t.Status, t.FreshnessStatus, t.AgeSeconds, t.AgeLowerBound, "", freshnessEventLabel(t.Basis))))
	}
	if p.Explanation != "" {
		printParagraph(w, "  ", p.Explanation)
	}
	if p.Check != "" {
		printParagraph(w, "  ", p.Check)
	}
	if p.Recovery != nil {
		printParagraph(w, "  ", "Recovery confirmed · "+p.Recovery.ID)
	}
	if p.Finding != nil && detail {
		state := "Observed"
		switch {
		case p.Finding.Suppressed:
			state = "Suppressed"
		case p.Finding.Accepted != nil && p.Finding.Accepted.Status == "active":
			state = "Accepted"
		case p.Finding.Gates:
			state = "Gated"
		}
		printParagraph(w, "  ", state+" · "+p.Finding.ID)
	}
}

// Wrap prose without truncating identifiers or breaking copyable native URLs.
func printParagraph(w io.Writer, indent, value string) {
	printStyledParagraph(w, indent, value, "")
}

func printStyledParagraph(w io.Writer, indent, value, code string) {
	line := indent
	for _, word := range strings.Fields(terminalText(value)) {
		if line != indent && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > 78 {
			fmt.Fprintln(w, color(w, code, line))
			line = indent
		}
		if line != indent {
			line += " "
		}
		line += word
	}
	fmt.Fprintln(w, color(w, code, line))
}

func observationColor(status string) string {
	switch status {
	case "ok", "current":
		return toneGood
	case "maintenance":
		return toneNeutral
	default:
		return toneWarning
	}
}

func sourceClockTone(o report.SourceObservation) string {
	if o.Status != backend.EvidenceAssessed {
		return toneWarning
	}
	if o.ExpectedDowntime {
		return toneNeutral
	}
	return observationColor(o.FreshnessStatus)
}

func printInvestigationSummary(w io.Writer, r *report.Report) {
	allowed := candidateSources(r)
	shown := 0
	for _, s := range r.SourceImpacts {
		if allowed != nil && !allowed[s.Source] {
			continue
		}
		if s.FirstCheck == "" && !(s.Status == "unknown" && len(s.Detections) > 0) {
			continue
		}
		if shown == 5 {
			fmt.Fprintln(w, "  More sources are listed in the saved report.")
			break
		}
		if shown == 0 {
			visualHeading(w, toneNeutral, "Sources to investigate", 0)
		}
		detail := s.Status
		if len(s.MissingFields) > 0 {
			detail = "missing fields: " + strings.Join(s.MissingFields, ", ")
		} else if s.Schema != nil && s.Schema.Status == "drift" {
			detail = "field schema changed"
		} else if s.Volume != nil && s.Volume.Status == "low" {
			detail = "volume below baseline"
		} else if s.IngestLag != nil && s.IngestLag.Status == "assessed" && s.IngestLag.P95Seconds > 0 && s.Status == "ok" {
			detail = "source p95 lag " + humanDuration(s.IngestLag.P95Seconds) + " · " + countLabel(s.IngestLag.SampleCount, "paired event", "paired events")
		} else if s.Status == "unknown" {
			detail = "freshness unverified"
		}
		printParagraph(w, "  ", s.Source+" · "+detail)
		shown++
	}
}

func printSavedReport(w io.Writer, path string, canInspect bool) {
	if path == "" {
		return
	}
	if cmd := inspectCommand(path, "", "", ""); canInspect && cmd != "" {
		fmt.Fprintln(w, color(w, toneAction, "Inspect: "+cmd))
		return
	}
	fmt.Fprintf(w, "Saved JSON: %s\n", terminalText(path))
}

// Only suggest commands whose arguments are safe in common Unix and Windows
// shells. Other filenames remain visible without inviting a misleading paste.
func commandPath(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	for _, c := range path {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("/._:- ", c) {
			continue
		}
		return "", false
	}
	if strings.ContainsRune(path, ' ') {
		return `"` + path + `"`, true
	}
	return path, true
}
