// Package cli wires the deadair commands. Secrets come from the environment
// or a file, never from argv (argv leaks in process listings).
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	backendpkg "github.com/alephnull-sh/deadair/internal/backend"
	redactpkg "github.com/alephnull-sh/deadair/internal/redact"
	"github.com/alephnull-sh/deadair/internal/report"
	"github.com/alephnull-sh/deadair/internal/state"
)

// Version is stamped at build time via -ldflags.
var Version = "dev"

func init() {
	info, ok := debug.ReadBuildInfo()
	Version = versionFromBuildInfo(Version, info, ok)
}

func versionFromBuildInfo(stamped string, info *debug.BuildInfo, ok bool) string {
	if stamped != "" && stamped != "dev" {
		return stamped
	}
	fallback := stamped
	if fallback == "" {
		fallback = "dev"
	}
	if !ok || info == nil || info.Main.Path != "github.com/alephnull-sh/deadair" {
		return fallback
	}
	if info.Main.Version == "" || info.Main.Version == "(devel)" {
		return fallback
	}
	return info.Main.Version
}

// printHelp writes the top-level help. Shown on bare invocation (exit 0, per
// CLI convention: typing the program name is a request for orientation, not
// an error).
func printHelp(w io.Writer) {
	h := func(s string) string { return color(w, "1", s) }
	fmt.Fprintf(w, "%s · Check the logs your detections rely on\n\n", h("deadair"))
	fmt.Fprintln(w, "Find missing inputs, late events and quiet feeds in a busy source.")
	fmt.Fprintln(w, "Read-only scans for Microsoft Sentinel, Elastic and OpenSearch.")
	fmt.Fprintf(w, "\n%s\n", h("USAGE"))
	fmt.Fprintln(w, "  deadair <command> [flags]")
	fmt.Fprintf(w, "\n%s\n", h("COMMANDS"))
	fmt.Fprintln(w, "  setup     print least-privilege credential setup for a backend")
	fmt.Fprintln(w, "  check     verify readiness for a live scan")
	fmt.Fprintln(w, "  scan      check installed detections or a candidate rule file")
	fmt.Fprintln(w, "  suggest   draft feed checks from recent activity in one source")
	fmt.Fprintln(w, "  inspect   trace a saved result to a rule, source or expected feed")
	fmt.Fprintln(w, "  diff      compare saved reports for regressions and recoveries")
	fmt.Fprintln(w, "  serve     run periodic scans and export Prometheus metrics")
	fmt.Fprintln(w, "  tune      suggest baseline settings from accumulated state")
	fmt.Fprintln(w, "  version   print version")
	fmt.Fprintf(w, "\n%s\n", h("GET STARTED"))
	fmt.Fprintln(w, "  deadair setup <backend>  # elastic, opensearch, or sentinel")
	fmt.Fprintln(w, "  deadair check")
	fmt.Fprintln(w, "  deadair scan --json-out report.json")
	fmt.Fprintln(w, "  deadair inspect report.json")
	if os.Getenv("DEADAIR_ES_URL") != "" {
		fmt.Fprintln(w, "\nconfigured: elastic")
	} else if os.Getenv("DEADAIR_OPENSEARCH_URL") != "" {
		fmt.Fprintln(w, "\nconfigured: opensearch")
	} else if strings.EqualFold(os.Getenv("DEADAIR_BACKEND"), "sentinel") && os.Getenv("DEADAIR_SENTINEL_WORKSPACE") != "" {
		fmt.Fprintln(w, "\nconfigured: sentinel")
	}
	fmt.Fprintf(w, "\nRun \"deadair <command> -h\" for flags.\n%s\n", usageGuideURL)
}

var commands = []string{"scan", "serve", "check", "diff", "inspect", "suggest", "tune", "setup", "version", "help"}

// suggestCommand returns the closest command name, or "" if nothing is close.
func suggestCommand(input string) string {
	best, bestDist := "", 3 // suggest only within edit distance 2
	for _, c := range commands {
		if d := editDistance(input, c); d < bestDist {
			best, bestDist = c, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return 0
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "suggest":
		return runSuggest(args[1:], stdout, stderr)
	case "tune":
		return runTune(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "setup":
		return runSetup(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, Version)
		return 0
	case "help", "-h", "--help":
		printHelp(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "deadair: unknown command %q\n", args[0])
		if s := suggestCommand(args[0]); s != "" {
			fmt.Fprintf(stderr, "did you mean %q?\n", s)
		}
		fmt.Fprintln(stderr, `run "deadair" for the command list`)
		return report.ExitError
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { scanUsage(stderr) }
	var o connOpts
	addBackendFlags(fs, &o)
	addAssessmentFlags(fs, &o)
	jsonOut := fs.Bool("json", false, "print the full JSON report to stdout")
	verbose := fs.Bool("verbose", false, "expand terminal findings and coverage details")
	jsonFile := fs.String("json-out", "", "write the JSON report to a file (created 0600 on POSIX)")
	legacyOutFile := fs.String("out", "", "deprecated alias for --json-out")
	htmlFile := fs.String("html-out", "", "write a static HTML report to a file (created 0600 on POSIX)")
	sarifFile := fs.String("sarif-out", "", "write a SARIF v2.1.0 report to a file (created 0600 on POSIX)")
	githubSummaryFile := fs.String("github-summary-out", "", "write a GitHub Actions Markdown summary to a file")
	githubOutputsFile := fs.String("github-outputs", "", "write structured GitHub Actions step outputs to a file")
	githubAnnotations := fs.Bool("github-annotations", false, "emit GitHub Actions workflow annotations to stdout")
	discloseCandidatePathsFlag := fs.Bool("disclose-candidate-paths", false, "include workspace-relative candidate paths in SARIF, GitHub summaries, and annotations independently of --redact")
	redactNames := fs.Bool("redact", false, "replace sensitive names with HMAC pseudonyms")
	redactKeyFile := fs.String("redact-key-file", os.Getenv("DEADAIR_REDACT_KEY_FILE"), "read the HMAC redaction key from a file")
	fs.Func("rule", "evaluate a backend-native candidate rule file or directory; repeatable", func(value string) error {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("rule file or directory must not be blank")
		}
		return o.ruleFiles.Set(value)
	})
	if parsed, code := parseFlags(fs, args); !parsed {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "deadair: scan does not accept positional arguments: %q\n", fs.Arg(0))
		return report.ExitError
	}
	if *jsonFile != "" && *legacyOutFile != "" {
		fmt.Fprintln(stderr, "deadair: use either --json-out or --out, not both")
		return report.ExitError
	}
	outFile := *jsonFile
	if outFile == "" {
		outFile = *legacyOutFile
	}
	if err := validateScanOptions(o, *htmlFile); err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	if err := validateGitHubScanOptions(o, *githubSummaryFile, *githubOutputsFile, *githubAnnotations, *jsonOut); err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	redactionEnabled := *redactNames || *redactKeyFile != ""
	disclosePathsSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "disclose-candidate-paths" {
			disclosePathsSet = true
		}
	})
	discloseCandidatePaths := !redactionEnabled
	if disclosePathsSet {
		discloseCandidatePaths = *discloseCandidatePathsFlag
	}
	redactor, err := loadRedactor(redactionEnabled, *redactKeyFile)
	if err != nil {
		printProtectedError(stderr, redactionEnabled, "redaction setup failed; check key file access and use a random key of at least 32 bytes", err)
		return report.ExitError
	}
	if o.policyFile != "" {
		if _, err := report.LoadPolicy(o.policyFile, time.Now().UTC()); err != nil {
			printProtectedError(stderr, redactionEnabled, "policy could not be loaded or validated", err)
			return report.ExitError
		}
	}

	insts, err := o.resolveInstances(stderr)
	if err != nil {
		printProtectedError(stderr, redactionEnabled, "scan target configuration could not be loaded", err)
		return report.ExitError
	}
	if o.hasCandidateRules() {
		for _, inst := range insts {
			if _, ok := inst.backend.(backendpkg.CandidateParser); !ok {
				fmt.Fprintf(stderr, "deadair: --rule is unavailable for backend %q; it has no candidate parser\n", inst.backend.Name())
				return report.ExitError
			}
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, o.timeout*time.Duration(len(insts)))
	defer cancelTimeout()
	var stderrMu sync.Mutex
	run := func(inst fleetInstance, io connOpts) (scanResult, error) {
		if !*jsonOut && interactiveOutput(stdout) && interactiveOutput(stderr) {
			stderrMu.Lock()
			fmt.Fprintf(stderr, "Scanning %s (read-only)…\n", terminalText(inst.backend.Name()))
			stderrMu.Unlock()
		}
		sctx, cancel := context.WithTimeout(ctx, io.timeout)
		defer cancel()
		return scanOnce(sctx, inst.backend, io, inst.name, inst.targetID)
	}

	if o.fleetFile != "" {
		f, commits := scanFleet(insts, o, run)
		if redactionEnabled {
			f.RedactWith(redactor)
		}
		if outFile != "" {
			if err := f.Write(outFile); err != nil {
				printProtectedError(stderr, redactionEnabled, "report output could not be written", err)
				return report.ExitError
			}
		}
		if *sarifFile != "" {
			var locs map[string]report.RuleLocation
			if len(commits) > 0 {
				locs = resolveRuleLocations(commits[0].ruleLocations, redactor, discloseCandidatePaths)
			}
			if err := f.WriteSARIFWithOptions(*sarifFile, report.SARIFOptions{
				RuleSourceLocations:    locs,
				DiscloseCandidatePaths: discloseCandidatePaths,
			}); err != nil {
				printProtectedError(stderr, redactionEnabled, "SARIF output could not be written", err)
				return report.ExitError
			}
		}
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(f); err != nil {
				printProtectedError(stderr, redactionEnabled, "report output failed", err)
				return report.ExitError
			}
		} else {
			printFleetSummary(stdout, f)
		}
		for _, c := range commits {
			if err := c.commitState(); err != nil {
				printProtectedError(stderr, redactionEnabled, "state could not be saved", err)
				return report.ExitError
			}
		}
		if !*jsonOut && !redactionEnabled {
			printSavedReport(stdout, outFile, false)
		}
		if o.hasCandidateRules() {
			return f.CandidateExitCode()
		}
		return f.ExitCode()
	}

	res, err := run(insts[0], o)
	if err != nil {
		if redactionEnabled {
			fmt.Fprintf(stderr, "deadair: scan failed: %s\n", report.SanitizeScanError(err.Error()))
		} else {
			fmt.Fprintf(stderr, "deadair: scan failed: %v\n", err)
		}
		if s := err.Error(); strings.Contains(s, "401") || strings.Contains(s, "403") {
			fmt.Fprintln(stderr, "deadair: hint: the credential was rejected — check the key and its role (`deadair setup` shows the expected privileges)")
		}
		return report.ExitError
	}
	res.report.Instance = insts[0].name
	r := res.report
	if redactionEnabled {
		r.RedactWith(redactor)
	}
	ruleLocs := resolveRuleLocations(res.ruleLocations, redactor, discloseCandidatePaths)
	if outFile != "" {
		if err := r.Write(outFile); err != nil {
			printProtectedError(stderr, redactionEnabled, "report output could not be written", err)
			return report.ExitError
		}
	}
	if *htmlFile != "" {
		if err := r.WriteHTML(*htmlFile); err != nil {
			printProtectedError(stderr, redactionEnabled, "HTML output could not be written", err)
			return report.ExitError
		}
	}
	if *sarifFile != "" {
		if err := r.WriteSARIFWithOptions(*sarifFile, report.SARIFOptions{
			RuleSourceLocations:    ruleLocs,
			DiscloseCandidatePaths: discloseCandidatePaths,
		}); err != nil {
			printProtectedError(stderr, redactionEnabled, "SARIF output could not be written", err)
			return report.ExitError
		}
	}
	ghOpts := report.GitHubOptions{
		RuleSourceLocations:    ruleLocs,
		DiscloseCandidatePaths: discloseCandidatePaths,
		ReportPath:             outFile,
		SARIFPath:              *sarifFile,
		HTMLPath:               *htmlFile,
	}
	if *githubSummaryFile != "" {
		if err := r.WriteGitHubSummary(*githubSummaryFile, ghOpts); err != nil {
			printProtectedError(stderr, redactionEnabled, "GitHub summary output could not be written", err)
			return report.ExitError
		}
	}
	if *githubOutputsFile != "" {
		if err := r.WriteGitHubOutputs(*githubOutputsFile, ghOpts); err != nil {
			printProtectedError(stderr, redactionEnabled, "GitHub outputs file could not be written", err)
			return report.ExitError
		}
	}
	hinted := false
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			printProtectedError(stderr, redactionEnabled, "report output failed", err)
			return report.ExitError
		}
	} else {
		savedPath := ""
		if !redactionEnabled {
			savedPath = outFile
		}
		hinted = printSummary(stdout, r, savedPath, *verbose)
		if *githubAnnotations {
			for _, line := range r.GitHubAnnotations(ghOpts) {
				fmt.Fprintln(stdout, line)
			}
		}
	}
	if err := res.commitState(); err != nil {
		printProtectedError(stderr, redactionEnabled, "state could not be saved", err)
		return report.ExitError
	}
	if !*jsonOut && !redactionEnabled && !hinted {
		printSavedReport(stdout, outFile, len(r.SourceImpacts)+len(r.Producers) > 0)
	}
	return r.ExitCode()
}

func resolveRuleLocations(raw map[string]report.RuleLocation, redactor *redactpkg.Redactor, disclose bool) map[string]report.RuleLocation {
	if len(raw) == 0 || !disclose {
		return nil
	}
	if redactor == nil {
		return raw
	}
	out := make(map[string]report.RuleLocation, len(raw))
	for rawID, loc := range raw {
		out[redactor.Value("rule", rawID)] = loc
	}
	return out
}

func validateScanOptions(o connOpts, htmlFile string) error {
	if o.fleetConcurrency < 1 {
		return fmt.Errorf("--fleet-concurrency must be at least 1")
	}
	if o.schemaTrack && o.stateFile == "" {
		return fmt.Errorf("--schema requires --state-file")
	}
	if o.fleetFile != "" && htmlFile != "" {
		return fmt.Errorf("--html-out is available only for single-instance scans")
	}
	if o.fleetFile != "" && o.instanceName != "" {
		return fmt.Errorf("--instance-name cannot be combined with --fleet; fleet instances already have names")
	}
	return nil
}

func validateGitHubScanOptions(o connOpts, githubSummaryFile, githubOutputsFile string, githubAnnotations, jsonOut bool) error {
	if o.fleetFile != "" && (githubSummaryFile != "" || githubOutputsFile != "" || githubAnnotations) {
		return fmt.Errorf("--github-summary-out, --github-outputs, and --github-annotations are available only for single-instance scans")
	}
	if githubAnnotations && jsonOut {
		return fmt.Errorf("--github-annotations cannot be combined with --json")
	}
	return nil
}

func loadRedactor(enabled bool, keyFile string) (*redactpkg.Redactor, error) {
	if !enabled {
		return nil, nil
	}
	if keyFile == "" {
		return redactpkg.Default(), nil
	}
	redactor, err := redactpkg.Load(keyFile)
	if err != nil {
		return nil, err
	}
	return redactor, nil
}

func printProtectedError(w io.Writer, protected bool, safeMessage string, err error) {
	if protected {
		fmt.Fprintf(w, "deadair: %s\n", safeMessage)
		return
	}
	fmt.Fprintf(w, "deadair: %v\n", err)
}

func printSummary(w io.Writer, r *report.Report, savedPath string, verbose bool) bool {
	if interactiveOutput(w) {
		if verbose {
			printVisualSummary(w, r)
			return false
		}
		return renderOverview(w, r, savedPath, "", true)
	}
	if !verbose {
		if shown, hinted := renderRankedOverview(w, r, savedPath, "", true); shown {
			return hinted
		}
	}
	printPlainSummary(w, r)
	return false
}

func printPlainSummary(w io.Writer, r *report.Report) {
	s := r.Summary
	visibleUnmapped := r.VisibleUnmappedRules()
	printScanHeading(w, r)
	printFeedSummary(w, r)
	if len(r.DeadDetections) > 0 {
		if r.ExitCode() == report.ExitError {
			visualHeading(w, toneFailure, "Cannot fire", len(r.DeadDetections))
		}
		for i, d := range r.DeadDetections {
			// severity-sorted, so the cut tail is always the least severe
			if i >= 15 {
				fmt.Fprintf(w, "  … and %d more (use --json for the full list)\n", s.DeadDetections-15)
				break
			}
			printParagraph(w, "  ", fmt.Sprintf("[%s] %s — %s", d.Severity, d.Name, strings.Join(visualDeadEvidence(d), " · ")))
		}
	}
	if len(r.ImpairedDetections) > 0 {
		if !strings.HasSuffix(terminalFindingHeadline(r), "reduced visibility") {
			visualHeading(w, toneWarning, "Reduced visibility", len(r.ImpairedDetections))
		}
		for i, d := range r.ImpairedDetections {
			if i >= 15 {
				fmt.Fprintf(w, "  … and %d more (use --json for the full list)\n", s.ImpairedDetections-15)
				break
			}
			printParagraph(w, "  ", fmt.Sprintf("[%s] %s — %s", d.Severity, d.Name, strings.Join(visualImpairmentEvidence(d), " · ")))
		}
	}
	if len(r.SourceImpacts) > 0 || len(r.Producers) > 0 {
		printInvestigationSummary(w, r)
	} else {
		printPlainSourceFindings(w, sourceAttentionItems(r))
	}
	if len(r.PartialInputCoverage) > 0 {
		verb := "are"
		if s.PartialInputs == 1 {
			verb = "is"
		}
		fmt.Fprintf(w, "\npartial input coverage: %s %s missing while the combined rule input still resolves\n",
			countLabel(s.PartialInputs, "selector", "selectors"), verb)
		for i, coverage := range r.PartialInputCoverage {
			if i >= 10 {
				fmt.Fprintf(w, "  … and %d more (use --json for the full list)\n", s.PartialInputs-10)
				break
			}
			dependency := coverage.Selector
			if dependency == "" {
				dependency = coverage.Expression
			}
			fmt.Fprintf(w, "  [%s] %s — missing selector: %s\n", terminalText(coverage.Severity), terminalText(coverage.RuleName), terminalText(dependency))
		}
	}
	if len(visibleUnmapped) > 0 || len(r.RemoteRules) > 0 {
		fmt.Fprintf(w, "\ninput assessment: %s, %s; these are not treated as dead\n",
			countLabel(len(visibleUnmapped), "unmapped rule", "unmapped rules"), countLabel(len(r.RemoteRules), "remote rule", "remote rules"))
		shown := 0
		for _, rule := range visibleUnmapped {
			if shown >= 10 {
				break
			}
			fmt.Fprintf(w, "  [%s] %s — %s", terminalText(rule.Severity), terminalText(rule.Name), terminalText(string(rule.AssessmentStatus)))
			if rule.Detail != "" {
				fmt.Fprintf(w, ": %s", terminalText(rule.Detail))
			}
			fmt.Fprintln(w)
			shown++
		}
		for _, rule := range r.RemoteRules {
			if shown >= 10 {
				break
			}
			fmt.Fprintf(w, "  [%s] %s — remote dependency\n", terminalText(rule.Severity), terminalText(rule.Name))
			shown++
		}
	}
	printSentinelSignals(w, r, 10)
	if s.UnusedTelemetryAssessment == report.UnusedAssessmentUnavailable && !strings.EqualFold(r.Backend, "sentinel") {
		fmt.Fprintf(w, "\nunused telemetry: not assessed because %s\n", terminalText(s.UnusedTelemetryExplanation()))
	} else if s.UnusedSources > 0 {
		fmt.Fprintf(w, "\nunused telemetry: %s, %s stored with no enabled detection reading it\n",
			countLabel(s.UnusedSources, "source", "sources"), humanBytes(s.UnusedBytes))
		for i, u := range r.UnusedTelemetry {
			if i >= 5 {
				fmt.Fprintf(w, "  … and %d more (use --json for the full list)\n", s.UnusedSources-5)
				break
			}
			fmt.Fprintf(w, "  %s (%s", terminalText(u.Name), humanBytes(u.SizeBytes))
			if u.DisabledConsumers > 0 {
				fmt.Fprintf(w, ", %s reference it", countLabel(u.DisabledConsumers, "disabled rule", "disabled rules"))
			}
			fmt.Fprintln(w, ")")
		}
	}
	printScanDetails(w, r)
	printPlainGateStatus(w, r)
}

func humanInputResolution(r *report.Report) report.InputResolutionSummary {
	resolution := r.Summary.InputResolution
	hidden := len(r.UnmappedRules) - len(r.VisibleUnmappedRules())
	if hidden > resolution.Unsupported {
		hidden = resolution.Unsupported
	}
	resolution.Unsupported -= hidden
	return resolution
}

func printPlainSourceFindings(w io.Writer, items []sourceAttention) {
	if len(items) == 0 {
		return
	}
	visualHeading(w, "1", "Sources to investigate", 0)
	for i, item := range items {
		if i >= 15 {
			fmt.Fprintf(w, "  … and %d more (use --json for the full list)\n", len(items)-i)
			break
		}
		fmt.Fprintf(w, "  %s — %s\n", terminalText(item.name), terminalText(strings.Join(item.reasons, "; ")))
	}
}

func printPlainGateStatus(w io.Writer, r *report.Report) {
	fmt.Fprintln(w)
	switch r.ExitCode() {
	case report.ExitHealthy:
		fmt.Fprintln(w, "Policy: no findings matched the gate · exit 0")
	case report.ExitFindings:
		fmt.Fprintln(w, "Policy: findings matched the gate · exit 1")
	default:
		fmt.Fprintln(w, "Exit 2 · assessment incomplete; policy result unavailable")
	}
}

func ruleSourceLabel(item report.RuleSourceFreshness) string {
	name := item.RuleName
	if name == "" {
		name = item.RuleID
	}
	return name + " → " + item.Source
}

func summaryRuleLabel(item report.SummaryRuleRun) string {
	ruleName := item.Rule.Name
	if ruleName == "" {
		ruleName = item.Rule.ID
	}
	output := item.Output.Name
	if output == "" {
		output = item.Output.ID
	}
	if output == "" {
		return ruleName
	}
	return ruleName + " → " + output
}

func summaryRunDetail(r *report.Report, item report.SummaryRuleRun) string {
	status := item.RunStatus
	if status == "" {
		status = string(item.Status)
	}
	parts := []string{status}
	if item.RunAt != nil {
		reference := r.GeneratedAt
		if reference.IsZero() {
			reference = item.ObservedAt
		}
		if !reference.IsZero() && !item.RunAt.After(reference) {
			age := reference.Sub(*item.RunAt)
			if age < time.Second {
				parts[0] += " just now"
			} else {
				parts[0] += " " + humanDuration(age.Seconds()) + " ago"
			}
		}
	}
	if item.QueryDurationMillis != nil {
		parts = append(parts, humanMilliseconds(*item.QueryDurationMillis))
	}
	if item.ResultCount != nil {
		parts = append(parts, countLabel(int(*item.ResultCount), "row", "rows"))
	}
	if item.Error != "" {
		parts = append(parts, item.Error)
	} else if item.Detail != "" {
		parts = append(parts, item.Detail)
	}
	return strings.Join(parts, " · ")
}

func humanMilliseconds(milliseconds int64) string {
	if milliseconds < 1000 {
		return fmt.Sprintf("%d ms", milliseconds)
	}
	seconds := float64(milliseconds) / 1000
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.1f", seconds), "0"), ".") + "s"
}

// color wraps s in an ANSI code only when writing to an interactive
// terminal. Honors NO_COLOR; pipes and CI always get plain text.
func color(w io.Writer, code, s string) string {
	// Keep secondary evidence at the terminal's normal contrast. Faint text
	// can disappear on both light themes and low-contrast dark palettes.
	if code == "" || code == "2" {
		return s
	}
	return applyColor(supportsColor(w), code, s)
}

func applyColor(enabled bool, code, s string) string {
	if !enabled || code == "" || code == "2" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func supportsColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	// Legacy Windows consoles print ANSI escapes literally. Colorize only
	// when a capable host identifies itself (Windows Terminal, ConEmu,
	// ANSICON, or an environment that sets TERM, e.g. git-bash).
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" && os.Getenv("TERM") == "" &&
		os.Getenv("ANSICON") == "" && os.Getenv("ConEmuANSI") == "" {
		return false
	}
	return interactiveOutput(w)
}

func impairedReasonLabels(reasons []string) []string {
	labels := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		labels = append(labels, report.ImpairedReasonLabel(reason))
	}
	return labels
}

func incompatibleSourceDetail(sources []string) string {
	label := "source not usable by this rule"
	if len(sources) != 1 {
		label = "sources not usable by this rule"
	}
	return label + ": " + strings.Join(sources, ", ")
}

func humanDuration(seconds float64) string {
	return report.FormatDuration(seconds)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runTune(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { tuneUsage(stderr) }
	stateFile := fs.String("state-file", "", "state file to summarize")
	jsonOut := fs.Bool("json", false, "write tuning summary as JSON")
	redactNames := fs.Bool("redact", false, "replace source names with HMAC pseudonyms")
	redactKeyFile := fs.String("redact-key-file", os.Getenv("DEADAIR_REDACT_KEY_FILE"), "read the HMAC redaction key from a file")
	if parsed, code := parseFlags(fs, args); !parsed {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "deadair: tune does not accept positional arguments: %q\n", fs.Arg(0))
		return report.ExitError
	}
	if *stateFile == "" {
		fmt.Fprintln(stderr, "deadair: --state-file is required")
		return report.ExitError
	}
	redactionEnabled := *redactNames || *redactKeyFile != ""
	store, err := state.Load(*stateFile)
	if err != nil {
		printProtectedError(stderr, redactionEnabled, "state could not be loaded", err)
		return report.ExitError
	}
	tune := store.Tune()
	if redactionEnabled {
		redactor, err := loadRedactor(true, *redactKeyFile)
		if err != nil {
			printProtectedError(stderr, true, "redaction setup failed; check key file access and use a random key of at least 32 bytes", err)
			return report.ExitError
		}
		for i := range tune.SourceSummaries {
			tune.SourceSummaries[i].Name = redactor.Value("src", tune.SourceSummaries[i].Name)
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tune); err != nil {
			fmt.Fprintf(stderr, "deadair: %v\n", err)
			return report.ExitError
		}
		return 0
	}
	fmt.Fprintf(stdout, "deadair tune — %s, %s, %s\n",
		countLabel(tune.Sources, "source", "sources"), countLabel(tune.TotalSamples, "sample", "samples"), countLabel(tune.TotalBuckets, "bucket", "buckets"))
	fmt.Fprintf(stdout, "suggested: --volume-min-samples %d --volume-hysteresis %d --volume-z-threshold %.1f\n",
		tune.Suggested.VolumeMinSamples, tune.Suggested.VolumeHysteresis, tune.Suggested.VolumeZThreshold)
	for i, src := range tune.SourceSummaries {
		if i >= 10 {
			fmt.Fprintf(stdout, "… and %s\n", countLabel(len(tune.SourceSummaries)-10, "more source", "more sources"))
			break
		}
		fmt.Fprintf(stdout, "%s: %s across %s, mean %.1f docs/hour, stddev %.1f\n",
			src.Name, countLabel(src.Samples, "sample", "samples"), countLabel(src.Buckets, "bucket", "buckets"), src.MeanPerHour, src.StdPerHour)
	}
	return 0
}
