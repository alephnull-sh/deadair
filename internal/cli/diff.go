package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/alephnull-sh/deadair/internal/report"
)

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { diffUsage(stderr) }
	jsonOut := fs.Bool("json", false, "write the diff as JSON")
	verbose := fs.Bool("verbose", false, "expand the terminal comparison")
	if parsed, code := parseFlags(fs, args); !parsed {
		return code
	}
	if fs.NArg() != 2 {
		diffUsage(stderr)
		return report.ExitError
	}
	load := func(path string) (*report.Report, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var r report.Report
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return &r, nil
	}
	older, err := load(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	newer, err := load(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	d, err := report.Diff(older, newer)
	if err != nil {
		fmt.Fprintf(stderr, "deadair: reports are not comparable: %v\n", err)
		return report.ExitError
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(d); err != nil {
			fmt.Fprintf(stderr, "deadair: %v\n", err)
			return report.ExitError
		}
	} else if !*verbose && interactiveOutput(stdout) {
		printTerminalDiff(stdout, d, older, newer, fs.Arg(1))
	} else {
		printDiff(stdout, d)
		printDiffOutstandingChecks(stdout, d)
		if pending := outstandingSummary(newer, true); pending != "" {
			printParagraph(stdout, "", "Latest scan · "+pending)
		}
	}
	if d.Regressions() > 0 {
		return report.ExitFindings
	}
	return report.ExitHealthy
}

func printDiff(w io.Writer, d *report.DiffResult) {
	if interactiveOutput(w) {
		printVisualDiff(w, d)
		return
	}
	printPlainDiff(w, d)
}

func printPlainDiff(w io.Writer, d *report.DiffResult) {
	if !d.HasChanges() {
		fmt.Fprintln(w, "no changes")
		return
	}
	for _, x := range d.NewlyDead {
		fmt.Fprintf(w, "DEAD     [%s] %s — %s\n", x.Severity, x.Name, report.DeadReasonLabel(x.Reason))
	}
	for _, x := range d.NewlyImpaired {
		fmt.Fprintf(w, "IMPAIRED [%s] %s — %s\n", x.Severity, x.Name, strings.Join(impairedReasonLabels(x.Reasons), ", "))
	}
	for _, s := range d.NewlyDegraded {
		fmt.Fprintf(w, "DEGRADED %s — %s\n", s.Name, s.Status)
	}
	for _, u := range d.NewlyUnused {
		fmt.Fprintf(w, "UNUSED   %s (%s)\n", u.Name, humanBytes(u.SizeBytes))
	}
	for _, finding := range d.NewFindings {
		switch finding.Class {
		case report.FindingProducerStale:
			printParagraph(w, "", "FEED · "+findingSubject(finding)+" · freshness limit exceeded")
		case report.FindingVolumeLow, report.FindingSchemaDrift, report.FindingPartialInput, report.FindingSummaryPipeline:
			name := findingSubject(finding)
			fmt.Fprintf(w, "FINDING  %s — %s (%s)\n", name,
				report.FindingReasonLabel(finding.Class, finding.Reason), report.FindingClassLabel(finding.Class))
		}
	}
	printUnverifiedRecoveries(w, d.UnverifiedRecoveries)
	printFieldChanges(w, d.FieldPresenceChanges)
	printDiffFilteredActivity(w, d)
	for _, finding := range d.NewlyGatedFindings {
		name := findingSubject(finding)
		fmt.Fprintf(w, "NEW GATE %s — %s (%s)\n", name,
			report.FindingReasonLabel(finding.Class, finding.Reason), report.FindingClassLabel(finding.Class))
	}
	for _, x := range d.RecoveredDead {
		fmt.Fprintf(w, "recovered detection: %s\n", x.Name)
	}
	for _, x := range d.RecoveredImpaired {
		fmt.Fprintf(w, "recovered from impairment: %s\n", x.Name)
	}
	for _, s := range d.RecoveredSources {
		fmt.Fprintf(w, "recovered source: %s\n", s.Name)
	}
	for _, finding := range d.RecoveredFindings {
		switch finding.Class {
		case report.FindingProducerStale:
			fmt.Fprintf(w, "recovered feed: %s\n", findingSubject(finding))
			if proof := feedRecoveryEvidence(d, finding); proof != "" {
				printParagraph(w, "  ", proof)
			}
		case report.FindingVolumeLow, report.FindingSchemaDrift, report.FindingPartialInput, report.FindingSummaryPipeline:
			name := findingSubject(finding)
			fmt.Fprintf(w, "recovered finding: %s — %s (%s)\n", name,
				report.FindingReasonLabel(finding.Class, finding.Reason), report.FindingClassLabel(finding.Class))
		}
	}
	for _, finding := range d.NoLongerGated {
		name := findingSubject(finding)
		fmt.Fprintf(w, "no longer gated: %s — %s (%s)\n", name,
			report.FindingReasonLabel(finding.Class, finding.Reason), report.FindingClassLabel(finding.Class))
	}
	for _, n := range d.NewSources {
		fmt.Fprintf(w, "new source: %s\n", n)
	}
	for _, n := range d.RemovedSources {
		fmt.Fprintf(w, "removed source: %s\n", n)
	}
}
