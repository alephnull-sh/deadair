package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
	"github.com/alephnull-sh/deadair/internal/securefile"
)

func runSuggest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("suggest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { suggestUsage(stderr) }
	var o connOpts
	addSourceFlags(fs, &o)
	source := fs.String("source", "", "one local table, index or data stream")
	field := fs.String("by", "", "identity field")
	out := fs.String("policy-out", "", "save a new draft policy")
	if parsed, code := parseFlags(fs, args); !parsed {
		return code
	}
	if fs.NArg() != 0 || strings.TrimSpace(*source) == "" || o.timeout <= 0 {
		fmt.Fprintln(stderr, "deadair: suggest requires --source NAME, a positive timeout and no positional arguments")
		return report.ExitError
	}
	if *out != "" {
		if _, err := os.Lstat(*out); !os.IsNotExist(err) {
			fmt.Fprintln(stderr, "deadair: choose a new, writable path for --policy-out")
			return report.ExitError
		}
	}
	c, err := o.sourceClient(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	q := backend.FeedSampleRequest{Source: *source, Field: *field, End: time.Now().UTC().Truncate(backend.FeedBucket)}
	if err := suggestFeeds(ctx, c, q, *out, stdout); err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	return report.ExitHealthy
}

func suggestFeeds(ctx context.Context, c backend.Backend, q backend.FeedSampleRequest, out string, w io.Writer) error {
	sampler, ok := c.(backend.FeedSampler)
	if !ok {
		return fmt.Errorf("feed suggestions are unavailable for %s", c.Name())
	}
	if q.Field == "" {
		q.Field = "host.name"
		if c.Name() == "sentinel" {
			q.Field = "DeviceName"
		}
	}
	samples, err := sampler.FeedSamples(ctx, q)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	rows, err := feedCandidates(q, samples)
	if err != nil {
		return err
	}
	data, err := draftPolicy(c, q, rows)
	if err != nil {
		return fmt.Errorf("cannot draft a valid policy: %w", err)
	}
	v := newSummaryView(w)
	v.header("DRAFT", toneNeutral, q.Source, "24h ending "+q.End.UTC().Format("2 Jan 15:04 UTC"))
	n := min(len(samples), backend.MaxProducerQueries)
	if len(samples) > n {
		v.item("Partial", fmt.Sprintf("Showing the first %d values by name.", n), toneWarning)
	}
	if skipped := n - len(rows); skipped > 0 {
		v.item("Skipped", countLabel(skipped, "value", "values")+" · couldn't verify the identity or event times", toneWarning)
	}
	printFeedCandidates(v, q.Field, rows)
	if len(data) == 0 {
		if out != "" {
			return fmt.Errorf("no feeds to suggest, no policy written")
		}
		return nil
	}
	if out == "" {
		v.item("Next", "Add --policy-out feeds.draft.json to save a draft for review.", toneAction)
		return nil
	}
	if err := securefile.Create(out, data); err != nil {
		return fmt.Errorf("creating new draft policy: %w", err)
	}
	v.line("Saved", out)
	v.item("Next", "Review the draft before using --policy. Feeds are advisory.", toneAction)
	return nil
}

func printFeedCandidates(v terminalView, field string, rows []feedCandidate) {
	if len(rows) == 0 {
		v.line("No matches", "Check "+field+" or choose another source.")
		return
	}
	v.section(field, "5m bins  Last bin UTC  p95 gap  max_stale")
	sparse := false
	for _, row := range rows {
		gap, limit := "-", "review"
		if row.p95 > 0 {
			gap = humanDuration(row.p95.Seconds())
		}
		if row.limit > 0 {
			limit = row.maxStale()
		} else {
			sparse = true
		}
		v.heading(row.value, "", fmt.Sprintf("%7d  %12s  %7s  %9s", row.bins, row.last.UTC().Format("15:04"), gap, limit))
	}
	fmt.Fprintln(v.w)
	v.line("Estimate", "Three times the p95 gap between active bins, by event time.")
	if sparse {
		v.item("Review", "A draft needs 12 active bins over 6h and a limit up to 24h.", toneWarning)
	}
}
