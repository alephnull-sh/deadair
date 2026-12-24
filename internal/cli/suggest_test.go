package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

// The embedded backend intentionally has no implementation. A rule, source
// inventory or scan call here would panic instead of returning test data.
type sampleBackend struct {
	backend.Backend
	name    string
	samples []backend.FeedSample
	err     error
	request backend.FeedSampleRequest
}

func (f *sampleBackend) Name() string { return f.name }
func (f *sampleBackend) FeedSamples(_ context.Context, q backend.FeedSampleRequest) ([]backend.FeedSample, error) {
	f.request = q
	return f.samples, f.err
}

func sampleWindow() backend.FeedSampleRequest {
	return backend.FeedSampleRequest{Source: "logs-east", End: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
}

func activity(n int, step time.Duration) []time.Time {
	bins := make([]time.Time, n)
	for i := range bins {
		bins[i] = sampleWindow().Start().Add(time.Duration(i) * step)
	}
	return bins
}

func TestSuggestDraftRoundTrip(t *testing.T) {
	for _, tc := range []struct{ name, source, by, field string }{
		{"sentinel", "CommonSecurityLog", "", "DeviceName"},
		{"elastic", "logs-windows", "", "host.name"},
		{"opensearch", "logs-windows", "event.dataset", "event.dataset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := sampleWindow()
			q.Source, q.Field = tc.source, tc.by
			c := &sampleBackend{name: tc.name, samples: []backend.FeedSample{
				{Value: "FW-East", Buckets: activity(288, 5*time.Minute)},
				{Value: "fw-east", Buckets: activity(13, 30*time.Minute)},
				{Value: "occasional", Buckets: activity(2, 9*time.Hour)},
			}}
			var out bytes.Buffer
			path := filepath.Join(t.TempDir(), "feeds.json")
			if err := suggestFeeds(t.Context(), c, q, path, &out); err != nil {
				t.Fatal(err)
			}
			q.Field = tc.field
			if c.request != q {
				t.Fatalf("got request %+v, want %+v", c.request, q)
			}
			p, err := report.LoadPolicy(path, q.End)
			if err != nil {
				t.Fatal(err)
			}
			gates := []string{"dead-detection", "impaired-detection", "source-degraded", "volume-low", "schema-drift"}
			if !slices.Equal(p.GateClasses, gates) {
				t.Errorf("draft changed the five default checks: %v", p.GateClasses)
			}
			got := p.ProducerExpectations()
			if len(got) != 2 || got[0].ID == got[1].ID {
				t.Fatalf("want two distinct producers, got %+v", got)
			}
			for i, limit := range []time.Duration{15 * time.Minute, 90 * time.Minute} {
				item := got[i]
				if item.Source != q.Source || len(item.Match) != 1 || item.Match[q.Field] != c.samples[i].Value ||
					item.MaxStale != limit || item.Basis != backend.FreshnessEventTime || item.CompareClocks || item.FieldPresence != nil {
					t.Errorf("draft didn't preserve measured identity, clock or threshold: %+v", item)
				}
			}
			if err := validateProducers(c, got); err != nil {
				t.Fatal(err)
			}
			checkTerminalDiffText(t, out.String(), "FW-East", "fw-east", "occasional", "review", "15m", "90m", "advisory", "Last bin UTC", "11:55", path)
			if err := suggestFeeds(t.Context(), c, q, path, &out); !errors.Is(err, os.ErrExist) {
				t.Errorf("existing policy should be preserved, got %v", err)
			}
		})
	}
}

func TestSuggestIntervals(t *testing.T) {
	oneOutlier := activity(21, 20*time.Minute)
	oneOutlier[20] = oneOutlier[19].Add(3 * time.Hour)
	tooLong := activity(12, 5*time.Minute)
	tooLong[11] = tooLong[10].Add(9 * time.Hour)
	for _, tc := range []struct {
		name  string
		bins  []time.Time
		limit time.Duration
	}{
		{"short burst", activity(40, 5*time.Minute), 0},
		{"too few", activity(11, time.Hour), 0},
		{"at least six hours", activity(13, 30*time.Minute), 90 * time.Minute},
		{"nearest rank 19 of 20", oneOutlier, time.Hour},
		{"exceeds policy window", tooLong, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := feedCandidates(sampleWindow(), []backend.FeedSample{{Value: "firewall", Buckets: tc.bins}})
			if err != nil || len(rows) != 1 || rows[0].limit != tc.limit {
				t.Fatalf("rows = %+v, want limit %v, err = %v", rows, tc.limit, err)
			}
		})
	}
}

func TestSuggestPreviewAndLimit(t *testing.T) {
	q := sampleWindow()
	c := &sampleBackend{name: "elastic"}
	for i := range backend.FeedSampleLimit {
		c.samples = append(c.samples, backend.FeedSample{Value: fmt.Sprintf("host-%02d", i), Buckets: activity(24, time.Hour)})
	}
	dir := t.TempDir()
	t.Chdir(dir)
	var out bytes.Buffer
	if err := suggestFeeds(t.Context(), c, q, "", &out); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote files: %v, %v", entries, err)
	}
	checkTerminalDiffText(t, out.String(), "Partial", "host-19", "--policy-out")
	if strings.Contains(out.String(), "host-20") {
		t.Fatalf("extra identity leaked into draft:\n%s", &out)
	}
	if err := suggestFeeds(t.Context(), c, q, "feeds.json", &out); err != nil {
		t.Fatal(err)
	}
	p, err := report.LoadPolicy("feeds.json", q.End)
	if err != nil || len(p.Producers) != backend.MaxProducerQueries {
		t.Fatalf("bad capped draft: %v, %v", p, err)
	}
	lastID := p.Producers[len(p.Producers)-1].ID
	c.samples = c.samples[1:]
	if err := suggestFeeds(t.Context(), c, q, "again.json", &out); err != nil {
		t.Fatal(err)
	}
	p, err = report.LoadPolicy("again.json", q.End)
	if err != nil || p.Producers[len(p.Producers)-2].ID != lastID {
		t.Fatalf("reordering changed producer IDs: %v, %v", p, err)
	}
}

func TestSuggestIgnoresUnusableIdentities(t *testing.T) {
	c := &sampleBackend{name: "elastic"}
	for _, key := range []string{" ", "bad\x1b[32m", "good", "hidden\u202evalue", "incompatible", strings.Repeat("z", 257)} {
		c.samples = append(c.samples, backend.FeedSample{Value: key, Buckets: activity(24, time.Hour), Unsuitable: key == "incompatible"})
	}
	var out bytes.Buffer
	path := filepath.Join(t.TempDir(), "draft.json")
	q := sampleWindow()
	if err := suggestFeeds(t.Context(), c, q, path, &out); err != nil {
		t.Fatal(err)
	}
	p, err := report.LoadPolicy(path, q.End)
	if err != nil || len(p.Producers) != 1 || p.Producers[0].Match["host.name"] != "good" {
		t.Fatalf("want only the printable exact host: %v, %v", p, err)
	}
	checkTerminalDiffText(t, out.String(), "Skipped", "5 values", "good")
	if strings.ContainsAny(out.String(), "\x1b\u202e") || strings.Contains(out.String(), "hidden") {
		t.Fatal("unsafe identity printed")
	}
}

func TestSuggestDoesNotPublishUnusableSamples(t *testing.T) {
	q := sampleWindow()
	start := q.Start()
	sample := func(timestamps ...time.Time) backend.FeedSample {
		return backend.FeedSample{Value: "node", Buckets: timestamps}
	}
	healthy := sample(activity(24, time.Hour)...)
	for _, tc := range []struct {
		name    string
		samples []backend.FeedSample
		err     error
	}{
		{"no matches", nil, nil},
		{"sparse", []backend.FeedSample{sample(start)}, nil},
		{"partial", []backend.FeedSample{healthy}, errors.New("incomplete results")},
		{"duplicate", []backend.FeedSample{healthy, healthy}, nil},
		{"repeated bin", []backend.FeedSample{sample(start, start)}, nil},
		{"unaligned", []backend.FeedSample{sample(start.Add(time.Second))}, nil},
		{"outside window", []backend.FeedSample{sample(q.End)}, nil},
		{"missing bins", []backend.FeedSample{sample()}, nil},
		{"over limit", make([]backend.FeedSample, backend.FeedSampleLimit+1), nil},
		{"cancelled", []backend.FeedSample{healthy}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "draft.json")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "cancelled" {
				cancel()
			}
			c := &sampleBackend{name: "elastic", samples: tc.samples, err: tc.err}
			var out bytes.Buffer
			if err := suggestFeeds(ctx, c, q, path, &out); err == nil {
				t.Fatalf("unexpected success: %s", &out)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("invalid policy published: %v", err)
			}
		})
	}
}

func TestSuggestFlags(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := Run([]string{"suggest", "--help"}, &out, &stderr); code != 0 || !strings.Contains(stderr.String(), "--policy-out") {
		t.Fatalf("help: %d, %s", code, &stderr)
	}
	path := filepath.Join(t.TempDir(), "feeds.json")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{}, {"--source", "logs", "extra"}, {"--source", "logs", "--timeout=0s"},
		{"--source", "logs", "--state-file", "state.json"}, {"--fleet", "targets.json"},
		{"--source", "logs", "--policy-out", path},
	} {
		stderr.Reset()
		if code := Run(append([]string{"suggest"}, args...), &out, &stderr); code != report.ExitError || stderr.Len() == 0 {
			t.Errorf("args %v: %d, %s", args, code, &stderr)
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatalf("old file was changed: %v", err)
	}
}
