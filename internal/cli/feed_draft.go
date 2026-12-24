package cli

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

// A burst of events in one window tells us little about the next delivery.
const (
	minFeedBuckets = 12
	minFeedSpan    = 6 * time.Hour
)

type feedCandidate struct {
	value string
	bins  int
	last  time.Time
	p95   time.Duration
	limit time.Duration
}

func (row feedCandidate) maxStale() string {
	return fmt.Sprintf("%dm", row.limit/time.Minute)
}

func feedCandidates(q backend.FeedSampleRequest, samples []backend.FeedSample) ([]feedCandidate, error) {
	if len(samples) > backend.FeedSampleLimit {
		return nil, fmt.Errorf("too many identities in the feed sample")
	}
	rows := make([]feedCandidate, 0, len(samples))
	for i, sample := range samples {
		key, bins := sample.Value, sample.Buckets
		if i > 0 && key <= samples[i-1].Value {
			return nil, fmt.Errorf("invalid or out-of-order identity in the feed sample")
		}
		if len(bins) == 0 || len(bins) > int(backend.FeedWindow/backend.FeedBucket) {
			return nil, fmt.Errorf("invalid number of occupied feed intervals")
		}
		gaps := make([]time.Duration, 0, len(bins)-1)
		for j, t := range bins {
			if t.Before(q.Start()) || !t.Before(q.End) || !t.Equal(t.Truncate(backend.FeedBucket)) ||
				(j > 0 && !t.After(bins[j-1])) {
				return nil, fmt.Errorf("invalid or out-of-order interval in the feed sample")
			}
			if j > 0 {
				gaps = append(gaps, t.Sub(bins[j-1]))
			}
		}
		// One extra identity is a truncation signal, never a policy entry.
		if i == backend.MaxProducerQueries {
			break
		}
		if sample.Unsuitable || strings.TrimSpace(key) == "" || len(key) > 256 || !utf8.ValidString(key) ||
			strings.ContainsFunc(key, func(r rune) bool { return !unicode.IsPrint(r) }) {
			continue
		}
		row := feedCandidate{value: key, bins: len(bins), last: bins[len(bins)-1]}
		if len(bins) >= minFeedBuckets && row.last.Sub(bins[0]) >= minFeedSpan {
			// Nearest-rank p95 of occupied bucket starts. Allow three such
			// gaps before calling the feed stale. All values use event time.
			slices.Sort(gaps)
			row.p95 = gaps[(95*len(gaps)-1)/100]
			if d := 3 * row.p95; d <= backend.FeedWindow {
				row.limit = d
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// A host can appear under multiple selectors. Keep its ID stable as other
// senders come and go, and keep case and punctuation distinct in the suffix.
func feedID(q backend.FeedSampleRequest, value string) string {
	parts := strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	name := strings.Join(parts, "-")
	if name == "" {
		name = "feed"
	}
	hash := sha256.Sum256([]byte(q.Source + "\x00" + q.Field + "\x00" + value))
	return fmt.Sprintf("%.64s-%x", name, hash[:5])
}

// Keep the five installed-scan checks. Only an operator can decide whether a
// sender is required, so an observed cadence never enables producer-stale.
func draftPolicy(c backend.Backend, q backend.FeedSampleRequest, rows []feedCandidate) ([]byte, error) {
	p := report.Policy{
		Version: report.PolicyVersion,
		GateClasses: []string{report.FindingDead, report.FindingImpaired, report.FindingSourceDegraded,
			report.FindingVolumeLow, report.FindingSchemaDrift},
	}
	for _, row := range rows {
		if row.limit == 0 {
			continue
		}
		p.Producers = append(p.Producers, report.ProducerPolicy{
			ID: feedID(q, row.value), Source: q.Source,
			Match:    map[string]string{q.Field: row.value},
			MaxStale: row.maxStale(),
			Basis:    backend.FreshnessEventTime,
		})
	}
	if len(p.Producers) == 0 {
		return nil, nil
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	// Use the very same validators that scan uses before presenting a draft.
	parsed, err := report.ParsePolicy(data, q.End)
	if err != nil {
		return nil, err
	}
	if err := validateProducers(c, parsed.ProducerExpectations()); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
