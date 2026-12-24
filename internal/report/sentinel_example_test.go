package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
)

func TestSentinelExampleHTML(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("..", "..", "docs", "examples", "sentinel")
	data, err := os.ReadFile(filepath.Join(dir, "before.json"))
	if err != nil {
		t.Fatal(err)
	}
	var example Report
	if err := json.Unmarshal(data, &example); err != nil {
		t.Fatal(err)
	}

	published := filepath.Join(dir, "report.html")
	if os.Getenv("DEADAIR_UPDATE_SENTINEL_HTML") == "1" {
		if err := example.WriteHTML(published); err != nil {
			t.Fatal(err)
		}
		return
	}

	rendered := filepath.Join(t.TempDir(), "report.html")
	if err := example.WriteHTML(rendered); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(published)
	if err != nil {
		t.Fatal(err)
	}
	// Git can check out the HTML with CRLF line endings on Windows.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	for _, evidence := range []string{
		`id="producers-heading">Expected feeds`,
		"Last event</strong> · 1h0m25s before scan · 15m limit",
		"Last arrival</strong> · 1m48s before scan · current · comparison only",
		"Whole source</strong> · Last event · 4m25s before scan · current",
		"SourceIP had a value in 0 of 20 events in 15m. Below the 80% minimum.",
		"Check the collector queue, replays and device clock.",
		"Compare the raw event with the ingestion transform.",
		"producer deadair " + example.Producer.Version,
	} {
		if !bytes.Contains(got, []byte(evidence)) {
			t.Errorf("Sentinel HTML sample is missing %q", evidence)
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Sentinel HTML sample is out of date. Rebuild it with the command in docs/examples/README.md.")
	}
}

func TestHTMLFeedClockEvidence(t *testing.T) {
	t.Parallel()

	const comparisonDetail = "<script>comparison detail</script>"
	now := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	zero := time.Time{}
	exact := SourceObservation{
		Basis: backend.FreshnessEventTime, Status: backend.EvidenceAssessed,
		FreshnessStatus: "ok", LastEvent: &now,
	}
	missing := exact
	missing.LastEvent = &zero
	bounded := SourceObservation{
		Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceAssessed,
		FreshnessStatus: "stale", AgeLowerBound: true, WindowSeconds: 86400,
	}
	fallback := exact
	fallback.Basis = backend.FreshnessIngestionTime
	fallback.ClockModifier = "event_time_fallback"
	fallback.AgeSeconds = 0.5
	r := &Report{GeneratedAt: now, Producers: []ProducerHealth{
		{
			ID: "test-feed", Source: "test-source", Observation: exact,
			Comparison: &SourceObservation{
				Basis: backend.FreshnessIngestionTime, Status: backend.EvidenceUnavailable,
				FreshnessStatus: "unknown", AgeSeconds: 125, Detail: comparisonDetail,
			},
		},
		{ID: "bounded", Source: "test-source", Observation: bounded},
		{ID: "missing", Source: "test-source", Observation: missing},
		{ID: "fallback", Source: "test-source", Observation: fallback},
	}}

	rendered := renderHTMLForTest(t, r)
	for _, want := range []string{
		`Last event</strong> · 0s before scan · <time datetime="2026-01-02T15:04:05Z">`,
		"Last arrival</strong> · Unavailable · comparison only · &lt;script&gt;comparison detail&lt;/script&gt;",
		"Last arrival</strong> · No match in 1d",
		"Last event</strong> · No usable timestamp",
		"Last matching timestamp</strong> · &lt;1s before scan",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("HTML feed evidence is missing %q", want)
		}
	}
	for _, unwanted := range []string{comparisonDetail, "2m5s before scan", "0001-01-01", "0s limit"} {
		if strings.Contains(rendered, unwanted) {
			t.Errorf("HTML feed evidence unexpectedly contains %q", unwanted)
		}
	}

	r.Redact()
	redacted := renderHTMLForTest(t, r)
	if !strings.Contains(redacted, "measurement detail withheld") ||
		!strings.Contains(redacted, "0s before scan") {
		t.Error("redacted HTML should show clock measurements with measurement detail withheld")
	}
	for _, private := range []string{"test-feed", "test-source", "comparison detail"} {
		if strings.Contains(redacted, private) {
			t.Errorf("redacted HTML contains private feed content %q", private)
		}
	}
}
