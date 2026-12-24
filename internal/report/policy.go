package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/graph"
)

const PolicyVersion = 1

// Finding classes are intentionally small and stable. Partial input is
// reserved for diagnostic per-selector coverage evidence; backends that do
// not emit that evidence simply never produce the class.
const (
	FindingDead            = "dead-detection"
	FindingImpaired        = "impaired-detection"
	FindingSourceDegraded  = "source-degraded"
	FindingVolumeLow       = "volume-low"
	FindingSchemaDrift     = "schema-drift"
	FindingUnused          = "unused-telemetry"
	FindingPartialInput    = "partial-input"
	FindingProducerStale   = "producer-stale"
	FindingSummaryPipeline = "summary-pipeline"
)

var allowedFindingClasses = map[string]bool{
	FindingDead: true, FindingImpaired: true, FindingSourceDegraded: true,
	FindingVolumeLow: true, FindingSchemaDrift: true, FindingUnused: true,
	FindingPartialInput:  true,
	FindingProducerStale: true, FindingSummaryPipeline: true,
}

// Policy configures freshness expectations, report annotations, and which
// findings fail a scan. It does not define detection rules.
type Policy struct {
	Version           int               `json:"version"`
	SeverityThreshold string            `json:"severity_threshold,omitempty"`
	GateClasses       []string          `json:"gate_classes"`
	Sources           []SourcePolicy    `json:"sources,omitempty"`
	Producers         []ProducerPolicy  `json:"producers,omitempty"`
	Accepted          []AcceptedFinding `json:"accepted,omitempty"`
	acceptedByID      map[string]AcceptedFinding
	expiredByID       map[string]AcceptedFinding
}

type SourcePolicy struct {
	Pattern  string `json:"pattern"`
	MaxStale string `json:"max_stale"`
	Owner    string `json:"owner,omitempty"`
	Runbook  string `json:"runbook,omitempty"`
	duration time.Duration
}

type ProducerPolicy struct {
	ID            string                    `json:"id"`
	Source        string                    `json:"source"`
	Match         map[string]string         `json:"match"`
	MaxStale      string                    `json:"max_stale"`
	Basis         backend.FreshnessBasis    `json:"basis,omitempty"`
	CompareClocks bool                      `json:"compare_clocks,omitempty"`
	FieldPresence *backend.FieldExpectation `json:"field_presence,omitempty"`
	Owner         string                    `json:"owner,omitempty"`
	Runbook       string                    `json:"runbook,omitempty"`
	duration      time.Duration
}

func (p *ProducerPolicy) UnmarshalJSON(data []byte) error {
	type producerPolicy ProducerPolicy
	raw := struct {
		*producerPolicy
		FieldPresence json.RawMessage `json:"field_presence"`
	}{producerPolicy: (*producerPolicy)(p)}
	if err := decodePolicyJSON(data, &raw); err != nil {
		return err
	}
	if len(raw.FieldPresence) == 0 {
		return nil
	}
	// Decode into a value so an explicit null is validated as an empty
	// expectation instead of being mistaken for an omitted expectation.
	var expected backend.FieldExpectation
	if err := decodePolicyJSON(raw.FieldPresence, &expected); err != nil {
		return fmt.Errorf("field_presence: %w", err)
	}
	p.FieldPresence = &expected
	return nil
}

func safePolicyText(value string) bool {
	return len(value) <= 2048 && !strings.ContainsFunc(value, unicode.IsControl)
}

func validRunbook(value string) bool {
	if value == "" {
		return true
	}
	u, err := url.Parse(value)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && safePolicyText(value)
}

func (p *Policy) ProducerExpectations() []backend.ProducerExpectation {
	if p == nil {
		return nil
	}
	out := make([]backend.ProducerExpectation, 0, len(p.Producers))
	for _, item := range p.Producers {
		out = append(out, backend.ProducerExpectation{
			ID: item.ID, Source: item.Source, Match: item.Match, Basis: item.Basis,
			MaxStale: item.duration, CompareClocks: item.CompareClocks, FieldPresence: item.FieldPresence,
		})
	}
	return out
}

type AcceptedFinding struct {
	FindingID string    `json:"finding_id"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

type PolicySummary struct {
	Version           int      `json:"version"`
	SeverityThreshold string   `json:"severity_threshold,omitempty"`
	GateClasses       []string `json:"gate_classes"`
	AcceptedActive    int      `json:"accepted_active"`
	AcceptedExpired   int      `json:"accepted_expired,omitempty"`
}

// LoadPolicy reads and validates a policy. Expired acceptances remain valid
// policy entries but no longer suppress their finding; the report marks them
// expired so a stale exception cannot silently turn a failing gate green.
func LoadPolicy(path string, now time.Time) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file: %w", err)
	}
	return ParsePolicy(data, now)
}

// ParsePolicy validates a policy from JSON.
func ParsePolicy(data []byte, now time.Time) (*Policy, error) {
	var p Policy
	if err := decodePolicyJSON(data, &p); err != nil {
		return nil, fmt.Errorf("parsing policy file: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := p.validate(now.UTC()); err != nil {
		return nil, fmt.Errorf("invalid policy: %w", err)
	}
	return &p, nil
}

func decodePolicyJSON(data []byte, value any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func (p *Policy) validate(now time.Time) error {
	if p.Version != PolicyVersion {
		return fmt.Errorf("version must be %d", PolicyVersion)
	}
	if p.SeverityThreshold != "" {
		p.SeverityThreshold = strings.ToLower(strings.TrimSpace(p.SeverityThreshold))
		if _, ok := severityRank[p.SeverityThreshold]; !ok {
			return fmt.Errorf("severity_threshold must be low, medium, high, or critical")
		}
	}
	if len(p.GateClasses) == 0 {
		return fmt.Errorf("gate_classes must list at least one finding class")
	}
	seenClasses := map[string]bool{}
	for i, class := range p.GateClasses {
		class = strings.ToLower(strings.TrimSpace(class))
		if !allowedFindingClasses[class] {
			return fmt.Errorf("gate_classes contains unknown class %q", class)
		}
		if seenClasses[class] {
			return fmt.Errorf("gate_classes contains duplicate class %q", class)
		}
		seenClasses[class] = true
		p.GateClasses[i] = class
	}
	seenPatterns := map[string]bool{}
	for i := range p.Sources {
		source := &p.Sources[i]
		source.Pattern = strings.TrimSpace(source.Pattern)
		if source.Pattern == "" {
			return fmt.Errorf("sources[%d].pattern is required", i)
		}
		if seenPatterns[source.Pattern] {
			return fmt.Errorf("sources contains duplicate pattern %q", source.Pattern)
		}
		seenPatterns[source.Pattern] = true
		source.MaxStale = strings.TrimSpace(source.MaxStale)
		source.Owner = strings.TrimSpace(source.Owner)
		source.Runbook = strings.TrimSpace(source.Runbook)
		if source.MaxStale != "" {
			d, err := time.ParseDuration(source.MaxStale)
			if err != nil || d <= 0 {
				return fmt.Errorf("sources[%d].max_stale must be a positive duration", i)
			}
			source.duration = d
		} else if source.Owner == "" && source.Runbook == "" {
			return fmt.Errorf("sources[%d] requires max_stale, owner, or runbook", i)
		}
		if !safePolicyText(source.Owner) || !validRunbook(source.Runbook) {
			return fmt.Errorf("sources[%d] requires a printable owner and an HTTP(S) runbook URL without credentials", i)
		}
	}
	producerQueries := len(p.Producers)
	if producerQueries > backend.MaxProducerQueries {
		return fmt.Errorf("at most %d producers can be assessed per scan", backend.MaxProducerQueries)
	}
	seenProducers := map[string]bool{}
	for i := range p.Producers {
		item := &p.Producers[i]
		if item.CompareClocks {
			producerQueries++
		}
		if field := item.FieldPresence; field != nil {
			producerQueries++
			if !backend.ValidPresenceField(field.Field) {
				return fmt.Errorf("producers[%d].field_presence.field must be a safe field identifier", i)
			}
			if field.MinEvents < 1 || field.MinEvents > 1_000_000 {
				return fmt.Errorf("producers[%d].field_presence.min_events must be an integer from 1 to 1000000", i)
			}
			if field.MinPercent < 1 || field.MinPercent > 100 {
				return fmt.Errorf("producers[%d].field_presence.min_percent must be an integer from 1 to 100", i)
			}
		}
		if producerQueries > backend.MaxProducerQueries {
			return fmt.Errorf("producers reserve at most %d measurements per scan, including compare_clocks and field_presence", backend.MaxProducerQueries)
		}
		if item.ID == "" || len(item.ID) > 80 || strings.ContainsFunc(item.ID, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') }) {
			return fmt.Errorf("producers[%d].id must use lowercase letters, digits, hyphens, or underscores", i)
		}
		if seenProducers[item.ID] {
			return fmt.Errorf("duplicate producer ID %q", item.ID)
		}
		seenProducers[item.ID] = true
		if item.Source == "" || !safePolicyText(item.Source) || len(item.Match) == 0 || len(item.Match) > 3 {
			return fmt.Errorf("producers[%d] requires a local source and identity fields", i)
		}
		var sentinelIdentity, searchIdentity bool
		for field, value := range item.Match {
			switch {
			case backend.SentinelIdentityField(field):
				sentinelIdentity = true
			case backend.SearchIdentityField(field):
				searchIdentity = true
			default:
				return fmt.Errorf("producers[%d].match uses an unsupported identity field", i)
			}
			if value == "" || len(value) > 256 || !safePolicyText(value) {
				return fmt.Errorf("producers[%d] has an invalid identity value", i)
			}
		}
		if sentinelIdentity && searchIdentity {
			return fmt.Errorf("producers[%d].match cannot combine Sentinel and search engine identity fields", i)
		}
		if item.Basis == "" {
			item.Basis = backend.FreshnessIngestionTime
			if searchIdentity {
				item.Basis = backend.FreshnessEventTime
			}
		}
		if item.Basis != backend.FreshnessEventTime && item.Basis != backend.FreshnessIngestionTime {
			return fmt.Errorf("producers[%d].basis must be event_time or ingestion_time", i)
		}
		d, err := time.ParseDuration(item.MaxStale)
		if err != nil || d <= 0 || d > 24*time.Hour {
			return fmt.Errorf("producers[%d].max_stale must be a positive duration no greater than 24h", i)
		}
		item.duration = d
		if !safePolicyText(item.Owner) || !validRunbook(item.Runbook) {
			return fmt.Errorf("producers[%d] requires a printable owner and an HTTP(S) runbook URL without credentials", i)
		}
	}
	p.acceptedByID = make(map[string]AcceptedFinding, len(p.Accepted))
	p.expiredByID = make(map[string]AcceptedFinding)
	seenAccepted := make(map[string]bool, len(p.Accepted))
	for i := range p.Accepted {
		a := &p.Accepted[i]
		a.FindingID = strings.TrimSpace(a.FindingID)
		a.Reason = strings.TrimSpace(a.Reason)
		if a.FindingID == "" || a.Reason == "" || a.ExpiresAt.IsZero() {
			return fmt.Errorf("accepted[%d] requires finding_id, reason, and expires_at", i)
		}
		if seenAccepted[a.FindingID] {
			return fmt.Errorf("accepted contains duplicate finding_id %q", a.FindingID)
		}
		seenAccepted[a.FindingID] = true
		if a.ExpiresAt.After(now) {
			p.acceptedByID[a.FindingID] = *a
		} else {
			p.expiredByID[a.FindingID] = *a
		}
	}
	return nil
}

func (p *Policy) maxStale(source string, fallback time.Duration) time.Duration {
	if p == nil {
		return fallback
	}
	for _, configured := range p.Sources {
		if configured.duration > 0 && graph.Match(configured.Pattern, source) {
			return configured.duration
		}
	}
	return fallback
}

// MaxStaleFor returns the effective freshness threshold for a source. Runtime
// evidence collectors use the same value as report evaluation so a bounded
// observation cannot be called complete under one threshold and unknown under
// another.
func (p *Policy) MaxStaleFor(source string, fallback time.Duration) time.Duration {
	return p.maxStale(source, fallback)
}

func (p *Policy) apply(findings []Finding, scope ScanScope) PolicySummary {
	summary := PolicySummary{
		Version: p.Version, SeverityThreshold: p.SeverityThreshold,
		GateClasses: append([]string(nil), p.GateClasses...), AcceptedExpired: len(p.expiredByID),
	}
	classes := make(map[string]bool, len(p.GateClasses))
	for _, class := range p.GateClasses {
		classes[class] = true
	}
	for i := range findings {
		finding := &findings[i]
		if finding.Suppressed {
			continue
		}
		if accepted, ok := p.acceptedByID[finding.ID]; ok {
			finding.Accepted = &FindingAcceptance{Status: "active", Reason: accepted.Reason, ExpiresAt: accepted.ExpiresAt}
			summary.AcceptedActive++
			continue
		}
		if expired, ok := p.expiredByID[finding.ID]; ok {
			finding.Accepted = &FindingAcceptance{Status: "expired", Reason: expired.Reason, ExpiresAt: expired.ExpiresAt}
		}
		if !classes[finding.Class] || (scope.Mode == "candidate" && !scope.includesCandidateRule(finding.RuleID)) {
			continue
		}
		if p.SeverityThreshold != "" && finding.RuleID != "" {
			findingSeverity, known := severityRank[strings.ToLower(finding.Severity)]
			threshold := severityRank[p.SeverityThreshold]
			if known && findingSeverity > threshold {
				continue
			}
		}
		finding.Gates = true
	}
	sort.Strings(summary.GateClasses)
	return summary
}
