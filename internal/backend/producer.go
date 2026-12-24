package backend

import (
	"context"
	"regexp"
	"time"
)

const MaxProducerQueries = 20

// Producer identity fields are a closed set shared by policies and adapters.
func SentinelIdentityField(field string) bool {
	switch field {
	case "DeviceVendor", "DeviceProduct", "DeviceName", "Computer", "CollectorHostName", "_ResourceId":
		return true
	}
	return false
}

func SearchIdentityField(field string) bool {
	switch field {
	case "host.name", "agent.id", "event.dataset", "data_stream.dataset", "observer.name", "service.name":
		return true
	}
	return false
}

var presenceField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)

// ValidPresenceField permits one column or dotted field path. Each adapter
// must also verify the exact field against the source's native schema.
func ValidPresenceField(name string) bool {
	return len(name) <= 128 && presenceField.MatchString(name)
}

// ProducerExpectation describes an operator-declared feed, not a detection
// predicate. Match contains literal identity fields only.
type ProducerExpectation struct {
	ID            string
	Source        string
	Match         map[string]string
	Basis         FreshnessBasis
	MaxStale      time.Duration
	CompareClocks bool
	FieldPresence *FieldExpectation
}

// FieldExpectation applies to a producer's primary clock and reporting window.
// A single field is measured per feed and only aggregate counts are returned.
type FieldExpectation struct {
	Field      string `json:"field"`
	MinEvents  int64  `json:"min_events"`
	MinPercent int    `json:"min_percent"`
}

type FieldPresenceEvidence struct {
	Status     EvidenceStatus
	ObservedAt time.Time
	Events     int64
	WithValue  int64
	Method     string
	Detail     string
}

// ProducerComparisonBasis returns the opposite of a validated producer clock.
func ProducerComparisonBasis(primary FreshnessBasis) FreshnessBasis {
	if primary == FreshnessEventTime {
		return FreshnessIngestionTime
	}
	return FreshnessEventTime
}

type ProducerEvidence struct {
	ID        string
	Source    string
	Freshness FreshnessEvidence
	// Comparison observes the same identity on the opposite clock.
	Comparison    *FreshnessEvidence
	FieldPresence *FieldPresenceEvidence
	// ConfirmedRules have a parser-proved filter that requires this feed's
	// identity. Other consumers of the table are not producer dependencies.
	ConfirmedRules []string
}

type ProducerFreshnessProvider interface {
	ProducerFreshnessEvidence(context.Context, []ProducerExpectation, []Rule) ([]ProducerEvidence, error)
}
