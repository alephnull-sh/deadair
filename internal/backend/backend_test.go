package backend

import (
	"strings"
	"testing"
)

func TestRuleClockInterpretsNativeTimeSettings(t *testing.T) {
	for _, tc := range []struct {
		rule Rule
		want FreshnessBasis
	}{
		{Rule{}, FreshnessEventTime},
		{Rule{RuleType: "nrt", TimestampOverride: "ingestion_time()"}, FreshnessIngestionTime},
		{Rule{TimestampOverride: "unrecognized"}, FreshnessUnsupported},
		{Rule{RuleType: "query", TimestampOverride: "event.ingested"}, FreshnessIngestionFallback},
		{Rule{RuleType: "query", TimestampOverride: "event.ingested", OverrideClock: FreshnessIngestionTime}, FreshnessIngestionTime},
	} {
		if got := tc.rule.Clock(); got != tc.want {
			t.Errorf("%+v clock = %q, want %q", tc.rule, got, tc.want)
		}
	}
}

func TestValidateRuleIDs(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		want  string
	}{
		{name: "unique", rules: []Rule{{ID: "one"}, {ID: "two"}}},
		{name: "empty", rules: []Rule{{ID: "one"}, {ID: "  "}}, want: "empty ID"},
		{name: "duplicate", rules: []Rule{{ID: "same"}, {ID: "same"}}, want: "duplicate rule ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRuleIDs(tt.rules)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ValidateRuleIDs() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateRuleIDs() error = %v, want %q", err, tt.want)
			}
		})
	}
}
