package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/report"
)

func TestTerminalRuleWrapsEvidenceAndPreservesRoles(t *testing.T) {
	const width = 55
	const title = "東京 Corporate identity alert for atypical administrative access"
	const command = "deadair check --feed 'east  collector with a long production identifier'"
	pattern := "logs-" + strings.Repeat("東京", 12) + "*"
	rule := &ruleInspection{
		ruleID: "rule-1", name: title, severity: "HIGH", status: "cannot fire", statusColor: toneFailure,
		dead: &report.DeadDetection{Reason: report.ReasonDisconnected, Patterns: []string{pattern}},
	}
	feed := report.ProducerInvestigation{
		ProducerHealth: report.ProducerHealth{
			ID: "Corporate identity collection for Tokyo", Source: "logs-identity-tokyo-production",
			ConfirmedDetections: []report.SourceConsumer{{RuleID: rule.ruleID}},
		},
		Check: command,
	}
	var buf bytes.Buffer
	v := terminalView{w: &buf, width: width, colors: true}
	printRuleInspection(v, rule, nil, nil, false, false)
	printRuleFeeds(v, rule, []report.ProducerInvestigation{feed})
	styled := buf.String()
	for _, want := range []string{
		"\x1b[" + toneFailure + "mcannot fire\x1b[0m\n",
		"\x1b[" + toneWarning + "mUNVERIFIED\x1b[0m\n",
		"\n  [high] Rule ID: rule-1\n",
		"\n" + command + "\n",
	} {
		if !strings.Contains(styled, want) {
			t.Errorf("missing detail %q in:\n%s", want, styled)
		}
	}
	plain := regexp.MustCompile(`\x1b\[[0-9;]+m`).ReplaceAllString(styled, "")
	for _, line := range strings.Split(plain, "\n") {
		if line != command && terminalColumns(line) > width {
			t.Errorf("line exceeds %d columns: %q", width, line)
		}
	}
	evidence := strings.Join(strings.Fields(plain), " ")
	for _, want := range []string{title, pattern, feed.ID, feed.Source, "expected integration or index pattern is onboarded"} {
		if !strings.Contains(evidence, want) {
			t.Errorf("missing evidence %q in:\n%s", want, plain)
		}
	}
}
