package backend_test

import (
	"context"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
)

func TestCandidateSourceLineTracking(t *testing.T) {
	t.Run("elastic multiline single object tracks exact selector, fields, and timing lines", func(t *testing.T) {
		raw := []byte("\n{\n  \"rule_id\": \"win-sysmon\",\n  \"name\": \"Win Sysmon\",\n  \"type\": \"query\",\n  \"index\": [\n    \"winlogbeat-*\"\n  ],\n  \"required_fields\": [\n    {\"name\": \"process.command_line\"}\n  ],\n  \"from\": \"now-6m\",\n  \"interval\": \"5m\"\n}\n")
		rules, err := elastic.ParseRuleFile(raw)
		if err != nil || len(rules) != 1 {
			t.Fatalf("ParseRuleFile = %+v, %v", rules, err)
		}
		got := rules[0].SourceLocation
		want := backend.SourceLocation{RuleLine: 2, InputLine: 6, FieldsLine: 9, TimingLine: 12}
		if got != want {
			t.Fatalf("SourceLocation = %+v, want %+v", got, want)
		}
	})

	t.Run("elastic multiline rule without selector avoids misleading line 1", func(t *testing.T) {
		raw := []byte("{\n  \"rule_id\": \"ml-1\",\n  \"name\": \"ML Anomaly\",\n  \"type\": \"machine_learning\"\n}\n")
		rules, err := elastic.ParseRuleFile(raw)
		if err != nil || len(rules) != 1 {
			t.Fatalf("ParseRuleFile = %+v, %v", rules, err)
		}
		if rules[0].SourceLocation != (backend.SourceLocation{}) {
			t.Fatalf("SourceLocation = %+v, want zero (file-level) location", rules[0].SourceLocation)
		}
	})

	t.Run("elastic ndjson preserves physical line numbers across blank lines", func(t *testing.T) {
		raw := []byte("\n{\"rule_id\":\"r1\",\"name\":\"R1\",\"index\":[\"logs-a\"]}\n\n{\"rule_id\":\"r2\",\"name\":\"R2\",\"type\":\"esql\",\"query\":\"FROM logs-b\"}\n")
		rules, err := elastic.ParseRuleFile(raw)
		if err != nil || len(rules) != 2 {
			t.Fatalf("ParseRuleFile = %+v, %v", rules, err)
		}
		if rules[0].SourceLocation.RuleLine != 2 || rules[0].SourceLocation.InputLine != 2 {
			t.Fatalf("rule 0 location = %+v, want line 2", rules[0].SourceLocation)
		}
		if rules[1].SourceLocation.RuleLine != 4 || rules[1].SourceLocation.InputLine != 4 {
			t.Fatalf("rule 1 location = %+v, want line 4", rules[1].SourceLocation)
		}
	})

	t.Run("sentinel yaml preserves exact query and timing lines after header comments", func(t *testing.T) {
		raw := []byte("# Managed by SOC\n\nid: rule-1\nname: Suspicious PowerShell\nkind: Scheduled\nseverity: High\nqueryFrequency: 5m\nqueryPeriod: 1h\nquery: |\n  SecurityEvent\n  | where EventID == 4688\n")
		c := &sentinel.Client{}
		rules, err := c.ParseCandidates(context.Background(), raw)
		if err != nil || len(rules) != 1 {
			t.Fatalf("ParseCandidates = %+v, %v", rules, err)
		}
		want := backend.SourceLocation{InputLine: 9, TimingLine: 7}
		if rules[0].SourceLocation != want {
			t.Fatalf("Sentinel YAML SourceLocation = %+v, want %+v", rules[0].SourceLocation, want)
		}
	})

	t.Run("sentinel arm template tracks each alert rule resource line and query line", func(t *testing.T) {
		raw := []byte(`{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.SecurityInsights/alertRules",
      "name": "rule-a",
      "kind": "Scheduled",
      "properties": {
        "displayName": "Rule A",
        "severity": "High",
        "queryFrequency": "PT5M",
        "queryPeriod": "PT1H",
        "query": "SecurityEvent | take 1"
      }
    }
  ]
}`)
		c := &sentinel.Client{}
		rules, err := c.ParseCandidates(context.Background(), raw)
		if err != nil || len(rules) != 1 {
			t.Fatalf("ParseCandidates = %+v, %v", rules, err)
		}
		want := backend.SourceLocation{RuleLine: 5, InputLine: 14, TimingLine: 12}
		if rules[0].SourceLocation != want {
			t.Fatalf("Sentinel ARM SourceLocation = %+v, want %+v", rules[0].SourceLocation, want)
		}
	})

	t.Run("opensearch detector array tracks exact indices lines", func(t *testing.T) {
		raw := []byte(`[
  {
    "_id": "det-1",
    "detector": {
      "name": "Windows Detector",
      "detector_type": "windows",
      "inputs": [
        {
          "detector_input": {
            "indices": ["logs-win-*"]
          }
        }
      ]
    }
  }
]`)
		c := &opensearch.Client{}
		rules, err := c.ParseCandidates(context.Background(), raw)
		if err != nil || len(rules) != 1 {
			t.Fatalf("ParseCandidates = %+v, %v", rules, err)
		}
		want := backend.SourceLocation{RuleLine: 2, InputLine: 10}
		if rules[0].SourceLocation != want {
			t.Fatalf("OpenSearch SourceLocation = %+v, want %+v", rules[0].SourceLocation, want)
		}
	})
}
