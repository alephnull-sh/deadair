package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/cli"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestScanGitHubCIOutputsAndIndependentPathDisclosure(t *testing.T) {
	srv := fixtureServer(t)
	defer srv.Close()
	t.Setenv("DEADAIR_API_KEY", "testkey")
	t.Setenv("GITHUB_ACTIONS", "true")

	workspace := t.TempDir()
	t.Chdir(workspace)

	rulePath := filepath.Join("detections", "windows", "missing-sysmon.json")
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o700); err != nil {
		t.Fatal(err)
	}
	ruleBody := "{\n  \"rule_id\": \"cand-sysmon\",\n  \"name\": \"Sysmon ::error::injected\",\n  \"type\": \"query\",\n  \"severity\": \"high\",\n  \"index\": [\n    \"missing-sysmon-*\"\n  ]\n}\n"
	if err := os.WriteFile(rulePath, []byte(ruleBody), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "report.json")
	sarifPath := filepath.Join(outDir, "results.sarif")
	summaryPath := filepath.Join(outDir, "summary.md")
	outputsPath := filepath.Join(outDir, "outputs.txt")

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{
		"scan",
		"--es-url", srv.URL,
		"--kibana-url", srv.URL,
		"--rule", rulePath,
		"--redact",
		"--disclose-candidate-paths",
		"--json-out", jsonPath,
		"--sarif-out", sarifPath,
		"--github-summary-out", summaryPath,
		"--github-outputs", outputsPath,
		"--github-annotations",
	}, &stdout, &stderr)
	if code != report.ExitFindings {
		t.Fatalf("scan exit = %d, want %d\nstderr: %s", code, report.ExitFindings, stderr.String())
	}

	// Verify SARIF includes exact selector line (line 6) and repo path even when --redact is set.
	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           *struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(sarifRaw, &sarif); err != nil {
		t.Fatal(err)
	}
	loc := sarif.Runs[0].Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "detections/windows/missing-sysmon.json" {
		t.Fatalf("SARIF URI = %q, want detections/windows/missing-sysmon.json", loc.ArtifactLocation.URI)
	}
	if loc.Region == nil || loc.Region.StartLine != 6 {
		t.Fatalf("SARIF Region = %+v, want StartLine 6", loc.Region)
	}
	if strings.Contains(string(sarifRaw), "missing-sysmon-*") || strings.Contains(string(sarifRaw), "Sysmon") {
		t.Fatalf("redacted SARIF leaked SIEM/rule names:\n%s", sarifRaw)
	}

	// Verify structured outputs match authoritative report state.
	outputsRaw, err := os.ReadFile(outputsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"outcome=blocked\n",
		"exit-code=1\n",
		"dead-count=1\n",
		"impaired-count=0\n",
		"gated-findings=1\n",
		"report-path=" + jsonPath + "\n",
		"sarif-path=" + sarifPath + "\n",
	} {
		if !strings.Contains(string(outputsRaw), want) {
			t.Fatalf("github outputs missing %q:\n%s", want, outputsRaw)
		}
	}

	// Verify GitHub summary discloses candidate path:line while redacting SIEM selector/rule names.
	summaryRaw, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(summaryRaw), "`detections/windows/missing-sysmon.json:6`") {
		t.Fatalf("summary missing candidate path:line:\n%s", summaryRaw)
	}
	if strings.Contains(string(summaryRaw), "missing-sysmon-*") {
		t.Fatalf("summary leaked redacted pattern:\n%s", summaryRaw)
	}

	// Verify native annotation emits exact line=6 and stdout never leaks raw ::error::injected from rule name.
	if !strings.Contains(stdout.String(), "::error file=detections/windows/missing-sysmon.json,line=6,title=") {
		t.Fatalf("stdout missing native line-accurate annotation:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "::error::injected") {
		t.Fatalf("stdout failed to neutralize workflow command injection:\n%s", stdout.String())
	}

	// Verify --disclose-candidate-paths=false hides paths even on an unredacted scan.
	unredactedSarif := filepath.Join(outDir, "unredacted-no-paths.sarif")
	stdout.Reset()
	stderr.Reset()
	code = cli.Run([]string{
		"scan",
		"--es-url", srv.URL,
		"--kibana-url", srv.URL,
		"--rule", rulePath,
		"--disclose-candidate-paths=false",
		"--sarif-out", unredactedSarif,
	}, &stdout, &stderr)
	if code != report.ExitFindings {
		t.Fatalf("unredacted no-paths exit = %d, want %d\nstderr: %s", code, report.ExitFindings, stderr.String())
	}
	rawNoPath, err := os.ReadFile(unredactedSarif)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawNoPath), "detections/windows/missing-sysmon.json") {
		t.Fatalf("SARIF disclosed candidate path despite --disclose-candidate-paths=false:\n%s", rawNoPath)
	}
	// And check that stdout neutralized "::error::injected" under GITHUB_ACTIONS=true!
	if strings.Contains(stdout.String(), "::error::injected") {
		t.Fatalf("unredacted stdout failed to neutralize :: under GITHUB_ACTIONS=true:\n%s", stdout.String())
	}
}
