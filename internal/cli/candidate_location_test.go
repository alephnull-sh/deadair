package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alephnull-sh/deadair/internal/cli"
	"github.com/alephnull-sh/deadair/internal/report"
)

func TestCandidateLocationSARIF(t *testing.T) {
	srv := fixtureServer(t)
	defer srv.Close()
	t.Setenv("DEADAIR_API_KEY", "testkey")

	workspace := t.TempDir()
	outside := t.TempDir()
	t.Chdir(workspace)

	writeRule := func(path, logicalID, objectID, index string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		data := fmt.Sprintf(
			"{\"id\":%q,\"rule_id\":%q,\"name\":%q,\"enabled\":true,\"severity\":\"high\",\"index\":[%q]}",
			objectID, logicalID, logicalID, index,
		)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dead := filepath.Join("rules", "01 nested", "missing #+%.json")
	colliding := filepath.Join("rules", "02-other.json")
	external := filepath.Join(outside, "private-origin.json")
	writeRule(dead, "candidate-dead", "dead-object", "missing-*")
	writeRule(colliding, "candidate-healthy", "candidate-dead", "logs-endpoint.events.*")
	writeRule(external, "candidate-external", "external-object", "missing-*")

	assertArtifact := func(t *testing.T, wantURI string, candidateArgs ...string) {
		t.Helper()
		sarifPath := filepath.Join(t.TempDir(), "results.sarif")
		var stdout, stderr bytes.Buffer
		args := []string{"scan", "--es-url", srv.URL, "--kibana-url", srv.URL, "--sarif-out", sarifPath}
		if code := cli.Run(append(args, candidateArgs...), &stdout, &stderr); code != report.ExitFindings {
			t.Fatalf("scan exit = %d, want %d\nstderr: %s", code, report.ExitFindings, stderr.String())
		}
		data, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatal(err)
		}
		var log struct {
			Runs []struct {
				Results []struct {
					RuleID    string
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct{ URI string }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(data, &log); err != nil {
			t.Fatal(err)
		}
		var uris []string
		for _, run := range log.Runs {
			for _, result := range run.Results {
				if result.RuleID == "deadair/dead-detection/disconnected" {
					for _, location := range result.Locations {
						uris = append(uris, location.PhysicalLocation.ArtifactLocation.URI)
					}
				}
			}
		}
		if len(uris) != 1 || uris[0] != wantURI {
			t.Errorf("disconnected finding artifact URIs = %q, want [%q]", uris, wantURI)
		}
	}

	const candidateURI = "rules/01%20nested/missing%20%23%2B%25.json"
	const fallbackURI = "deadair-report.json"
	t.Run("nested path with logical and object ID collision", func(t *testing.T) {
		assertArtifact(t, candidateURI, "--rule", "rules")
	})
	t.Run("in-workspace absolute input", func(t *testing.T) {
		assertArtifact(t, candidateURI, "--rule", filepath.Join(workspace, dead))
	})
	t.Run("out-of-workspace absolute input", func(t *testing.T) {
		assertArtifact(t, fallbackURI, "--rule", external)
	})
	t.Run("out-of-workspace relative input", func(t *testing.T) {
		relative, err := filepath.Rel(workspace, external)
		if err != nil {
			t.Fatal(err)
		}
		assertArtifact(t, fallbackURI, "--rule", relative)
	})
	t.Run("redacted", func(t *testing.T) {
		assertArtifact(t, fallbackURI, "--rule", "rules", "--redact")
	})
	t.Run("symlink to out-of-workspace file", func(t *testing.T) {
		link := filepath.Join("rules", "outside-link.json")
		if err := os.Symlink(external, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("creating symlink: %v", err)
			}
			t.Fatal(err)
		}
		assertArtifact(t, fallbackURI, "--rule", link)
	})
	t.Run("symlink to in-workspace file", func(t *testing.T) {
		link := filepath.Join("rules", "inside-link.json")
		if err := os.Symlink(filepath.Join(workspace, dead), link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("creating symlink: %v", err)
			}
			t.Fatal(err)
		}
		assertArtifact(t, candidateURI, "--rule", link)
	})
}
