package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/report"
)

type assessmentSnapshotBackend struct {
	stateIsolationBackend
	replaceConfig func() error
}

func (b *assessmentSnapshotBackend) Rules(ctx context.Context) ([]backend.Rule, error) {
	if replace := b.replaceConfig; replace != nil {
		b.replaceConfig = nil
		if err := replace(); err != nil {
			return nil, err
		}
	}
	return b.stateIsolationBackend.Rules(ctx)
}

func TestFleetScanUsesValidatedAssessmentSnapshot(t *testing.T) {
	const initialPolicy = `{"version":1,"gate_classes":["dead-detection"]}`
	const updatedPolicy = `{"version":1,"gate_classes":["source-degraded"]}`
	const initialDowntime = `{"windows":[{"name":"morning","sources":["logs-app"],"start":"00:00","end":"12:00","timezone":"UTC"},{"name":"evening","sources":["logs-app"],"start":"12:00","end":"00:00","timezone":"UTC"}]}`
	const updatedDowntime = `{"windows":[]}`
	dir := t.TempDir()
	policyPath, downtimePath := filepath.Join(dir, "policy.json"), filepath.Join(dir, "downtime.json")
	writeConfig := func(policy, downtime string) error {
		if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
			return err
		}
		return os.WriteFile(downtimePath, []byte(downtime), 0o600)
	}
	if err := writeConfig(initialPolicy, initialDowntime); err != nil {
		t.Fatal(err)
	}
	probe := &assessmentSnapshotBackend{
		stateIsolationBackend: stateIsolationBackend{source: backend.Source{
			Name: "logs-app", Docs: 10, LastEvent: time.Now().UTC().Add(-2 * time.Hour),
		}},
		replaceConfig: func() error { return writeConfig(updatedPolicy, updatedDowntime) },
	}
	instances := []fleetInstance{{
		name: "lab", targetID: "target-lab", backend: probe, policyFile: policyPath,
	}}
	options := connOpts{maxStale: time.Hour, downtimeFile: downtimePath}
	scan := func() *report.Report {
		t.Helper()
		fleet, _ := scanFleet(instances, options, func(inst fleetInstance, o connOpts) (scanResult, error) {
			return scanOnce(context.Background(), inst.backend, o, inst.name, inst.targetID)
		})
		if len(fleet.Errors) != 0 || len(fleet.Instances) != 1 {
			t.Fatalf("fleet returned %d reports and errors %+v", len(fleet.Instances), fleet.Errors)
		}
		return fleet.Instances[0]
	}
	checkReport := func(r *report.Report, id, gateClass, status string, expectedDowntime bool) {
		t.Helper()
		if r.Scope.ConfigurationID != id {
			t.Errorf("configuration ID = %q, want %q", r.Scope.ConfigurationID, id)
		}
		if r.Policy == nil || len(r.Policy.GateClasses) != 1 || r.Policy.GateClasses[0] != gateClass {
			t.Errorf("policy = %+v, want gate class %q", r.Policy, gateClass)
		}
		if len(r.Sources) != 1 || r.Sources[0].Status != status || r.Sources[0].ExpectedDowntime != expectedDowntime {
			t.Errorf("sources = %+v, want %s with expected downtime %t", r.Sources, status, expectedDowntime)
		}
	}
	// The IDs use the assessment identity recipe from before snapshotting.
	checkReport(scan(), "config-d68edc7153fac0492530", report.FindingDead, "maintenance", true)
	checkReport(scan(), "config-4f07fc9cbd1da302741d", report.FindingSourceDegraded, "stale", false)
	if err := os.WriteFile(policyPath, []byte(updatedPolicy+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkReport(scan(), "config-d6657ce01658a9309682", report.FindingSourceDegraded, "stale", false)
}
