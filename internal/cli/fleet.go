package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	backendpkg "github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
	"github.com/alephnull-sh/deadair/internal/health"
	"github.com/alephnull-sh/deadair/internal/report"
)

// fleetConfig lists the instances (tenants / deployments) one scan covers.
// Secrets are referenced by env var or file, never inline.
type fleetConfig struct {
	Instances []instanceSpec `json:"instances"`
}

type instanceSpec struct {
	Name             string                     `json:"name"`
	Backend          string                     `json:"backend"` // elastic | opensearch | sentinel
	ESURL            string                     `json:"es_url"`
	KibanaURL        string                     `json:"kibana_url"`
	OpenSearchURL    string                     `json:"opensearch_url"`
	Subscription     string                     `json:"azure_subscription_id"`
	ResourceGroup    string                     `json:"azure_resource_group"`
	Workspace        string                     `json:"sentinel_workspace"`
	WorkspaceID      string                     `json:"sentinel_workspace_id"`
	RemoteWorkspaces []sentinel.RemoteWorkspace `json:"sentinel_remote_workspaces,omitempty"`
	Username         string                     `json:"username"`
	APIKeyEnv        string                     `json:"api_key_env"`
	APIKeyFile       string                     `json:"api_key_file"`
	PasswordEnv      string                     `json:"password_env"`
	PasswordFile     string                     `json:"password_file"`
	Space            string                     `json:"space"`
	CACert           string                     `json:"ca_cert"`
	Insecure         bool                       `json:"insecure_skip_verify"`
	PolicyFile       string                     `json:"policy_file,omitempty"`
	DowntimeFile     string                     `json:"downtime_file,omitempty"`
}

// fleetInstance is one resolved scan target.
type fleetInstance struct {
	name         string
	targetID     string
	backend      backendpkg.Backend
	policyFile   string
	downtimeFile string
}

func backendTargetID(backendName string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(backendName))))
	for _, part := range parts {
		h.Write([]byte{0})
		h.Write([]byte(canonicalTargetPart(part)))
	}
	return fmt.Sprintf("target-%x", h.Sum(nil)[:10])
}

func canonicalTargetPart(part string) string {
	part = strings.TrimRight(strings.TrimSpace(part), "/")
	parsed, err := url.Parse(part)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return part
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	return strings.TrimRight(parsed.String(), "/")
}

func sentinelTargetID(subscription, resourceGroup, workspace string, remotes ...sentinel.RemoteWorkspace) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(subscription)),
		strings.ToLower(strings.TrimSpace(resourceGroup)),
		strings.ToLower(strings.TrimSpace(workspace)),
	}
	parts = append(parts, sentinel.RemoteWorkspaceIdentitySet(remotes)...)
	return backendTargetID("sentinel", parts...)
}

type assessmentConfiguration struct {
	policy *report.Policy
	check  health.Check
	id     string
}

func loadAssessmentConfiguration(o connOpts, scanBackend backendpkg.Backend) (assessmentConfiguration, error) {
	config := assessmentConfiguration{check: health.Check{MaxStale: o.maxStale}}
	policyDigest, downtimeDigest := "none", "none"
	if o.policyFile != "" {
		data, err := os.ReadFile(o.policyFile)
		if err != nil {
			return assessmentConfiguration{}, fmt.Errorf("reading policy file: %w", err)
		}
		config.policy, err = report.ParsePolicy(data, time.Now().UTC())
		if err != nil {
			return assessmentConfiguration{}, err
		}
		policyDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	if o.downtimeFile != "" {
		data, err := os.ReadFile(o.downtimeFile)
		if err != nil {
			return assessmentConfiguration{}, fmt.Errorf("reading downtime file for scan identity: %w", err)
		}
		config.check.Downtime, err = health.ParseDowntime(data)
		if err != nil {
			return assessmentConfiguration{}, err
		}
		downtimeDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	config.id = assessmentConfigurationID(o, scanBackend, downtimeDigest, policyDigest)
	return config, nil
}

func assessmentConfigurationID(o connOpts, scanBackend backendpkg.Backend, downtimeDigest, policyDigest string) string {
	h := sha256.New()
	fmt.Fprintf(h, "max-stale=%s\nstateful=%t\nschema=%t\nvolume-warmup=%s\nvolume-hysteresis=%d\nvolume-min-samples=%d\nvolume-z-threshold=%g\n",
		o.maxStale, o.stateFile != "", o.schemaTrack, o.volumeWarmup, o.volumeHysteresis, o.volumeMinSamples, o.volumeZThreshold)
	fmt.Fprintf(h, "downtime=%s\npolicy=%s\n", downtimeDigest, policyDigest)
	if client, ok := scanBackend.(*sentinel.Client); ok {
		fmt.Fprintln(h, "sentinel-remotes=")
		for _, identity := range sentinel.RemoteWorkspaceIdentitySet(client.RemoteWorkspaces) {
			fmt.Fprintf(h, "%x\n", sha256.Sum256([]byte(identity)))
		}
	}
	return fmt.Sprintf("config-%x", h.Sum(nil)[:10])
}

func (s instanceSpec) secret(env, file, label string) (string, error) {
	if env != "" && file != "" {
		return "", fmt.Errorf("choose either an environment variable or a file for %s", label)
	}
	if file != "" {
		return readSecretFile(file, label)
	}
	if env != "" {
		value := os.Getenv(env)
		if strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("%s environment variable %q is unset or empty", label, env)
		}
		return value, nil
	}
	return "", nil
}

func validateInstanceName(name string) error {
	valid := len(name) > 0 && len(name) <= 64 && !strings.HasSuffix(name, ".")
	for i, c := range name {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-') {
			valid = false
		}
	}
	stem := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		valid = false
	}
	if !valid {
		return fmt.Errorf("instance name %q must be a portable name of 1–64 ASCII letters, digits, dots, underscores or hyphens; start with a letter or digit and avoid trailing dots and reserved device names", name)
	}
	return nil
}

func fleetStatePath(base, name string) (string, error) {
	if err := validateInstanceName(name); err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(base), filepath.Base(base)+"."+name), nil
}

func (o *connOpts) buildInstance(s instanceSpec) (fleetInstance, error) {
	if err := validateInstanceName(s.Name); err != nil {
		return fleetInstance{}, err
	}
	if s.PolicyFile != "" {
		if _, err := report.LoadPolicy(s.PolicyFile, time.Now().UTC()); err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
	}
	if s.DowntimeFile != "" {
		if _, err := health.LoadDowntimeFile(s.DowntimeFile); err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
	}
	io := *o
	io.caCert, io.insecureTLS = s.CACert, s.Insecure
	hc, err := io.httpClient(os.Stderr)
	if err != nil {
		return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
	}
	switch s.Backend {
	case "", "elastic":
		if s.ESURL == "" || s.KibanaURL == "" {
			return fleetInstance{}, fmt.Errorf("instance %q: es_url and kibana_url are required", s.Name)
		}
		key, err := s.secret(s.APIKeyEnv, s.APIKeyFile, "api key")
		if err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
		return fleetInstance{
			name: s.Name, targetID: backendTargetID("elastic", s.ESURL, s.KibanaURL, s.Space),
			policyFile: s.PolicyFile, downtimeFile: s.DowntimeFile,
			backend: &elastic.Client{
				ESURL: s.ESURL, KibanaURL: s.KibanaURL, APIKey: key, Space: s.Space,
				HTTP: hc, Concurrency: o.concurrency,
			},
		}, nil
	case "opensearch":
		if s.OpenSearchURL == "" {
			return fleetInstance{}, fmt.Errorf("instance %q: opensearch_url is required", s.Name)
		}
		password, err := s.secret(s.PasswordEnv, s.PasswordFile, "password")
		if err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
		key, err := s.secret(s.APIKeyEnv, s.APIKeyFile, "api key")
		if err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
		if err := validateOpenSearchAuth(s.Username, password, key); err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
		return fleetInstance{
			name: s.Name, targetID: backendTargetID("opensearch", s.OpenSearchURL),
			policyFile: s.PolicyFile, downtimeFile: s.DowntimeFile,
			backend: &opensearch.Client{
				URL: s.OpenSearchURL, Username: s.Username, Password: password, APIKey: key,
				HTTP: hc, Concurrency: o.concurrency,
			},
		}, nil
	case "sentinel":
		client, err := sentinel.NewClient(sentinel.Config{
			SubscriptionID:   s.Subscription,
			ResourceGroup:    s.ResourceGroup,
			WorkspaceName:    s.Workspace,
			WorkspaceID:      s.WorkspaceID,
			RemoteWorkspaces: s.RemoteWorkspaces,
			HTTP:             hc,
			Concurrency:      o.concurrency,
		})
		if err != nil {
			return fleetInstance{}, fmt.Errorf("instance %q: %w", s.Name, err)
		}
		return fleetInstance{
			name: s.Name, targetID: sentinelTargetID(s.Subscription, s.ResourceGroup, s.Workspace, s.RemoteWorkspaces...),
			policyFile: s.PolicyFile, downtimeFile: s.DowntimeFile,
			backend: client,
		}, nil
	default:
		return fleetInstance{}, fmt.Errorf("instance %q: unknown backend %q", s.Name, s.Backend)
	}
}

// resolveInstances returns the scan targets: the --fleet file when given,
// otherwise the single instance described by flags/env.
func (o *connOpts) resolveInstances(stderr io.Writer) ([]fleetInstance, error) {
	if o.fleetFile == "" {
		c, err := o.client(stderr)
		if err != nil {
			return nil, err
		}
		name := o.instanceName
		if name == "" {
			name = c.Name()
		}
		targetID := ""
		switch c.Name() {
		case "elastic":
			targetID = backendTargetID(c.Name(), o.esURL, o.kibanaURL, o.kibanaSpace)
		case "opensearch":
			targetID = backendTargetID(c.Name(), o.opensearchURL)
		case "sentinel":
			client, ok := c.(*sentinel.Client)
			if !ok {
				return nil, fmt.Errorf("internal error: Sentinel backend has type %T", c)
			}
			targetID = sentinelTargetID(o.azureSubscriptionID, o.azureResourceGroup, o.sentinelWorkspace, client.RemoteWorkspaces...)
		}
		return []fleetInstance{{name: name, targetID: targetID, backend: c}}, nil
	}
	if o.sentinelRemotesFile != "" {
		return nil, fmt.Errorf("--sentinel-remotes applies to a single Sentinel target; put sentinel_remote_workspaces on each fleet instance")
	}
	data, err := os.ReadFile(o.fleetFile)
	if err != nil {
		return nil, fmt.Errorf("reading fleet file: %w", err)
	}
	var cfg fleetConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing fleet file: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("fleet file must contain one JSON object")
	}
	if len(cfg.Instances) == 0 {
		return nil, fmt.Errorf("fleet file lists no instances")
	}
	if o.hasCandidateRules() {
		backends := map[string]bool{}
		for _, s := range cfg.Instances {
			name := strings.ToLower(strings.TrimSpace(s.Backend))
			if name == "" {
				name = "elastic"
			}
			backends[name] = true
		}
		if len(backends) > 1 {
			return nil, fmt.Errorf("--rule cannot scan a mixed-backend fleet because candidate file formats are backend-specific")
		}
	}
	out := make([]fleetInstance, 0, len(cfg.Instances))
	seen := map[string]bool{}
	for _, s := range cfg.Instances {
		if err := validateInstanceName(s.Name); err != nil {
			return nil, err
		}
		key := strings.ToLower(s.Name)
		if seen[key] {
			return nil, fmt.Errorf("duplicate instance name %q", s.Name)
		}
		seen[key] = true
	}
	for _, s := range cfg.Instances {
		inst, err := o.buildInstance(s)
		if err != nil {
			return nil, err
		}
		out = append(out, inst)
	}
	return out, nil
}

// scanFleet scans every instance (sequentially by default, or up to
// o.fleetConcurrency in parallel) and tolerates per-instance failures: one
// dead tenant connection must not hide the other eleven. Results are always
// assembled in deterministic input order, and state files stay per-instance.
func scanFleet(instances []fleetInstance, o connOpts, run func(fleetInstance, connOpts) (scanResult, error)) (*report.FleetReport, []scanResult) {
	type instanceOutcome struct {
		result scanResult
		err    *report.InstanceError
	}
	outcomes := make([]instanceOutcome, len(instances))
	evalInstance := func(idx int, inst fleetInstance) {
		io := o
		if inst.policyFile != "" {
			io.policyFile = inst.policyFile
		}
		if inst.downtimeFile != "" {
			io.downtimeFile = inst.downtimeFile
		}
		if o.stateFile != "" && len(instances) > 1 {
			var err error
			io.stateFile, err = fleetStatePath(o.stateFile, inst.name)
			if err != nil {
				outcomes[idx] = instanceOutcome{err: &report.InstanceError{Instance: inst.name, Error: err.Error()}}
				return
			}
		}
		res, err := run(inst, io)
		if err != nil {
			outcomes[idx] = instanceOutcome{err: &report.InstanceError{Instance: inst.name, Error: err.Error()}}
			return
		}
		res.report.Instance = inst.name
		outcomes[idx] = instanceOutcome{result: res}
	}

	if o.fleetConcurrency > 1 && len(instances) > 1 {
		workers := o.fleetConcurrency
		if workers > len(instances) {
			workers = len(instances)
		}
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		for i, inst := range instances {
			i, inst := i, inst
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				evalInstance(i, inst)
			}()
		}
		wg.Wait()
	} else {
		for i, inst := range instances {
			evalInstance(i, inst)
		}
	}

	var reports []*report.Report
	var errs []report.InstanceError
	var commits []scanResult
	for _, out := range outcomes {
		if out.err != nil {
			errs = append(errs, *out.err)
			continue
		}
		reports = append(reports, out.result.report)
		commits = append(commits, out.result)
	}
	return report.BuildFleetWithVersion(reports, errs, Version), commits
}

func printFleetSummary(w io.Writer, f *report.FleetReport) {
	fmt.Fprintf(w, "deadair fleet — %s", countLabel(f.Summary.Instances, "instance", "instances"))
	if f.Summary.InstancesFailed > 0 {
		fmt.Fprintf(w, ", %d failed", f.Summary.InstancesFailed)
	}
	fmt.Fprintln(w)
	for _, r := range f.Instances {
		unused := humanBytes(r.Summary.UnusedBytes) + " unused"
		showUnused := true
		switch r.Summary.UnusedTelemetryAssessment {
		case report.UnusedAssessmentUnavailable:
			if strings.EqualFold(r.Backend, "sentinel") {
				showUnused = false
			} else {
				unused = "unused not assessed"
			}
		case report.UnusedAssessmentNotApplicable:
			unused = "unused not applicable"
		}
		fmt.Fprintf(w, "  %s (%s): %d dead, %d impaired, %s",
			r.Instance, r.Backend, r.Summary.DeadDetections, r.Summary.ImpairedDetections,
			countLabel(r.Summary.DegradedSources, "degraded source", "degraded sources"))
		if showUnused {
			fmt.Fprintf(w, ", %s", unused)
		}
		fmt.Fprintln(w)
	}
	for _, e := range f.Errors {
		fmt.Fprintf(w, "  %s: scan failed: %s\n", e.Instance, e.Error)
	}
	shown := 0
	for _, ru := range f.Rollups {
		if ru.DeadIn+ru.ImpairedIn < 2 && f.Summary.Instances > 1 {
			continue // fleet section highlights cross-tenant repeats
		}
		if shown == 0 {
			fmt.Fprintln(w, "\nFLEET: findings across tenants")
		}
		if shown >= 10 {
			fmt.Fprintln(w, "  … more in --json")
			break
		}
		shown++
		fmt.Fprintf(w, "  [%s] %s —", ru.Severity, ru.Name)
		if ru.DeadIn > 0 {
			fmt.Fprintf(w, " dead in %d of %d", ru.DeadIn, ru.Of)
		}
		if ru.ImpairedIn > 0 {
			fmt.Fprintf(w, " impaired in %d of %d", ru.ImpairedIn, ru.Of)
		}
		fmt.Fprintln(w)
	}
}
