package cli

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	backendpkg "github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/elastic"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
)

type connOpts struct {
	backendName            string
	esURL                  string
	kibanaURL              string
	opensearchURL          string
	opensearchUsername     string
	opensearchPasswordFile string
	azureSubscriptionID    string
	azureResourceGroup     string
	sentinelWorkspace      string
	sentinelWorkspaceID    string
	sentinelRemotesFile    string
	apiKeyFile             string
	timeout                time.Duration
	concurrency            int
	fleetConcurrency       int
	maxStale               time.Duration
	include                patternList
	exclude                patternList
	downtimeFile           string
	stateFile              string
	volumeWarmup           time.Duration
	volumeHysteresis       int
	volumeMinSamples       int
	volumeZThreshold       float64
	schemaTrack            bool
	ruleFile               string      // single candidate path (used by internal callers/tests)
	ruleFiles              patternList // repeatable --rule file or directory paths
	caCert                 string
	insecureTLS            bool
	kibanaSpace            string
	fleetFile              string
	instanceName           string
	policyFile             string
}

func (o connOpts) hasCandidateRules() bool {
	return o.ruleFile != "" || len(o.ruleFiles) > 0
}

func (o connOpts) effectiveRulePaths() []string {
	var paths []string
	if strings.TrimSpace(o.ruleFile) != "" {
		paths = append(paths, strings.TrimSpace(o.ruleFile))
	}
	for _, p := range o.ruleFiles {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func addBackendFlags(fs *flag.FlagSet, o *connOpts) {
	addSourceFlags(fs, o)
	fs.StringVar(&o.kibanaURL, "kibana-url", os.Getenv("DEADAIR_KIBANA_URL"), "Kibana base URL (env DEADAIR_KIBANA_URL)")
	fs.StringVar(&o.sentinelRemotesFile, "sentinel-remotes", os.Getenv("DEADAIR_SENTINEL_REMOTES"), "JSON file explicitly mapping literal workspace() targets (env DEADAIR_SENTINEL_REMOTES)")
	fs.IntVar(&o.concurrency, "concurrency", 4, "max parallel source-health and input-resolution queries (Sentinel caps at 2)")
	fs.IntVar(&o.fleetConcurrency, "fleet-concurrency", 1, "max fleet instances scanned in parallel")
	fs.StringVar(&o.kibanaSpace, "kibana-space", "", "Kibana space holding the detection rules (default: default space)")
	fs.StringVar(&o.fleetFile, "fleet", "", "fleet config JSON: scan multiple instances/tenants in one run")
	fs.StringVar(&o.instanceName, "instance-name", "", "instance label in reports and metrics (default: backend name)")
}

// addSourceFlags is shared by scans and read-only queries against one local source.
func addSourceFlags(fs *flag.FlagSet, o *connOpts) {
	fs.StringVar(&o.backendName, "backend", envOr("DEADAIR_BACKEND", "elastic"), "backend to scan: elastic, opensearch, or sentinel (env DEADAIR_BACKEND)")
	fs.StringVar(&o.esURL, "es-url", os.Getenv("DEADAIR_ES_URL"), "Elasticsearch base URL (env DEADAIR_ES_URL)")
	fs.StringVar(&o.opensearchURL, "opensearch-url", os.Getenv("DEADAIR_OPENSEARCH_URL"), "OpenSearch base URL (env DEADAIR_OPENSEARCH_URL)")
	fs.StringVar(&o.opensearchUsername, "opensearch-username", os.Getenv("DEADAIR_OPENSEARCH_USERNAME"), "OpenSearch username for basic auth (env DEADAIR_OPENSEARCH_USERNAME)")
	fs.StringVar(&o.opensearchPasswordFile, "opensearch-password-file", "", "file containing the OpenSearch password (default: env DEADAIR_OPENSEARCH_PASSWORD)")
	fs.StringVar(&o.azureSubscriptionID, "azure-subscription", os.Getenv("DEADAIR_AZURE_SUBSCRIPTION_ID"), "Azure subscription ID (env DEADAIR_AZURE_SUBSCRIPTION_ID)")
	fs.StringVar(&o.azureResourceGroup, "azure-resource-group", os.Getenv("DEADAIR_AZURE_RESOURCE_GROUP"), "Azure resource group containing the Sentinel workspace (env DEADAIR_AZURE_RESOURCE_GROUP)")
	fs.StringVar(&o.sentinelWorkspace, "sentinel-workspace", os.Getenv("DEADAIR_SENTINEL_WORKSPACE"), "Sentinel Log Analytics workspace resource name (env DEADAIR_SENTINEL_WORKSPACE)")
	fs.StringVar(&o.sentinelWorkspaceID, "sentinel-workspace-id", os.Getenv("DEADAIR_SENTINEL_WORKSPACE_ID"), "optional Log Analytics customer ID override (env DEADAIR_SENTINEL_WORKSPACE_ID; discovered through ARM by default)")
	fs.StringVar(&o.apiKeyFile, "api-key-file", "", "file containing the API key (default: env DEADAIR_API_KEY)")
	fs.DurationVar(&o.timeout, "timeout", 60*time.Second, "overall timeout per scan")
	fs.StringVar(&o.caCert, "ca-cert", "", "PEM file with the CA that signed the SIEM's TLS certificate")
	fs.BoolVar(&o.insecureTLS, "insecure-skip-verify", false, "skip TLS certificate verification (testing only)")
}

func addAssessmentFlags(fs *flag.FlagSet, o *connOpts) {
	fs.DurationVar(&o.maxStale, "max-stale", 30*time.Minute, "freshness window before a source counts as stale")
	fs.Var(&o.include, "include", "source name pattern to include; repeatable, default includes all sources")
	fs.Var(&o.exclude, "exclude", "source name pattern to exclude; repeatable, wins over --include")
	fs.StringVar(&o.downtimeFile, "downtime-file", "", "JSON file describing expected per-source downtime windows")
	fs.StringVar(&o.stateFile, "state-file", "", "state file for volume baselines, warmup, and hysteresis (created 0600 on POSIX)")
	fs.DurationVar(&o.volumeWarmup, "volume-warmup", 24*time.Hour, "time a source must be observed before volume-baseline findings can fire")
	fs.IntVar(&o.volumeHysteresis, "volume-hysteresis", 2, "consecutive low-volume scans required before a volume finding fires")
	fs.IntVar(&o.volumeMinSamples, "volume-min-samples", 4, "same weekday/hour samples required before volume baselines evaluate")
	fs.Float64Var(&o.volumeZThreshold, "volume-z-threshold", 3, "negative z-score threshold for low-volume findings")
	fs.BoolVar(&o.schemaTrack, "schema", false, "track field_caps schema drift; requires --state-file")
	fs.StringVar(&o.policyFile, "policy", "", "local JSON policy for source freshness, accepted findings, and gate classes")
}

type patternList []string

func (p *patternList) String() string {
	if p == nil {
		return ""
	}
	return strings.Join(*p, ",")
}

func (p *patternList) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	*p = append(*p, value)
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func readSecretFile(path, label string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s file: %w", label, err)
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", fmt.Errorf("%s file is empty", label)
	}
	return value, nil
}

// httpClient preserves standard proxy and connection settings, then applies
// --ca-cert / --insecure-skip-verify.
func (o *connOpts) httpClient(stderr io.Writer) (*http.Client, error) {
	tc := &tls.Config{InsecureSkipVerify: o.insecureTLS}
	if o.insecureTLS {
		fmt.Fprintln(stderr, "deadair: warning: TLS certificate verification disabled")
	}
	if o.caCert != "" {
		pem, err := os.ReadFile(o.caCert)
		if err != nil {
			return nil, fmt.Errorf("reading ca cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates parsed from %s", o.caCert)
		}
		tc.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tc
	return &http.Client{Timeout: o.timeout, Transport: transport}, nil
}

func (o *connOpts) elasticClient(stderr io.Writer) (backendpkg.Backend, error) {
	if o.esURL == "" {
		return nil, fmt.Errorf("--es-url is required (or DEADAIR_ES_URL)")
	}
	key := os.Getenv("DEADAIR_API_KEY")
	if o.apiKeyFile != "" {
		fileKey, err := readSecretFile(o.apiKeyFile, "api key")
		if err != nil {
			return nil, err
		}
		key = fileKey
	}
	if key == "" {
		fmt.Fprintln(stderr, "deadair: warning: no API key (DEADAIR_API_KEY or --api-key-file); connecting unauthenticated")
	}
	hc, err := o.httpClient(stderr)
	if err != nil {
		return nil, err
	}
	return &elastic.Client{
		ESURL:       o.esURL,
		KibanaURL:   o.kibanaURL,
		APIKey:      key,
		Space:       o.kibanaSpace,
		HTTP:        hc,
		Concurrency: o.concurrency,
	}, nil
}

func validateOpenSearchAuth(username, password, key string) error {
	if (strings.TrimSpace(username) == "") != (strings.TrimSpace(password) == "") ||
		(username != "" && strings.TrimSpace(username) == "") {
		return fmt.Errorf("OpenSearch basic auth requires both username and password")
	}
	if key != "" && username != "" {
		return fmt.Errorf("OpenSearch auth is ambiguous: use either API key auth or username/password, not both")
	}
	return nil
}

func (o *connOpts) openSearchClient(stderr io.Writer) (backendpkg.Backend, error) {
	if o.opensearchURL == "" {
		return nil, fmt.Errorf("--opensearch-url is required (or DEADAIR_OPENSEARCH_URL)")
	}
	username := o.opensearchUsername
	password := os.Getenv("DEADAIR_OPENSEARCH_PASSWORD")
	if o.opensearchPasswordFile != "" {
		if password != "" {
			return nil, fmt.Errorf("choose either DEADAIR_OPENSEARCH_PASSWORD or --opensearch-password-file")
		}
		filePassword, err := readSecretFile(o.opensearchPasswordFile, "OpenSearch password")
		if err != nil {
			return nil, err
		}
		password = filePassword
	}
	if (username == "") != (password == "") {
		return nil, fmt.Errorf("OpenSearch basic auth requires both DEADAIR_OPENSEARCH_USERNAME/--opensearch-username and DEADAIR_OPENSEARCH_PASSWORD/--opensearch-password-file")
	}

	key := os.Getenv("DEADAIR_OPENSEARCH_API_KEY")
	if o.apiKeyFile != "" {
		if key != "" || os.Getenv("DEADAIR_API_KEY") != "" {
			return nil, fmt.Errorf("choose either an API key environment variable or --api-key-file")
		}
		fileKey, err := readSecretFile(o.apiKeyFile, "api key")
		if err != nil {
			return nil, err
		}
		key = fileKey
	}
	if key == "" && username == "" {
		key = os.Getenv("DEADAIR_API_KEY")
	}
	if err := validateOpenSearchAuth(username, password, key); err != nil {
		return nil, err
	}
	if key == "" && username == "" {
		fmt.Fprintln(stderr, "deadair: warning: no OpenSearch auth (DEADAIR_OPENSEARCH_API_KEY, DEADAIR_API_KEY, --api-key-file, or username/password); connecting unauthenticated")
	}
	hc, err := o.httpClient(stderr)
	if err != nil {
		return nil, err
	}
	return &opensearch.Client{
		URL:         o.opensearchURL,
		Username:    username,
		Password:    password,
		APIKey:      key,
		HTTP:        hc,
		Concurrency: o.concurrency,
	}, nil
}

func (o *connOpts) sentinelClient(stderr io.Writer) (backendpkg.Backend, error) {
	hc, err := o.httpClient(stderr)
	if err != nil {
		return nil, err
	}
	remotes, err := loadSentinelRemotes(o.sentinelRemotesFile)
	if err != nil {
		return nil, err
	}
	return sentinel.NewClient(sentinel.Config{
		SubscriptionID:   o.azureSubscriptionID,
		ResourceGroup:    o.azureResourceGroup,
		WorkspaceName:    o.sentinelWorkspace,
		WorkspaceID:      o.sentinelWorkspaceID,
		RemoteWorkspaces: remotes,
		HTTP:             hc,
		Concurrency:      o.concurrency,
	})
}

func loadSentinelRemotes(path string) ([]sentinel.RemoteWorkspace, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading Sentinel remote-workspace file: %w", err)
	}
	remotes, err := sentinel.ParseRemoteWorkspaces(data)
	if err != nil {
		return nil, err
	}
	return remotes, nil
}

func (o *connOpts) client(stderr io.Writer) (backendpkg.Backend, error) {
	name := strings.ToLower(strings.TrimSpace(o.backendName))
	if (name == "" || name == "elastic") && (o.esURL == "" || o.kibanaURL == "") {
		return nil, fmt.Errorf("no deployment configured: set DEADAIR_ES_URL and DEADAIR_KIBANA_URL (or --es-url/--kibana-url). Run `deadair setup` for help")
	}
	return o.sourceClient(stderr)
}

func (o *connOpts) sourceClient(stderr io.Writer) (backendpkg.Backend, error) {
	switch strings.ToLower(strings.TrimSpace(o.backendName)) {
	case "", "elastic":
		return o.elasticClient(stderr)
	case "opensearch":
		return o.openSearchClient(stderr)
	case "sentinel":
		return o.sentinelClient(stderr)
	default:
		return nil, fmt.Errorf("unknown backend %q (want elastic, opensearch, or sentinel)", o.backendName)
	}
}
