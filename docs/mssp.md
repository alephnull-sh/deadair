# MSSP deployment guide

This guide covers running deadair across client SIEMs from an operator-owned host. A source is a
concrete index, data stream, or Sentinel table visible to the tenant credential. See
[Read the findings](usage.md#read-the-findings) for the evidence and triage model.

- [Configure tenants](#fleet-config) and [check their access](#preflight).
- [Save and investigate reports](#one-shot-reports) or set up [continuous monitoring](#continuous-monitoring).
- [Protect reports](#redaction), [route alerts](#alert-routing), and [diagnose failed scans](#failure-modes).

## Run the lab first

From a source checkout with Go and Docker Compose, run the disposable Elastic and OpenSearch lab.

```sh
make mssp-lab
```

The lab covers the Elastic and OpenSearch Docker path. It seeds two working tenants and three failure
cases, runs `check --fleet`, runs redacted scans with schema and downtime enabled, scrapes
`serve --fleet --redact`, and writes artifacts to `integration/mssp-lab-out/`.

Start with these generated files.

| File | What to inspect |
|---|---|
| `check.txt` | fleet preflight, including bad credentials and an unreachable tenant |
| `fleet-summary.txt` | terminal fleet scan output |
| `fleet-redacted.json` | pseudonymized fleet report with findings and counts to review before sharing |
| `metrics.txt` | Prometheus metrics with per-instance health |
| `downtime.json` | expected downtime config |
| `state.json.*` | per-instance state files |

The lab covers the Docker workflow, config shape, redaction, partial failures, schema drift,
downtime suppression, exporter labels, and per-instance state. Validate source cadence and hosted
SIEM behavior in each customer environment.

## Deployment shape

Run deadair from a hardened host with outbound HTTPS access to each client SIEM API. Nothing is
installed in the client SIEM.

Keep every credential or workload identity scoped to the tenants it is meant to scan. Store only
secret references in the fleet file.

```text
/etc/deadair/
  fleet.json
  secrets/
    acme-api-key
    beta-opensearch-password
  ca/
    acme.pem

/var/lib/deadair/
  state/
    fleet-state.json.acme-prod
    fleet-state.json.beta-corp
    fleet-state.json.gamma-sentinel
  reports/
    latest-redacted.json
    latest-internal.json
```

Restrict configuration and output files to the service user.

- `/etc/deadair/fleet.json`: readable by the deadair service user only
- `/etc/deadair/secrets/*`: `0600`
- `/var/lib/deadair/state/*`: `0600`
- `/var/lib/deadair/reports/*`: `0600`

## Fleet config

Instance names must be unique without regard to case. Use 1–64 ASCII letters, digits, dots,
underscores or hyphens, starting with a letter or digit. Trailing dots and reserved device names
such as `CON` are rejected. Names become state-file suffixes, so paths and Unicode names are not
accepted. Fleet files reject unknown fields and extra JSON documents.

Choose one credential source for each secret, either an environment variable or a file. Explicit
secret references must resolve to a nonempty value. OpenSearch accepts either an API key or a
complete username/password pair. Omitting both attempts an unauthenticated connection.

```json
{"instances": [
  {
    "name": "acme-prod",
    "backend": "elastic",
    "es_url": "https://es.acme.example:9200",
    "kibana_url": "https://kibana.acme.example:5601",
    "api_key_file": "/etc/deadair/secrets/acme-api-key",
    "ca_cert": "/etc/deadair/ca/acme.pem"
  },
  {
    "name": "beta-corp",
    "backend": "opensearch",
    "opensearch_url": "https://os.beta.example:9200",
    "username": "deadair",
    "password_file": "/etc/deadair/secrets/beta-opensearch-password"
  },
  {
    "name": "gamma-sentinel",
    "backend": "sentinel",
    "azure_subscription_id": "<subscription-id>",
    "azure_resource_group": "gamma-security",
    "sentinel_workspace": "gamma-sentinel",
    "policy_file": "/etc/deadair/policies/gamma-sentinel.json",
    "downtime_file": "/etc/deadair/downtime/gamma.json"
  }
]}
```

An instance can set `policy_file` and `downtime_file` to override `--policy` and `--downtime-file`
when a customer has its own freshness window, accepted findings, maintenance schedule, or expected
feeds. Keep each producer policy with its tenant so identities, thresholds, and owners apply to the
right source. [Expected feeds](investigate.md).

Sentinel fleet entries use the process's `DefaultAzureCredential`. If customers require different
Azure identities, run those fleet entries in separate deadair processes. Add
`sentinel_remote_workspaces` only for literal `workspace()` targets
you intend to assess. The [Sentinel usage guide](usage.md#microsoft-sentinel) explains the mapping
format and the cross-tenant execution boundary.

Keep `name` stable. It keys metrics, per-instance state files, redacted pseudonyms, and historical
baselines. Renaming a tenant starts a new baseline unless you deliberately migrate the state file.

## Check a candidate across workspaces

Keep the target workspaces in a Sentinel-only fleet file, then check the same candidate against
each one before deployment.

```sh
deadair scan \
  --fleet /etc/deadair/sentinel-fleet.json \
  --rule detections/new-rule.yaml \
  --redact \
  --json-out candidate-report.json
```

Each workspace gets its own dependency evidence from the read-only scan. Exit `1` means at least
one candidate has gated findings. Exit `2` means a target failed or a candidate could not be safely
assessed. The Azure identity needs read access to every target. Use separate processes when
customers require different identities.

Use native query and parser tests for KQL compatibility. A fresh `WebAccess_CL` table can satisfy
the dependency check even if a query names `ClientIP` and that workspace only has `ClientIP_s`.
Producer expectations apply to installed scans. A candidate uses the clocks of its rules.

The [GitHub Action example](usage.md#gate-detection-changes) checks one workspace per invocation.
Use a job matrix for separate workspace results, with a unique artifact name for each job. Keep
the target list and gate policy under the same review controls as the deployment workflow.

## Preflight

Run preflight after onboarding a tenant, rotating a credential, changing network paths, or
upgrading a backend.

```sh
deadair check --fleet /etc/deadair/fleet.json --timeout 90s
```

`check` verifies required read paths and reports optional schema visibility separately. Fleet
preflight is sequential and `--timeout` applies to each instance. Fix any `BLOCKED` result and
review `READY WITH LIMITS`. Use the first installed report to verify one known-good rule and source
pair for each tenant, plus the producer sources and fields under that identity.

## One-shot reports

Use a pseudonymized JSON report when exact identifiers are unnecessary.

```sh
deadair scan \
  --fleet /etc/deadair/fleet.json \
  --fleet-concurrency 4 \
  --state-file /var/lib/deadair/state/fleet-state.json \
  --schema \
  --redact \
  --json \
  --json-out /var/lib/deadair/reports/latest-redacted.json
```

Keep an unredacted internal report only where analysts need exact source and rule names.

```sh
deadair scan \
  --fleet /etc/deadair/fleet.json \
  --fleet-concurrency 4 \
  --state-file /var/lib/deadair/state/fleet-state.json \
  --schema \
  --json \
  --json-out /var/lib/deadair/reports/latest-internal.json
```

In fleets with multiple instances, deadair appends each instance name to the `--state-file` path.
A one-instance fleet uses the path as given. These examples print JSON to stdout and save it to
disk. Omit `--json` to see the terminal summary while saving the same JSON report. `scan` can also
export fleet findings with `--sarif-out`. HTML output is for scans without `--fleet`.

## Review findings per tenant

Fleet rollups are useful for prioritization, but the evidence is tenant-local. The same enabled rule
can be healthy for one customer, intentionally out of scope for another, and broken for a third.

Three tenants can inherit the same rule that queries `netflow-*`.

| Tenant state | Evidence | Disposition |
|---|---|---|
| NetFlow onboarded | pattern resolves to a live index | healthy |
| NetFlow not in the customer's service scope | pattern resolves to no source | document an accepted gap or add it to the onboarding backlog |
| NetFlow was migrated to a renamed data stream | old pattern resolves to no source after prior coverage | update the rule or restore the expected name |

Include the following evidence with each actionable finding.

| Field | Why it matters |
|---|---|
| instance | identifies the customer or deployment with the gap |
| rule and severity | identifies affected detection coverage and priority |
| configured patterns or dependencies | shows what input the rule expects |
| matched sources and health | shows whether resolution or telemetry delivery failed |
| first seen or diff state | separates backlog from a new regression |
| disposition and owner | records accepted scope, remediation, or false positive |

The terminal fleet view is a summary. Keep the internal JSON report for exact patterns and sources.
Use the redacted report for authorized cross-team or client trend reporting.

Open a customer's source, rule, or feed evidence from the saved fleet report.

```sh
deadair inspect --instance acme-prod --source logs-system.auth-default latest-internal.json
deadair inspect --instance acme-prod --rule "SSH brute force" latest-internal.json
deadair inspect --instance gamma-sentinel --producer london-edge latest-internal.json
```

Use the pseudonym shown in the report when inspecting a redacted instance. Fix a failed instance's
scan error and rerun the scan to collect new source evidence for that tenant.

## Continuous monitoring

```sh
deadair serve \
  --fleet /etc/deadair/fleet.json \
  --fleet-concurrency 4 \
  --state-file /var/lib/deadair/state/fleet-state.json \
  --json-out /var/lib/deadair/reports/latest-redacted.json \
  --schema \
  --redact \
  --interval 30m
```

The default bind address is `127.0.0.1:9317`. Use authenticated scraping for a remote Prometheus
server. `serve` re-reads `fleet.json`, key files, password files, and CA certificates on each scan.
Rotate file-backed secrets without restarting the service. If a reload fails, the daemon logs the
error and uses its previous configuration. With `--json-out`, it writes the latest fleet report
before updating state.

Prometheus scrapes cached data from the exporter. If the latest scan failed for a tenant, metrics
can still include that tenant's last successful results. Check `deadair_instance_up` and
`deadair_instance_last_success_timestamp_seconds` before using those results for alerts.

## Redaction

Use `--redact` for these authorized sharing paths.

- client-facing reports
- shared Prometheus
- screenshots
- shared issue reports

Redaction covers tenant, source, rule, pattern, field, dependency, lineage, provenance, workspace,
watchlist, producer, owner, template, and package identifiers with keyed HMAC pseudonyms. It removes
producer runbook URLs. Generate a separate random key file for each correlation boundary and set
`DEADAIR_REDACT_KEY_FILE` to its path. Supplying the
key file also enables redaction. Reports record the non-secret key identifier, so a reporting job
can reject inputs created with different keys. Without a key file, pseudonyms are stable only for
the life of one process. Redacted fleet reports expose a fixed failure category rather than raw
backend errors.

Backend versions, counts, severities, timing, lag, storage volume, and the kinds of blind spots
remain visible. Review the result and share it only with an authorized recipient.

Keep unredacted reports restricted to analysts who need exact names for remediation.

## Alert routing

Use the finding and the tenant's declared owner to route the work.

| Signal | Suggested owner |
|---|---|
| `deadair_up == 0` | scan platform owner. Check for a failed tenant with `deadair_instance_up`. |
| `deadair_instance_up == 0` | tenant onboarding, credential, or network owner |
| no matching source | detection engineering or tenant onboarding, after checking credential scope |
| all matching sources stale or empty | telemetry pipeline owner, with detection engineering copied |
| impaired detections | detection engineering plus parser or pipeline owner |
| source plan incompatible | detection engineering and the Sentinel workspace owner |
| lag blind window | detection engineering and telemetry pipeline owner |
| stale, empty, or low-volume sources | telemetry pipeline owner |
| assessed quiet producer | owner named in the producer policy or the tenant's collector owner |
| producer evidence unavailable | tenant reader or pipeline owner, after checking the saved permission, schema, and query-budget evidence |
| schema drift | parser, integration, or content owner |
| unused telemetry | detection engineering and cost/platform owner |

An Alertmanager route can send each finding to the responsible team.

```yaml
route:
  group_by: ["alertname", "instance"]
  receiver: deadair-platform
  routes:
    - matchers: ['alertname=~"DeadairScanFailing|DeadairInstanceScanFailing"']
      receiver: deadair-platform
    - matchers: ['alertname=~"DeadairDeadDetections|DeadairImpairedDetections"']
      receiver: detection-engineering
    - matchers: ['alertname=~"DeadairSourceStale|DeadairVolumeLow"']
      receiver: telemetry-pipelines
    - matchers: ['alertname="DeadairSchemaDrift"']
      receiver: content-engineering
```

Start with tickets or chat notifications. Page only after the first manual scan has been reviewed
and noisy findings have been fixed or suppressed correctly.

## Schedule fleet scans

Fleet scans run one tenant at a time by default. Use `--fleet-concurrency N` to scan up to `N`
tenants at once. Report order still follows `fleet.json`. Time several runs and use the observed
p95, including network and authentication time, to set your scan interval.

```sh
time deadair scan --fleet /etc/deadair/fleet.json --fleet-concurrency 4 --json --json-out /tmp/deadair.json
```

Keep `serve --interval` comfortably above observed fleet scan time. If a fleet outgrows its window,
raise `--fleet-concurrency` across independent customer SIEMs, or split the file by segment or
region. Raise `--concurrency` within an instance only after checking how that SIEM handles parallel
reads. Sentinel caps Logs queries at two at a time.

Back up state files if baseline continuity matters. Losing state does not affect the backend, but
it restarts warmup and schema history.

## Failure modes

After the fleet config loads, fleet reports include successful instance reports plus an error
entry for each failed instance. `scan` exits `2` to mark the scan incomplete. A malformed fleet
file or an unreadable secret reference stops config loading before any instance can be scanned.

| Failure | What happens | Operator action |
|---|---|---|
| expired or revoked credential | instance fails with 401/403 | rotate the tenant secret, then run `deadair check --fleet` |
| credential excludes expected sources | sources outside role scope appear absent and can produce no-match findings | expand the tenant role to the intended sources, then verify a known-good rule/source pair |
| missing optional privilege | schema, lag, producer, lineage, or provenance evidence may be unavailable | grant the read access for the check you need. For a stream producer, verify access across its current backing indices. |
| tenant SIEM unreachable | instance fails and other scans continue | check DNS, proxy, allowlists, VPN, and client-side availability |
| API throttling or timeouts | instance fails or sources become unknown | increase interval, lower concurrency, or split the fleet |
| planned maintenance | stale or empty findings may appear after the window | declare downtime windows instead of excluding sources |
| tenant rename | baselines restart | keep names stable or migrate the matching state file |
