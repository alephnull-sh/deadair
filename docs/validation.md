# Validation status

deadair is tested against live Elastic, OpenSearch, and Microsoft Sentinel APIs. Local contract
tests cover cases that are hard to reproduce in a live lab. For finding terminology and triage, see
[Read the findings](usage.md#read-the-findings).

- [Live CI and fixture coverage](#test-coverage)
- [December live scans](#december-2026-live-validation) and [terminal scale testing](#terminal-behavior-at-scale)
- [Sentinel conformance](#sentinel-live-conformance) and [current limits](#current-limits)
- [Verify your deployment](#verify-a-deployment)

## Test coverage

The live CI matrix covers Elastic Security 8.19.25 and 9.5.6, plus OpenSearch Security Analytics
2.19.7 and 3.10.0. Sentinel unit and contract tests run with the normal Go suite. The live Sentinel
conformance test is opt-in and does not run on a schedule.

| Area | Evidence |
|---|---|
| core graph logic | unit and race tests |
| Elastic backend | live integration tests using the documented read-only role |
| OpenSearch backend | live integration tests using the documented read-only role |
| Sentinel backend | local parser, API-contract, permission-evidence, report, and CLI tests |
| Sentinel live path | opt-in read-only conformance against a pre-seeded workspace, plus a separate December development lab |
| Sentinel GitHub Action | GitHub-hosted OIDC run against two disposable UK South workspaces covering ARM and Logs reads, candidate gates, redacted artifacts, job summaries, write denials, and session cleanup. Local tests cover input mapping and environment isolation. |
| native input resolution | index/alias/data-stream cases plus Sentinel KQL table, closed scalar function, literal watchlist, ASIM, remote workspace, plan, and permission outcomes |
| Sentinel enrichment | live checks cover filtered source activity, structural summary lineage, and a successful `LASummaryLogs` run with a matching Basic-to-Analytics output bin. Fixtures cover native-template and Content Hub associations. |
| Expected producers | live Sentinel shared-table failure, recovery, maintenance, and exporter checks, plus live clock and field samples. Elastic and OpenSearch cover named indices, data streams after rollover, and indexed field presence. Local tests cover selector bounds, unavailable evidence, and recovery requirements. |
| Sentinel execution identity | fixture tests require an exact successful `SentinelHealth` event after the latest rule change and within the rule cadence plus the documented scheduling delay |
| write safety | live Elastic and OpenSearch tests require representative writes to be rejected. Separate Sentinel conformance probes checked rule and table deletion and shared-key retrieval. |
| candidate-rule checks | repeatable file and directory `scan --rule` parser and gate tests. Sentinel covers direct ARM JSON, one Azure-Sentinel analytic-rule YAML document, and deployment templates whose rule values resolve from literals, defaults, or simple variables. |
| fleet behavior | mixed-backend integration tests with parallel fleet execution, per-instance policy/downtime overrides, and a five-instance MSSP lab |
| reports | terminal, JSON, HTML, SARIF, redacted JSON and SARIF, and Prometheus output |

The MSSP lab includes healthy, failed, and unreachable tenants. It exercises partial failures,
per-instance state, schema drift, downtime suppression, redaction, and exporter labels.

## December 2026 live validation

On 2026-12-24, a separate disposable Sentinel lab in UK South used a provisioning identity.
deadair exercised the ARM inventory and Logs query read paths. The lab sent 66 synthetic custom
table rows and 140 synthetic PAN-OS-shaped `CommonSecurityLog` rows directly through the Logs
Ingestion API. The firewall rows were already normalized. Device delivery, raw CEF parsing, and
end-to-end detection firing were outside the test.

- The custom table tested missing inputs, old event timestamps with recent arrivals, and freshness
  after new events. Both v0.9.0 and the development build exercised live paths.
  A candidate scan tested the NRT ingestion clock alongside the Scheduled event clock. Development
  scans also distinguished an empty field from a missing column and an undersized sample.
  [v0.9.0 release](https://github.com/alephnull-sh/deadair/releases/tag/v0.9.0).
- The firewall scan read five Scheduled rules and the built-in Fusion rule. The shared table
  stayed fresh while London's latest event was about an hour old and its latest arrival was less
  than two minutes old. New events confirmed recovery of London's `producer-stale` finding.
  Dublin stayed fresh and its advisory `SourceIP` coverage moved from 0 of 20 events to 80 of 100.
  Three `lag-blind-window` findings remained in the after report. A final check verified lab teardown.

The development build passed 15 local integration tests on each search pair, Elastic 8.19.25
with OpenSearch 2.19.7 and Elastic 9.5.6 with OpenSearch 3.10.0. The tests included named-index and
data-stream rollover checks. The 15 include two Sysmon captures added through a lab overlay
outside CI. In both captures, the shared Sysmon index stayed fresh while one host's latest
event was stale and a second host had indexed command lines in 5 of 20 documents. New events
confirmed freshness recovery for the first host. Updating the mapping and reindexing brought the
second host to 20 of 20. The OpenSearch source dependency came from a seeded inventory fixture.
Detector execution was outside the capture.

On both search pairs, [`suggest`](usage.md#draft-a-feed-policy) gave a host that reported
every 30 minutes a 90-minute limit. It skipped sparse hosts and a single document with
13 timestamps. Scanning the draft flagged the stale host and passed the gate. After a
data stream rolled over, the scan found the newest matching event in the older index.
The Sentinel draft tests used mocked Azure responses.

The development build's saved before and after reports can be inspected and compared offline.
[Synthetic lab examples](examples/README.md).

## Terminal behavior at scale

The terminal comparison ran 17 synthetic cases per build with inventories of up to 1,000 rules
or detectors. Elastic used local Elasticsearch and Kibana API fixtures. OpenSearch used a local
Security Analytics fixture, with required-field and paired ingest-lag evidence unavailable.
Sentinel used synthetic authentication and an in-memory HTTP transport. The comparison measured
terminal layout and offline inspection at 56, 80, and 120 columns.

In one 500-rule Elastic case, a stale Sysmon stream accounted for 200 of 235 dead rules. The
ranked view put that stream first on screen and in a pipe. Piping `inspect --source`
printed all 200 readers, one per line.
Production query latency, API limits, cloud costs, and coverage need evidence from the live
deployment. [Large scan example](examples/README.md#one-source-behind-200-failures).

## Sentinel live conformance

The earlier Sentinel conformance runs used disposable workspaces in UK South and a custom
workspace-scoped reader with the permissions in the [Sentinel credential guide](credentials/sentinel.md).
Set `DEADAIR_IT_SENTINEL=1` to run the read-only conformance test against pre-seeded fixtures.

The workspace used for the 2026-08-22 pass deliberately included missing, stale, late, and
incompatible data paths. The recorded scan found them and exited `1`.

On 2026-09-05, a fresh UK South lab tested two synthetic firewall feeds in `CommonSecurityLog`.
The London feed stopped while the Manchester feed kept the table fresh. Only London exceeded its
producer threshold. Restoring it produced a confirmed recovery in the report diff. A maintenance
window suppressed London's alert while retaining the stale observation. The certificate-backed
reader also passed all three write-denial checks. A separate live exporter run observed quiet feeds
and cleared both stale gauges after resumed traffic became queryable.
The full read-only conformance run passed again, including separate Scheduled and NRT clocks and
a successful summary run whose output matched the exact Basic-table input bin.

On 2026-09-06, a GitHub-hosted OIDC run tested
[revision `6a2e74a`](https://github.com/alephnull-sh/deadair/commit/6a2e74afa325f3114f6332b577602a4a320b32dd)
against two disposable UK South workspaces. The identity trusted one repository branch and had a
custom read-only role scoped to those workspaces. Available, missing and denied table inputs
returned exits `0`, `1` and `2` respectively. Denied access failed the Action even with
`fail-on-findings: false`. The run checked redacted artifacts, the rendered job summaries, all three
write-denial probes, a two-workspace fleet candidate scan, and Azure CLI session cleanup.

The same table names had different schemas in each workspace. A missing `ClientIP` column and a
text-valued `DestinationPort` both passed deadair's dependency gate and failed native zero-row query
checks. Fallback columns and a workspace parser compiled successfully in both workspaces. Sentinel
candidate checks assess dependencies. The run used synthetic data in one subscription. Azure
Lighthouse and GitHub Environment approval rules were outside its scope.

The 2026-08-22 live workspace covered the following.

- Enabled Scheduled rules from the stable API and an NRT rule from the preview API.
- Direct local tables, `join`, `union`, `let`, and mixed present and missing inputs.
- Bare and called zero-parameter saved workspace functions plus a function with a closed scalar
  argument.
- A literal watchlist, a configured workspace in the same subscription, and exact remote Sentinel
  onboarding before remote table or Logs evidence.
- A native ASIM call that returned a semantic `PartialError`.
- Structural lineage from a Basic table through an Analytics summary table to an analytics rule.
- A fresh shared network table with a stale Palo Alto Networks PAN-OS slice isolated by a closed
  literal filter.
- A successful native summary run after the current ARM definition became visible, plus an exact
  20-minute Basic-source to Analytics-output bin and count match.
- Rule-aware zero-row table permission probes.
- Scheduled event-time freshness, NRT ingestion-time freshness, and paired
  `TimeGenerated` and `ingestion_time()` lag samples.
- Incomplete freshness evidence for a source shared by Scheduled and NRT rules in that build.
- Missing, stale, bounded-empty, Basic-plan, and Auxiliary-plan table cases.
- An empty installed-package inventory and no exact template link.

The certificate-backed scanner also passed separate exact `403` checks for alert-rule DELETE,
table DELETE, and shared-key POST. The native ASIM case remained unassessed on `PartialError`.
The empty Content Hub inventory exercised the no-link path.

Separate manual lab checks used a restricted identity that could query one table but not another.
The permitted scan stayed partial instead of treating the denied table as missing.
The same lab also exercised candidate gates for Scheduled JSON, NRT JSON, and Azure-Sentinel YAML,
covering healthy, missing, and deliberately unassessed inputs without installing a rule. Those
checks ran separately from `TestSentinelReadOnlyLab`. Azure accepted disabled Basic-table
Scheduled and NRT rules and rejected enabling them because their queries could not execute.
The lab removed the temporary rules without creating an incident.

Run the opt-in read-only conformance test against a pre-seeded disposable workspace using a
certificate-backed scanner identity. The test rejects Azure CLI credentials.

```sh
unset AZURE_CLIENT_SECRET
AZURE_TOKEN_CREDENTIALS=EnvironmentCredential \
AZURE_TENANT_ID='<tenant-id>' \
AZURE_CLIENT_ID='<scanner-app-client-id>' \
AZURE_CLIENT_CERTIFICATE_PATH=/restricted/path/scanner.pem \
DEADAIR_SENTINEL_SCANNER_CLIENT_ID='<same-scanner-app-client-id>' \
DEADAIR_IT_SENTINEL=1 \
DEADAIR_AZURE_SUBSCRIPTION_ID='<subscription-id>' \
DEADAIR_AZURE_RESOURCE_GROUP='<resource-group>' \
DEADAIR_SENTINEL_WORKSPACE='<workspace-resource-name>' \
DEADAIR_SENTINEL_REMOTE_WORKSPACE='<remote-workspace-resource-name>' \
go test -tags=integration ./integration -run '^TestSentinelReadOnlyLab$' -v
```

See the [integration guide](https://github.com/alephnull-sh/deadair/blob/main/integration/README.md)
for the scanner identity contract and required fixture names. Authentication uses the
`EnvironmentCredential` path in `DefaultAzureCredential`. The test reads Azure identities and
settings from its environment.

## Current limits

### Microsoft Sentinel

- Sentinel live conformance is manual. Its results apply to the tested workspaces, identities,
  and KQL constructs.
- The Sentinel GitHub Action reuses a caller-established Azure CLI login through
  `DefaultAzureCredential`. The GitHub-hosted OIDC path was tested with branch-scoped trust in
  Azure public cloud. Other trust policies, clouds and cross-tenant layouts need their own checks.
- The Sentinel CLI currently targets Azure public cloud endpoints.
- Sentinel assesses direct local Analytics tables, saved workspace functions with closed scalar
  arguments, literal watchlists, metadata-backed ASIM functions with complete evidence, native ASIM
  calls with positive table and permission evidence, and configured literal `workspace()` tables.
  Tabular or runtime parameters, dynamic table/watchlist/workspace selection, external data,
  `app()`, `resource()`, ADX/cluster, and ARG remain unassessed. A native ASIM `PartialError` is
  unassessed.
- Rule-filter activity is advisory. It requires a single direct local Analytics table followed
  by a supported leading literal filter. Escaped and verbatim literals are ineligible. A
  collection runs up to 20 distinct queries. Rules can share a query when their source, filter,
  and clock match, while retaining their own thresholds. Later collections query again.
  A starvation finding on a parser-proved slice needs fresh evidence for that same slice as
  part of recovery. Producer expectations have a separate measurement allowance and share the
  Sentinel Logs request budget.
- Summary-rule lineage comes from ARM metadata. For up to 50 relevant active summary rules per
  scan, deadair reads the latest completed `LASummaryLogs` run in a seven-day window. Fixtures
  reject missing or malformed ARM modification times, runs that predate the current definition,
  inconsistent native timestamps, invalid provisioning, and invalid schedules. A success becomes
  incomplete after its cadence plus delay and the eight-hour retry allowance. Failed or overdue
  runs create `summary-pipeline` findings that policy can gate on. Recovery requires a new
  successful run. The first live lab
  verified lineage, a successful run, and matching source and output bins under the scanner
  identity. On 2026-09-05, a second lab removed a raw input table, observed a failed run, and
  restored the table without changing the summary rule. A newer successful run cleared the finding
  in ordinary and redacted diffs and returned the exporter to a successful status. The retry
  returned zero rows for an older bin, leaving current output freshness unverified. Contract tests
  cover overdue transitions.
  Azure advanced `LASummaryLogs.RuleLastModifiedTime` between bins while the ARM definition stayed
  unchanged. deadair requires the run to start after the ARM modification time and rejects native
  timestamps that are too old or later than the run. `binDelay` is measured in minutes.
- Native-template and Content Hub provenance uses exact IDs and versions and is informational.
  A positive installed-package association has not been tested in a live lab.
- The live cross-workspace lab used two workspaces in one subscription and verified source
  availability under the scanner identity. For eligible installed rules that reference another
  subscription, fixtures require an exact successful `SentinelHealth` event after the latest rule
  change and within the expected run cadence plus scheduling delay. Candidates and rules without
  a timely, unambiguous matching success remain unassessed. deadair leaves tenant boundaries
  unidentified. Cross-tenant layouts, including Azure Lighthouse, and the cross-subscription
  execution check await live validation.
- Cross-workspace fixture tests require an exact GA `onboardingStates/default` resource before any
  remote table or Logs probe. Missing, denied, malformed, or mismatched onboarding evidence is
  unavailable. Microsoft limits an analytics-rule query to 20 workspaces and recommends no more
  than five for performance. deadair counts the home workspace, so a verified rule with more than
  19 distinct remotes is incompatible. Azure Monitor warns at five workspace regions and blocks
  scopes spanning 20 or more. deadair requires all verified workspace locations, normalizes
  distinct regions, and marks 20 or more incompatible after alias proof. A missing location leaves
  evidence unavailable. The five-region warning does not create a finding. The lab verified
  onboarding and two workspaces in one subscription. Fixtures cover the higher thresholds.
- Basic and Auxiliary tables are reported as incompatible. Required-field and unused-telemetry
  findings are unavailable because Sentinel does not provide authoritative rule field metadata or
  a bounded, authoritative per-table event and storage inventory for this scan.

### All backends

- A producer's primary clock drives `producer-stale` findings and recovery. A field check and,
  in Sentinel, a comparison clock are advisory. A policy can reserve 20 producer measurements per
  scan. Sentinel counts nonempty string representations, and Elastic and OpenSearch count
  documents with indexed values. Missing schema or unsupported mappings leave coverage unknown.
  Elastic and OpenSearch verify the mappings on every backing index and recheck stream membership
  after measurement. They identify consumers of the source and leave feed-specific dependencies
  unconfirmed. [Configure an expected feed](usage.md#monitor-an-expected-feed).
- Other hosted services, SIEM topologies, and parser conventions are outside the version matrix.
- Fleet behavior is lab-tested. Production scan time and API limits depend on the number and
  size of the connected tenants.
- Low-volume and cadence checks need enough local scan history to establish a useful baseline.
- Redaction hides rule, source, dependency, lineage, provenance, workspace, watchlist, template, and
  package identifiers. Sensitive counts, versions, timing, severity, lag, and coverage remain
  visible. Reports omit dependency probe expressions.
- Results are limited to the rules, sources, fields, and metadata visible to the scan credential.
  A known-good rule and source pair should be checked after changing credentials or scope.

## Verify a deployment

Set up a read-only credential and run preflight. Save the first JSON report where only the
intended operators can read it. [Elastic](credentials/elastic.md) ·
[OpenSearch](credentials/opensearch.md) · [Microsoft Sentinel](credentials/sentinel.md).

```sh
deadair check
deadair scan --json-out deadair-report.json
deadair inspect --rule 'KNOWN_GOOD_RULE' deadair-report.json
```

To exercise schema drift where supported, pair `--schema` with `--state-file`. Use `--redact` when
saving reports for authorized sharing.

```sh
deadair scan \
  --redact \
  --schema \
  --state-file deadair-state.json \
  --json-out deadair-redacted.json \
  --html-out deadair-report.html
```

Start with one enabled rule whose expected source you know. Check its declared input, resolution,
source state, and available runtime evidence. If that rule-source pair is wrong, fix credential
scope, namespace selection, or source visibility before relying on the rest of the report.

The exporter binds to `127.0.0.1:9317` by default. Put it behind authenticated scraping before
exposing it to shared infrastructure. Review output before sharing it. Keep unredacted rule,
source, field, tenant, workspace, watchlist, parser, summary-rule, template, package, and customer
names out of public issues.
