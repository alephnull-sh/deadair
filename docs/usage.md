# Usage guide

- [Run your first scan](#first-scan) or [gate a detection change](#gate-detection-changes).
- [Read the findings](#read-the-findings), [try the saved reports](#try-the-saved-reports), or
  [compare scans after a repair](#compare-scheduled-scans).
- [Monitor one feed in a shared source](#monitor-an-expected-feed) or
  [connect Microsoft Sentinel](#microsoft-sentinel).
- [Build baselines](#add-history-based-checks), [scan multiple instances](#scan-fleets), or
  [schedule scans for Prometheus](#run-the-exporter).
- [Share a report](#share-reports-safely).

## First scan

Choose your backend and follow the read-only setup. Run `deadair setup elastic`,
`deadair setup opensearch`, or `deadair setup sentinel`. The role and connection details are in the
[Elastic](credentials/elastic.md), [OpenSearch](credentials/opensearch.md), and
[Microsoft Sentinel](credentials/sentinel.md) guides.

```sh
deadair check
deadair scan --json-out report.json --html-out report.html
```

`check` verifies the connection and required permissions and reports optional capabilities such as
schema visibility. Resolve any readiness failures before scanning. The scan above prints a terminal
overview and saves the evidence as JSON and static HTML. Run `deadair scan` for just the terminal
report or add `--json` to write JSON to stdout. The default gate works without a policy file.
Review the first report before enabling alerts.

| Exit | What happened |
|---:|---|
| `0` | The scan completed and its configured gate passed. |
| `1` | At least one finding failed the gate. |
| `2` | The scan failed, a fleet scan was incomplete, or a candidate could not be fully assessed. |

| Connection option | When to use it |
|---|---|
| `--ca-cert ca.pem` | Your SIEM uses a private CA. |
| `--insecure-skip-verify` | You need to skip TLS verification in a lab. |
| `--kibana-space soc` | Your Elastic rules live outside the default Kibana space. |
| `--timeout 90s` | A scan needs more than the default minute per instance. |

The CLI honors `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`, including lowercase forms. See
`deadair scan -h` for the full option list.

![deadair check reporting READY against a disposable Elastic lab](assets/check-lab.png)

The screenshot comes from the Elastic 9.5.6 lab. Recreate it with `make record-scan-lab`.

## Read the findings

Start with the verdict. `PASS` means the configured gate passed. `FAIL` means a finding blocked it.
`INCOMPLETE` means the scan lacked required evidence or could not finish. Look below the verdict
for nonblocking warnings and the suggested first check.

Red marks a failure, yellow flags a warning or missing evidence, and green marks a pass or
recovery. Cyan points to the next step. A rule's configured severity appears as text.
Set `NO_COLOR=1` to keep the layout without color.

When an installed scan fails and at least two dead rules each point to one input,
deadair can rank sources and unmatched selectors by how many rules can't fire.
Ties use the highest severity among those rules. A rule contributes to at most one group.
`Other` counts failures that deadair can't attribute to a single input. A reader count includes every enabled
rule that reads a source, even if the rule can still fire. A blocker count tracks gated checks,
so one rule can contribute more than one blocker.
[Walk through a 500-rule scan](investigate.md#start-with-the-input-that-affects-the-most-rules).

A live scan shows up to seven groups, fewer on narrow screens. Open the saved report with
`inspect` to see every group. Candidates, single failures and some gate
policies use the regular investigation view. Redacted reports also use the ranked overview with
pseudonyms.

`inspect` reads a saved JSON report offline. Choose one filter and substitute the source,
feed or rule name from your report.

```sh
deadair inspect report.json
deadair inspect --all report.json
deadair inspect --source CommonSecurityLog report.json
deadair inspect -v --source CommonSecurityLog report.json
deadair inspect --producer london-edge report.json
deadair inspect --rule "PowerShell from legacy endpoints" report.json
```

| View | Evidence |
|---|---|
| Overview | Failed checks, missing evidence and feeds to review. |
| `--all` | All saved source and feed records, including healthy ones. |
| `--source NAME` | Source freshness and configuration, severity and verdict for enabled readers, and expected feeds on the source. |
| `--producer ID` | The feed's threshold, primary clock, optional checks, owner and rule filters confirmed to require the feed. |
| `--rule ID_OR_NAME` | Rule verdict, resolved inputs, clocks and any available field, lag or dependency evidence. |

A source with more than ten readers can show four examples in the terminal, or two if it also
has expected feeds. Follow the printed expansion command or use `inspect -v --source NAME`
with the report path to list every reader. `-v` is short for `--verbose`. With no selector,
`inspect --verbose` opens the same records as `--all`. Use `scan --verbose` to expand the live
terminal report for a single instance.

Piping `inspect --source` lists every reader in plain text. Starting with v1.0.0,
`scan` and `inspect` also keep the ranked overview in pipes, redirected output and
CI logs (`CI=true` or `CI=1`). In v0.10.0, the ranked overview requires a terminal.

Use `--instance NAME` to select one instance in a saved fleet report. Add `--links` to a detail
view for available SIEM and runbook links. The HTML report also shows sources and feeds.
[Saved examples](examples/README.md) · [Investigation walkthroughs](investigate.md)

A rule input is the index selector, data view, or KQL dependency in its configuration. A resolved
source is the concrete index, data stream, or table the backend identifies. A dead detection has
lost the input it needs to fire. An impaired detection still has usable input and may miss events
because of a field, timing, or source issue.

Check `Coverage` for rules missing some inputs, unassessed rules, and remote rules. The partial
input count in a ranked view counts distinct rules. `partial_input_coverage` in JSON records each
missing selector. For a multi-selector expression, deadair checks each positive selector with
the exclusions in place. If the combined input resolves but one selector comes up empty, review
whether it was an alternative or fallback. The partial finding gates when the policy selects the
`partial-input` class.

Unassessed and remote counts flag gaps in the input evidence. The JSON can include additional
rules such as Sentinel Fusion, which the installed terminal overview omits. Inspect the rule by
ID or exact name and look at `input_resolutions` for the selector or ordered expression, status,
method, observation time, logical aliases, and resolved sources. Possible statuses are
`resolved`, `empty`, `incompatible`, `unsupported`, `unavailable`, `remote`, and `ambiguous`.
Check the scanner's read access and the input type before treating an unknown result as an outage.

### Try the saved reports

Run these commands from the repository root with [deadair v0.10.0 or later](https://github.com/alephnull-sh/deadair#replay-the-500-rule-scan).
We sent synthetic events to live test environments to capture the before and after reports.
The separate 500-rule example uses simulated Elastic APIs.
[Offline scale example](examples/README.md#one-source-behind-200-failures)

```sh
deadair inspect docs/examples/sentinel/before.json
deadair inspect --all docs/examples/sentinel/before.json
deadair inspect --source CommonSecurityLog docs/examples/sentinel/before.json
deadair inspect --producer london-edge docs/examples/sentinel/before.json
deadair inspect --producer dublin-edge docs/examples/sentinel/before.json
deadair inspect --rule "Outbound denies by source IP in London" docs/examples/sentinel/before.json
deadair diff docs/examples/sentinel/before.json docs/examples/sentinel/after.json
```

London missed its 15-minute event age limit. Recent event timestamps from Dublin kept the
table current, but all 20 Dublin events lacked `SourceIP`. London recovered in the next scan
and Dublin met its field target. Three lag warnings remained open.

In both Windows labs, use `--producer pack-ws-017` for the quiet host and
`--producer dispatch-ws-023` for the field sample. `process.command_line` was indexed in 5 of 20
Dispatch documents before the fix and 20 of 20 after.

| Backend | Reports and policy |
|---|---|
| Sentinel | [Before](examples/sentinel/before.json), [after](examples/sentinel/after.json), [policy](examples/sentinel/policy.json) |
| Elastic | [Before](examples/elastic/before.json), [after](examples/elastic/after.json), [policy](examples/elastic/policy.json) |
| OpenSearch | [Before](examples/opensearch/before.json), [after](examples/opensearch/after.json), [policy](examples/opensearch/policy.json) |

### No matching source

JSON calls this `disconnected`. The scanner verified that the rule's input matches no source
in its visible inventory. Scan and connection errors exit `2`.

1. Inspect the affected rule. In JSON, start with `dead_detections[].patterns` and
   `input_resolutions`.
2. Verify the integration and the current index, alias, data stream, or table name. Check read
   permissions and the Kibana space when applicable.
3. Update an old pattern or override, onboard the missing feed, or disable an out-of-scope rule.
   For a rule copied from another tenant, compare the integration and its naming conventions first.

In the lab, `Sysmon registry run-key modification` queries `winlogbeat-sysmon-*` and finds no
matches. The same thing can happen after Windows telemetry moves from `winlogbeat-*` to
`logs-windows.sysmon_operational-*` and the old indices age out.

```sh
deadair scan --json --json-out report.json
jq '.dead_detections[] | select(.reason == "disconnected") | {name, patterns}' report.json
```

### All matching sources stale or empty

JSON calls this `starved`. The selectors resolve and every matched source is `stale` or `empty`.
Find their names in `dead_detections[].sources`. Check freshness and any available document count
in `sources[]`, then use `inspect --source NAME` to see the readers. `logs-system.auth-*` can
still resolve to `logs-system.auth-default` after delivery stops. Compare the latest event with the expected cadence
and maintenance schedule, then trace delivery through the sender, collector, forwarder, and ingest
pipeline.

### Incompatible source configuration

`source-plan-incompatible` means the rule type cannot query a source under its current plan.
If every input is incompatible, the rule is dead. If another input works, the rule is impaired
and `incompatible_sources` names the lost inputs. Change the source configuration or use a rule
type that can query it.

### Impaired detections

| Reason | What the report found | What to check |
|---|---|---|
| `missing-fields` | A rule-declared field is absent or cannot be searched in one or more matched sources. | Compare rule metadata, mappings, parser, and package version. |
| `lag-blind-window` | The p95 ingest delay from paired timestamps exceeds the overlap between rule runs. | Compare the delay with the lookback minus the rule interval. Check which timestamp the rule uses. |
| `source-plan-incompatible` | The rule cannot query one source under its current plan and still has usable input. | Check the source plan or split the query into a supported rule path. |

For `missing-fields`, start with the fields the rule declares in `required_fields` and check
their mappings and searchability in `field_caps`. A parser upgrade can remove the mapping for
a declared field such as `process.command_line`. The report includes per-source evidence.
A rule-level finding requires successful mapping reads from every matched source. The check
needs authoritative metadata and is unavailable for Sentinel. For field population on a named
feed, use the [field presence check](#monitor-an-expected-feed).

For `lag-blind-window`, compare the p95 delay with the overlap. A rule that runs every five
minutes with a six-minute lookback has one minute of overlap. For eligible Elastic event-time
and Sentinel Scheduled rules, deadair pairs timestamps from up to 500 events per source in the
last 24 hours of arrivals. The sample covers the whole source, so check delivery and rule-matched
events before changing the lookback or clock. Sentinel NRT rules use ingestion-time freshness
and skip the Scheduled lag test.

### Source findings

| Signal | What it means | What to check |
|---|---|---|
| `stale` | The newest usable timestamp falls outside `--max-stale`, or a bounded query proves there were no recent events. | Verify expected cadence and delivery. |
| `empty` | The source exists and the backend found zero documents. | Check routing and onboarding. |
| `unknown` | Freshness could not be measured. | Check timestamp mappings, read permissions, and response evidence. Rules with unknown freshness remain unassessed where that evidence is required. |
| `maintenance` | A downtime window suppresses stale or empty classification. | Confirm the window matches the operating schedule. |
| Low volume | The source fell below its own weekday/hour baseline after warmup and hysteresis. | Compare upstream volume and business cycles. |
| Schema drift | Fields appeared, disappeared, or changed type since the prior snapshot. | Check package, parser, and pipeline releases. |
| Unused telemetry | The source has data and none of the assessed enabled local inputs resolves to it. | Check intentional collection, disabled rules, and planned coverage. |

Freshness allows timestamps up to five minutes ahead. It excludes later timestamps so an outlier
cannot hide older events. If there is no usable timestamp, freshness is unknown unless a bounded
query establishes that no recent events were returned.

Elastic rule freshness defaults to `@timestamp`. With the supported `event.ingested` override,
fallback reads `@timestamp` only for documents without an indexed `event.ingested` value. With
fallback disabled, those documents provide no timestamp evidence. Other overrides leave
freshness unassessed. OpenSearch uses `@timestamp`.
[Sentinel rule clocks](#what-a-sentinel-scan-assesses)

`remote_rules` lists cross-cluster patterns such as `cluster:index-*` and unassessed Sentinel
remote inputs. Verified `workspace()` tables have qualified source identities. `unmapped_rules`
lists unsupported, unavailable, and ambiguous inputs. Any enabled local input with one of those
statuses makes unused telemetry `unavailable`. Candidate reports mark it `not-applicable`.

`--include` and `--exclude` limit the source listing and source-level findings. A gate on those
findings can give a different result. Rule verdicts still use the full input evidence. The report
can retain `scoped_rule_inputs` for rules that read a source outside the listing, which lets a later
scan confirm recovery. Use `--redact` if you need to conceal source identities.

## Monitor an expected feed

A shared table or index can stay current while one sender goes quiet. In an installed scan,
add a `producers` entry for a sender with a known delivery cadence. Use a stable ID, the
sender's exact identity values, and the team that owns delivery. Set the freshness limit
from the feed's usual cadence. The rule may filter for rare events.

### Draft a feed policy

With deadair v1.0.0 or later, use `suggest` with the same connection settings as
`scan`. Pick one local table, index or data stream.

```sh
deadair suggest --backend sentinel --source CommonSecurityLog --policy-out feeds.draft.json
deadair suggest --backend elastic --source logs-windows.sysmon_operational-default
deadair suggest --backend opensearch --source windows --by event.dataset
```

Sentinel groups events by `DeviceName`. Elastic and OpenSearch use `host.name`.
Use `--by` to pick another [identity field](#set-a-feed-target). The query returns
identity values and the five-minute intervals when each was active. It reads the last
24 hours of event time, ending at the last complete interval. A sender silent for
that entire day won't appear. If there are more than 20 values, you'll see the first
20 by name and a warning. `Last bin UTC` gives the start of the last active interval.

A sender needs at least 12 active intervals spanning six hours or more. The suggested `max_stale`
is three times the 95th percentile gap between active intervals. A steady five-minute
feed gets a 15-minute limit. Sparse senders and limits over 24 hours stay out of the draft.

Without `--policy-out` you get a preview. The draft contains real sender names. deadair
creates a new file and refuses to overwrite an existing one. If no sender qualifies, a
request to save a draft exits `2` and leaves no file.

Check names and schedules with the feed owner. If you already have a policy, copy over
just the entries you want. The draft keeps the five default checks and makes stale feeds
advisory. After reviewing the Sentinel draft, try it in a scan.

```sh
deadair scan --backend sentinel --policy feeds.draft.json
```

Elastic and OpenSearch need an aggregatable keyword field. deadair skips a sender if
any backing index would ignore its name or if a single document fills several time
intervals. One document with several timestamps can't establish a delivery schedule.

### Set a feed target

Save this example as `feeds.json` and replace the device name and owner.
`gate_classes` replaces the default list. This example keeps the five default checks
and adds `producer-stale`. The field target is advisory.

The [basic Sentinel policy](examples/sentinel/feed-policy.json) also works on v0.9.0.
The example below adds `compare_clocks` and `field_presence`, both new in v0.10.0.

```json
{
  "version": 1,
  "gate_classes": [
    "dead-detection", "impaired-detection", "source-degraded",
    "volume-low", "schema-drift", "producer-stale"
  ],
  "producers": [{
    "id": "london-edge",
    "source": "CommonSecurityLog",
    "match": {"DeviceName": "fw-lon-01"},
    "max_stale": "15m",
    "basis": "event_time",
    "compare_clocks": true,
    "field_presence": {"field": "SourceIP", "min_events": 10, "min_percent": 95},
    "owner": "Network operations",
    "runbook": "https://wiki.example.net/runbooks/firewall-log-delivery"
  }]
}
```

```sh
deadair scan --policy feeds.json --state-file state.json --json-out before.json
deadair inspect --producer london-edge before.json
```

| Backend | Source and match | Producer clock |
|---|---|---|
| Sentinel | One local Analytics table. Match `DeviceVendor`, `DeviceProduct`, `DeviceName`, `Computer`, `CollectorHostName`, or `_ResourceId`. | `ingestion_time` by default, or `event_time`. `compare_clocks` adds an observation on the other clock. |
| Elastic and OpenSearch | One literal local index or data stream. Match `host.name`, `agent.id`, `event.dataset`, `data_stream.dataset`, `observer.name`, or `service.name`. | `event_time` on `@timestamp`. Leave `compare_clocks` off. |

Use one to three identity fields with case-sensitive values and a positive `max_stale`
of up to `24h`. The scan can reserve up to 20 producer measurements. Each feed uses one for
freshness and one per optional comparison clock or field check. Metadata reads are separate.

For Elastic and OpenSearch, use open indices or data streams with consistent mappings. deadair
verifies an indexed date field and exact searchable keyword identities in the index or all
backing indices. It also verifies stream membership after measurement. Aliases, normalized
identities, nested or computed fields, and rollover during the measurement can leave a feed
unassessed. Sentinel confirms a rule depends on the feed when a supported KQL filter requires
every declared identity value. Elastic and OpenSearch show the rules that read the source and
leave each feed-specific dependency unconfirmed.

A `producer-stale` finding opens or clears on the feed's primary clock. It can block the scan
when the policy selects the class. Use `ingestion_time` to check Sentinel arrivals and
`event_time` to check the age of the records. Recent arrivals with old event timestamps can
point to a queue, a replay, or a device clock. Check the evidence for an unreadable clock.
To measure lag, use timestamps paired on the same record.

`field_presence` checks one named field on matching events in the primary clock's `max_stale`
window. Sentinel requires the column in the table schema and counts nonempty string
representations. Its field check requires a window of at least one second. Elastic and OpenSearch
count documents with an indexed value. An indexed empty string can count, and the mapping can
cause a value present in the stored document to be skipped.

| Field verdict | What the sample establishes |
|---|---|
| `within_threshold` | At least `min_events` matched and at least `min_percent` had a value. |
| `below_threshold` | Enough events matched and fewer than `min_percent` had a value. |
| `insufficient_data` | Fewer than `min_events` matched, including an assessed count of zero events. |
| `unknown` | Schema or query evidence was incomplete or unavailable. Verify the field and read access. |

Use a whole number from 1 to 1,000,000 for `min_events` and from 1 to 100 for `min_percent`.
A measured sample can have zero populated values. A denied query or missing or unsupported
mapping gives an unknown result. Field checks, comparison clocks, and Sentinel rule-filter
activity are advisory. Candidate scans skip producer checks. For an expected quiet period,
use a downtime entry for `producer:<id>`.
[Firewall walkthrough](investigate.md#watch-one-firewall-inside-a-shared-sentinel-table)

## Microsoft Sentinel

For a local Azure CLI session, sign in and set the Log Analytics workspace's ARM coordinates.

```sh
az login --tenant '<tenant-id>'
az account set --subscription '<subscription-id>'

export DEADAIR_BACKEND=sentinel
export DEADAIR_AZURE_SUBSCRIPTION_ID='<subscription-id>'
export DEADAIR_AZURE_RESOURCE_GROUP='<resource-group>'
export DEADAIR_SENTINEL_WORKSPACE='<workspace-resource-name>'

deadair check
deadair scan --json-out sentinel-report.json
```

deadair uses `DefaultAzureCredential`. Workload identity, managed identity, and service principals
use the same scan variables. If you set `DEADAIR_SENTINEL_WORKSPACE_ID`, deadair verifies that
customer ID against the ARM response. The CLI uses Azure public cloud endpoints. Role options,
including the custom reader used in the lab, and API calls are in the
[Sentinel credential guide](credentials/sentinel.md).

### What a Sentinel scan assesses

deadair parses KQL dependencies in enabled Scheduled and NRT rules and checks them with bounded
Sentinel and Log Analytics queries.

| Input | Evidence required |
|---|---|
| Local tables, joins, unions, and `let` aliases | ARM table catalog and bounded Logs queries. |
| Saved workspace functions, including workspace-defined ASIM | Arguments and defaults that resolve to scalar values without reading event rows. |
| Recognized native ASIM parsers absent from workspace metadata | A bounded literal call with complete permission and data-source evidence. Source links require a concrete local table in the Logs response and ARM catalog. |
| Literal `_GetWatchlist('alias')` | Watchlist inventory and a bounded zero-row query. A missing required watchlist can make the rule disconnected. Unavailable evidence leaves it unassessed. |
| Literal `workspace()` tables | [Explicit workspace mappings](#cross-workspace-rules). |

Every join leg and ordinary union leg is required. A missing leg in an explicit
`union isfuzzy=true` gives partial input coverage. An HTTP `200` with `PartialError` leaves the probe
unassessed. Dynamic watchlist aliases, tabular function parameters, row-derived or dynamic
arguments, parameter-driven `table()`, dynamic table selection, external data, `app()`,
`resource()`, ADX/cluster, and ARG references remain unassessed.

**Table freshness.** Scheduled rules use `TimeGenerated` and NRT rules use `ingestion_time()`.
Both observations appear when the same table serves both. A recent arrival leaves a Scheduled
event-time failure in place. Basic and Auxiliary tables are incompatible with this analytics-rule
evidence path. Sentinel's table inventory lacks the bounded, authoritative per-table event and
storage evidence needed for unused-telemetry findings.

**Rule filters.** A shared table can stay active after one device or vendor feed goes quiet.
deadair measures filtered activity when a rule starts at one direct local Analytics table and
immediately applies a supported literal filter. Remote sources, joins, unions, functions, dynamic
filters, and escaped literals are ineligible. `rule_source_freshness` is advisory. A collection
runs at most 20 distinct queries. Rules with the same table, filter, and clock reuse one query
within that collection and keep their own evidence and thresholds. Later collections query again.

**Expected feeds.** Declare a producer to track a sender independently of table freshness.
The producer's policy governs when its primary clock can fail the scan. A second clock and
one field presence check provide context. [Configure an expected feed](#monitor-an-expected-feed).

**Summary jobs.** For relevant active summary rules, deadair checks the latest completed run in
`LASummaryLogs` within seven days, up to 50 rules per scan. In-progress rows leave the previous
completed run in place. An overdue success appears as incomplete evidence with
`health_status: "late"`. The disposable lab covered a stale Palo Alto Networks/PAN-OS slice alongside
current FortiGate data and tested the summary job checks.
[Sentinel validation record](validation.md#sentinel-live-conformance).

| Report field | Where to look |
|---|---|
| `dependency_evidence` | Watchlist, native ASIM, and other prerequisites. Authoritative resolution of a required input can change the rule verdict. Watchlists have no freshness, lag, schema, storage, or source-health verdict. |
| `source_lineage` | ARM's description of the summary input, transform, and Analytics destination used by a detection. |
| `rule_source_freshness` | Advisory activity for the rule's table and filter. |
| `summary_rule_runs` | Latest observed completed run and its health status. |
| `rule_provenance` | Exact template and Content Hub template/package IDs and versions. |

Lineage, provenance, and rule-filter activity are context. Add `producer-stale` or
`summary-pipeline` to `gate_classes` to gate on the respective findings.

### Cross-workspace rules

Map each direct literal `workspace()` target you want deadair to check.

```json
[
  {
    "alias": "soc",
    "azure_subscription_id": "<subscription-id>",
    "azure_resource_group": "<resource-group>",
    "sentinel_workspace": "<workspace-resource-name>",
    "sentinel_workspace_id": "<optional-customer-guid>"
  }
]
```

Save the allowlist in a restricted file and pass it with `--sentinel-remotes FILE` or
`DEADAIR_SENTINEL_REMOTES`. In a fleet file, add the objects under `sentinel_remote_workspaces` on
the relevant instance. All fields except the customer ID are required. deadair verifies any
supplied customer ID through ARM. A rule target must match an explicit alias, verified customer
GUID, or canonical ARM workspace ID. The same `DefaultAzureCredential` identity reads the home and
remote workspaces.

deadair requires the exact remote `onboardingStates/default` resource before reading table metadata
or running a Logs probe. An alias also needs a remote catalog read and a bounded zero-row query
with the rule's original literal. The response must tie permission and data-source evidence to the
mapped workspace. Verified GUIDs and canonical ARM IDs bypass that extra alias check.

- `remote` means the target has no mapping.
- `unavailable` means access, identity, or Sentinel onboarding could not be verified. A missing,
  denied, malformed, or mismatched onboarding response stops metadata and Logs probes.
- `empty` means the table is absent from a verified, onboarded workspace's catalog.

The canonical ARM workspace ID keeps a remote table distinct from a local table of the same name.
`deadair check` verifies onboarding, metadata, and query access for remotes used by enabled rules.
A failure on a required remote blocks readiness. Unused mappings are outside that check.

#### Cross-workspace limits

| Scope | Limit | How deadair applies it |
|---|---|---|
| Workspaces in an analytics-rule query | 20, with five recommended for performance. | Counts the home workspace and distinct verified remotes. More than 20 is `incompatible`. |
| Azure regions in Logs query scope | Blocked at 20 or more, with a warning at five. | Counts the home region and verified remote regions. At least 20 is `incompatible`. Missing locations are `unavailable`. |

Aliases need catalog and identity proof before the counts are conclusive. The recommendations
at five do not generate findings.
[Cross-workspace analytics-rule limits](https://learn.microsoft.com/en-us/azure/sentinel/extend-sentinel-across-workspaces-tenants#include-cross-workspace-queries-in-scheduled-analytics-rules),
[Log Analytics query-scope limits](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/scope#query-scope-limits).

Within the rule's subscription, positive ARM and Logs evidence establishes availability under the
scanner identity. Across subscriptions or tenants, Sentinel runs the rule with the creator's
access. For eligible installed rules that reference another subscription, deadair requires an exact,
successful `SentinelHealth` record for that rule, after its latest change and within the expected
run cadence plus Microsoft's scheduling delay. A record cannot establish another rule's coverage.
Candidates and rules without a timely, unambiguous matching success remain unassessed. deadair
does not separately identify tenant boundaries. Azure Lighthouse and other cross-tenant topologies
await live validation.
[Analytics-rule access model](https://learn.microsoft.com/en-us/azure/sentinel/threat-detection#access-permissions-for-analytics-rules),
[Failure guidance](https://learn.microsoft.com/en-us/azure/sentinel/troubleshoot-analytics-rules#permanent-failure-due-to-lost-access-across-subscriptionstenants).

Enable Sentinel auditing and health monitoring for `_SentinelHealth()`. Enable the Summary Logs
diagnostic setting for `LASummaryLogs`. The summary table appears after its first event. Missing
runtime evidence leaves these checks unassessed. With table-level RBAC, grant
`Microsoft.OperationalInsights/workspaces/query/SentinelHealth/read` and
`Microsoft.OperationalInsights/workspaces/query/LASummaryLogs/read`, or use the broader
`Microsoft.OperationalInsights/workspaces/query/*/read` action.

## Gate detection changes

Use `scan --rule` to check a detection change against the live SIEM before merging. Pass a file
or directory and repeat the flag for multiple paths.

```sh
deadair scan --rule detections/windows/ --rule candidate-rule.json --sarif-out deadair.sarif
```

Directories are searched recursively for `.json`, `.ndjson`, `.yaml`, and `.yml` files. The
payload must match the selected backend. A fleet candidate scan uses one backend.

| Backend | Candidate formats |
|---|---|
| Elastic | One rule object, an array, or an NDJSON export. Indicator-match rules and ES\|QL with lookup, enrichment, or subquery dependencies exit `2`. |
| OpenSearch | A Security Analytics detector create/update object, get response, search hit, or an array of these. |
| Sentinel | A Scheduled or NRT ARM JSON body, one Azure-Sentinel rule YAML document, or an ARM deployment template with alert-rule resources. Names, queries, and timing must resolve from literals, parameter defaults, or simple variables. Compiled Bicep JSON works within those limits. Raw Bicep, parameter-only documents, and alert-rule templates are rejected. |

Candidate scans are read-only and leave candidates uninstalled. Sentinel treats candidates as
enabled and resolves table dependencies from KQL with bounded input probes. It skips summary
lineage and Content Hub enrichment and ignores `requiredDataConnectors` for table resolution.

| Exit | CI decision |
|---:|---|
| `0` | The candidate passed the configured gate. Review the resolved inputs and active clock in the saved report. |
| `1` | A candidate finding failed the gate. See the reason and affected input before changing the rule. |
| `2` | The scan failed or required evidence was incomplete. Check unresolved inputs, permissions, and the candidate's timestamp. |

The default candidate gate checks dead and impaired detections. A custom policy applies its
chosen classes to candidate findings and honors accepted findings until they expire. The gate
uses evidence for the candidate's inputs on the active rule clock. Installed source findings
and producer checks are outside its scope.

### Run a candidate check in GitHub Actions

<!-- {% raw %} -->

Use the official [`alephnull-sh/deadair-action`](https://github.com/alephnull-sh/deadair-action)
repository for pull request checks and scheduled coverage scans. It installs a pinned,
SHA-256-verified `deadair` release binary (eliminating Go compilation on CI runners), supports
`changed-only: true` PR rule selection and `exclude-paths`, renders Go-native Job Summaries and
line-accurate annotations, and exposes structured outputs (`outcome`, `dead-count`,
`impaired-count`, `gated-findings`, `report-path`, `sarif-path`).

> The legacy root Action in this repository (`alephnull-sh/deadair@v1.0.0`) remains available for
> existing pinned workflows, but new setups should use `alephnull-sh/deadair-action`.

The Action checks one Elastic, OpenSearch, or Sentinel instance per step (use the CLI for fleets).
`candidate-rule` takes a file, a directory, or one path per line. Pass Elastic or OpenSearch
connection details through repository or environment secrets. In production workflows, pin
`alephnull-sh/deadair-action` to a full 40-character commit SHA from its
[GitHub Releases](https://github.com/alephnull-sh/deadair-action/releases).

```yaml
permissions:
  contents: read

steps:
  - name: Check out detection rules
    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      fetch-depth: 0
      persist-credentials: false
  - name: Check candidate coverage
    uses: alephnull-sh/deadair-action@v1
    with:
      backend: elastic
      elasticsearch-url: ${{ vars.DEADAIR_ES_URL }}
      kibana-url: ${{ vars.DEADAIR_KIBANA_URL }}
      api-key: ${{ secrets.DEADAIR_API_KEY }}
      candidate-rule: detections/
      changed-only: true
      fail-on: never          # advisory first week; remove to block PRs
```

For Sentinel on GitHub-hosted runners, use Azure OIDC before running the Action. `azure/login`
exchanges the GitHub token for an Azure CLI session. deadair's `DefaultAzureCredential` uses it
through `AzureCLICredential`. Configure authentication in that login step.

```yaml
permissions: {}

jobs:
  sentinel-gate:
    runs-on: ubuntu-latest
    environment: sentinel-read
    permissions:
      contents: read
      id-token: write

    steps:
      - name: Check out detection rules
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: Sign in to Azure with OIDC
        uses: azure/login@dd104cccd42cbd608de2c6d3d0c5822097a29b4e # v3.1.1
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - name: Check Sentinel candidate coverage
        uses: alephnull-sh/deadair-action@v1
        env:
          AZURE_TOKEN_CREDENTIALS: AzureCLICredential
        with:
          backend: sentinel
          azure-subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
          azure-resource-group: ${{ vars.AZURE_RESOURCE_GROUP }}
          sentinel-workspace: ${{ vars.AZURE_SENTINEL_WORKSPACE }}
          candidate-rule: detections/
          changed-only: true
          fail-on: never          # advisory first week; remove to block PRs
```

Match the Entra federated credential's subject to the protected `sentinel-read` GitHub
Environment and define the Azure identifiers there. `id-token: write` gives the job access to an
OIDC token. Azure RBAC controls what that identity can do. Grant the read-only roles, keep Azure
Login cleanup enabled, and run only trusted, pinned actions after login. Later steps in the same
job inherit the session. [Sentinel credential guide](credentials/sentinel.md).

The hosted OIDC lab tested branch-scoped trust, candidate gates, read-only access, redacted
artifacts, and session cleanup in two disposable UK South workspaces. GitHub Environment approval
rules were outside the test. [Sentinel validation record](validation.md#sentinel-live-conformance).

Use `sentinel-workspace-id` for an optional customer ID override verified through ARM, and
`sentinel-remotes-file` for the [explicit workspace mappings](#cross-workspace-rules). deadair
uses Azure public cloud endpoints regardless of the Azure Login cloud setting. Keep the gate policy
and remote mappings in a protected base branch or restricted runner path, or require CODEOWNERS
review. These files decide which findings block the PR and which workspaces the runner can query
with its Azure identity.

Exit `2`, incomplete evidence, or a missing JSON report always fails the step. Use `fail-on: never`
in `alephnull-sh/deadair-action` to run in advisory mode while allowing exit `1` findings without
blocking merges. The Action redacts terminal, JSON, and SARIF output by default (`redact-report:
"true"`), while `disclose-candidate-paths: "true"` independently controls whether workspace-relative
`file:line` locations appear in PR summaries, annotations, and SARIF. Review who can see logs and
artifacts before setting `redact-report: "false"`. Use `redact-key-file` to keep pseudonyms stable
across runs. State files contain raw data. Give each matrix or repeated upload a distinct
`artifact-name`, such as `deadair-report-${{ strategy.job-index }}`.

Use `--sarif-out FILE` or the Action's `sarif-out` input to generate SARIF 2.1.0 for GitHub Code
Scanning. See [`alephnull-sh/deadair-action`](https://github.com/alephnull-sh/deadair-action) for
full inputs, outputs, SARIF upload, and self-hosted runner examples.

<!-- {% endraw %} -->

### Set the gate policy

The default installed gate fails on dead or impaired rules, stale or empty sources, low volume,
and schema drift. Use a policy to set freshness thresholds, select which finding classes block
a scan, and accept individual findings until a set date.

```json
{
  "version": 1,
  "severity_threshold": "high",
  "gate_classes": ["dead-detection", "impaired-detection", "source-degraded"],
  "sources": [{"pattern": "logs-cloudtrail-*", "max_stale": "2h"}],
  "accepted": [{
    "finding_id": "finding-0123456789abcdef0123",
    "reason": "source migration",
    "expires_at": "2035-01-15T00:00:00Z"
  }]
}
```

Pass the file to `deadair scan --policy deadair-policy.json`. List at least one class in
`gate_classes`. This list replaces the defaults. The example above leaves volume and schema
changes out of the gate. Freshness uses the first matching source pattern with a threshold. With a
`severity_threshold` of `high`, high and critical rule findings can gate if their class is
selected. Rule findings with unknown severity and findings without a rule ID gate by class.
Invalid policy files stop the scan.

Copy an accepted finding's ID from a restricted unredacted report and set a reviewed expiry.
Policy matching happens before redaction. After the expiry, the finding can block again and
the report marks the acceptance `expired`.

For Sentinel, a 24-hour query with no events can establish staleness under a one-hour threshold.
A 48-hour threshold leaves that evidence incomplete and a candidate scan exits `2`.

Policies can expose source names, finding IDs, and exception reasons. Keep sensitive policy files
in a restricted runner location if repository readers should not see those details.

### Compare scheduled scans

Use `diff` to verify a repair or catch regressions while older findings are still open.
Keep the same scope and policy for both scans. Pass the older report first. A reversed pair
of dated reports is rejected.

```sh
deadair scan --json-out today.json
deadair diff yesterday.json today.json
deadair diff --verbose yesterday.json today.json
deadair diff --json yesterday.json today.json
```

In an interactive terminal, `PASS` means the latest gate passed with no new gated failures.
`FAIL` can mean a new or persistent blocker. Check `Still open` for remaining risks and
review any unverified recoveries. `Recovered` means newer evidence confirms that a finding
cleared. `Target met` applies to a field sample. For a lag warning on one source, follow
the suggested `deadair inspect --source` command when available.

| Exit | Meaning |
|---:|---|
| `0` | The comparison found no new gated regression. The latest scan can still fail. |
| `1` | A finding is new and gates, or an existing finding now gates. |
| `2` | A report could not be read or compared, including a candidate with incomplete assessment. |

`diff` checks schema, backend, instance, target, redaction key, source filters, candidate rule set,
and assessment configuration. Changes to policy or downtime file contents or the normalized
Sentinel remote mapping require a new baseline. Fix missing candidate evidence and rescan
before comparing. Reports before v0.6.0 lack the required comparison identity.

Comparable reports match stable finding IDs down to the reason, so one additional missing field
appears on its own. An earlier finding closes only when newer evidence confirms recovery.
A feed needs a fresh reading for the same producer on its primary clock outside maintenance.
A failed read can leave `unverified_recoveries` in the JSON diff. Keep the previous report and
use a state file if the finding must survive a scan with missing evidence.

In JSON, `producer_recoveries` includes the clock evidence. `field_presence_changes` compares
field verdicts and `filtered_activity_changes` compares rule-filter activity. Filter recovery
requires the same filter identity in both reports. Advisory changes are informational.
Check `latest_outstanding` for remaining lag warnings and feed issues.

## Add history-based checks

Use a state file when you want to detect volume changes, track schema, or retain finding history.

```sh
deadair scan --state-file deadair-state.json
```

Volume checks compare each source with its history for the same weekday and hour. After
warmup, the scan needs consecutive low readings before raising a finding. The state file
also tracks active and recovered findings. Eligible ingest-lag checks run on each scan
without a state file.

| Flag | Default | What it controls |
|---|---:|---|
| `--volume-warmup` | `24h` | Minimum time since the first observation. |
| `--volume-hysteresis` | `2` | Consecutive low scans needed to report a finding. |
| `--volume-min-samples` | `4` | Samples required from the same weekday/hour. |
| `--volume-z-threshold` | `3` | How far below the baseline volume must be. |

Once the state file has useful history, get tuning suggestions.

```sh
deadair tune --state-file deadair-state.json
```

## Track schema drift

Run this before a parser, package, agent, or pipeline change to capture a `field_caps` baseline.

```sh
deadair scan --state-file deadair-state.json --schema
```

Later scans report fields added, removed, or changed in type. Review the [rule-level field
evidence](#impaired-detections) to see whether a field change affected a detection.

## Declare maintenance windows

Use downtime windows when a source is expected to go quiet. During the window, the source
stays visible, the stale or empty finding is suppressed, and the quiet period stays out of
the volume baseline. Use `--exclude` to remove sources from the listing.

```json
{"windows": [
  {
    "name": "weekly patch window",
    "sources": ["winlogbeat-*"],
    "days": ["sat"],
    "start": "22:00",
    "end": "02:00",
    "timezone": "Europe/London"
  }
]}
```

```sh
deadair scan --state-file deadair-state.json --downtime-file downtime.json
```

Use `producer:<id>` for one feed, or the source name for all producers on that source. The
producer observation stays visible during maintenance. Wait for a fresh observation after the
window before closing an earlier finding. [Producer downtime example](investigate.md#schedule-expected-quiet-periods).

## Scan fleets

Pass `--fleet` for multiple SIEM instances. Rerun `check` after onboarding an instance or rotating
a credential.

```sh
deadair check --fleet fleet.json
deadair scan --fleet fleet.json --fleet-concurrency 4
deadair serve --fleet fleet.json --fleet-concurrency 4
```

By default, `scan` and `serve` scan one instance at a time. `--fleet-concurrency N` lets both
scan in parallel and keeps the report in fleet order. `check` visits instances in order.
Set `policy_file` and `downtime_file` on individual entries for different thresholds, expected
feeds, or maintenance windows. With `--state-file`, a fleet of one uses the specified path.
A larger fleet gets a separate file per instance.

If a configured secret cannot be loaded, fix the fleet configuration before scanning. After
the configuration loads, a member scan failure makes the fleet scan exit `2`. The report
records the failed instance and includes the scans that succeeded. If any instance failed
or lacked complete local consumer evidence, the fleet's `unused_telemetry_assessment` is
`unavailable` and any `unused_bytes` total is partial.
[MSSP deployment guide](mssp.md)

## Run the exporter

```sh
deadair serve --interval 5m --state-file deadair-state.json --json-out latest.json
```

Prometheus scrapes the cached result at `127.0.0.1:9317` by default. SIEM calls happen on the scan
interval. Use `--json-out` or, for a single instance, `--html-out` to save the latest report from
the same job that updates the state file. `serve` reloads key, password, CA certificate, and fleet
files on each scan so credential rotations take effect without a restart.

Route fleet scan failures by `deadair_instance_up` and use the
[routing table](best-practices.md#route-to-the-right-owners) for detection and source findings.
[Grafana and Alertmanager examples](https://github.com/alephnull-sh/deadair/tree/main/contrib).

## Share reports safely

Use `--redact` for reports and metric labels leaving the restricted SOC workspace.

```sh
deadair scan --json --redact --json-out redacted-report.json
deadair serve --redact
deadair tune --state-file deadair-state.json --redact
```

Redaction uses HMAC pseudonyms for tenant, source, rule, pattern, field, dependency, lineage,
provenance, workspace, watchlist, template, and package identifiers. It removes native and runbook
links and replaces raw fleet scan failures with fixed error categories. Reports leave out validated
dependency probes and their KQL arguments.

By default the key lasts for one process. To compare redacted reports, generate a key once.
Keep it in a restricted directory. Reuse it with `--redact-key-file` or `DEADAIR_REDACT_KEY_FILE`.
Setting either enables redaction.

```sh
umask 077
mkdir -p ~/.config/deadair
(set -C && openssl rand -hex 32 > ~/.config/deadair/redaction.key)
export DEADAIR_REDACT_KEY_FILE="$HOME/.config/deadair/redaction.key"
deadair scan --json-out redacted-report.json
```

The report stores a non-secret key ID so you can verify whether pseudonyms match across reports.
Counts, timing, coverage, statuses, versions, and lag remain visible after redaction. State files
and unredacted reports reveal detection gaps, unused telemetry, workspace relationships,
dependency aliases, transforms, and installed content. Keep them in restricted storage.
