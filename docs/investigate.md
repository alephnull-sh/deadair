# Investigate a telemetry gap

Start with a saved JSON scan. `inspect` reads it locally, so you can investigate from the
same evidence as the person who ran the scan. Run the walkthrough commands from the repository
root with [deadair v0.10.0 or later](https://github.com/alephnull-sh/deadair#replay-the-500-rule-scan). [Sample reports](examples/README.md)

## Start with the input that affects the most rules

The Elastic fixture scanned 500 enabled rules across 40 sources. It found 235 rules that
can't fire. Five stale or empty sources account for 231 of those rules. Two selectors with
no matches account for the other four. Start with the stale Sysmon stream. It accounts for
200 of the failures. [Offline example](examples/README.md#one-source-behind-200-failures)

```sh
deadair inspect docs/examples/scale/scan.json
deadair inspect --source logs-windows.sysmon_operational-use1 docs/examples/scale/scan.json
```

The source view shows the age of the newest event and how many rules that read the source
can't fire. Here, the newest event was more than two hours old at scan time.
The measured p95 ingest delay was 11 seconds. Check delivery from the Windows senders through
the collector and into Elastic. Compare the latest event with the expected cadence and check
for delivery errors before changing 200 rules.

![The stale Sysmon source has 200 rules that cannot fire. The terminal shows four examples and an expansion command.](assets/scale-source.png)

To get every reader for the incident or check the inputs of one rule, expand the view or
select the rule by name.

```sh
deadair inspect -v --source logs-windows.sysmon_operational-use1 docs/examples/scale/scan.json
deadair inspect --rule "Encoded PowerShell launch | Developer Services | Ashburn" docs/examples/scale/scan.json
```

For a live incident, save a new scan after delivery resumes and compare it with the original.
Check the remaining stale sources and unmatched selectors, then review the
29 rules at risk from late events or missing fields. The coverage line also flags two
rules with missing selectors in inputs that still resolve and one unassessed rule.
[Follow the failure through recovery](#follow-the-failure-through-recovery).

## Watch one firewall inside a shared Sentinel table

```sh
deadair inspect docs/examples/sentinel/before.json
deadair inspect --producer london-edge docs/examples/sentinel/before.json
```

London missed its 15-minute event age limit. At scan time, its newest event was an hour old
and its newest arrival was under two minutes old. The newest event in `CommonSecurityLog` was
four minutes old. Check the collector queue, replay history and device clock.

Dublin has a field warning. All 20 recent events lacked a source IP. Compare the input
records with the ingestion transform to see where the values went missing. In the lab, the
field was blank when the events reached Azure. [Records sent to the workspace](examples/sentinel/events.json)

### Which rule depends on London?

```sh
deadair inspect --rule "Outbound denies by source IP in London" docs/examples/sentinel/before.json
deadair inspect --source CommonSecurityLog docs/examples/sentinel/before.json
```

The London rule starts with this filter.

```kusto
CommonSecurityLog
| where DeviceName == "fw-lon-01" and DeviceAction == "deny"
```

This filter requires records from `fw-lon-01`. Two other rules read the table. One filters on
Dublin and one checks blocked connections across devices. Check their filters before deciding
what London's outage means for either rule.

An hour without a matching deny can be normal. Set the feed's freshness limit using the
device's delivery cadence.

### What changed after the repair?

```sh
deadair diff docs/examples/sentinel/before.json docs/examples/sentinel/after.json
```

The latest scan passed the gate. London recovered and Dublin met its field target.
Three rules may still miss late events.

| Check | Before | After | Decision |
|---|---|---|---|
| London event age | 1h0m25s | 2m10s | Within 15 minutes. Close the feed finding. |
| Dublin `SourceIP` | 0 of 20 | 80 of 100 | Meets the 80% field target. |
| Table p95 ingest delay | 59m27s | 59m12s | Keep the timing issue open. |

Each rule runs every five minutes with a 30-minute lookback, giving it 25 minutes of overlap.
The table's p95 delay still exceeds that overlap because the sample includes the delayed batch.
Check the source evidence, measure again once the batch ages out and use rule-matched events
to count misses.

```sh
deadair inspect --source CommonSecurityLog docs/examples/sentinel/after.json
```

![Three Sentinel rules use the same 30-minute lookback and run every five minutes. Their 25-minute overlap is shorter than the measured p95 delay.](assets/sentinel-rules.png)

## Check Windows process logs on Elastic or OpenSearch

```sh
deadair inspect docs/examples/elastic/before.json
deadair inspect --producer dispatch-ws-023 docs/examples/elastic/before.json
deadair diff docs/examples/elastic/before.json docs/examples/elastic/after.json
```

Use `opensearch` in place of `elastic` for the other capture. The first Windows host,
`pack-ws-017`, stopped sending current events. On `dispatch-ws-023`, only five of the 20 stored
command lines were searchable. Compare a raw document with the field mapping. Here,
15 command lines exceeded `ignore_above`.

The lab raised the limit and indexed those 15 records again. The next sample showed 20 of 20
command lines indexed. Read each rule's filter to see which hosts it uses. Source membership
alone leaves the dependency on a specific host unconfirmed.
[Events and mapping details](examples/README.md#the-command-line-was-present-but-unsearchable)

## Set up a feed in your environment

Save the scan so the on-call engineer can investigate without repeating the queries.

```sh
deadair scan --json-out report.json --html-out report.html
deadair inspect report.json
deadair inspect --all report.json
```

Use `--source` to see who reads a source, `--rule` to check one detection and `--producer` to
check one expected feed. Add `--links` to see available SIEM and runbook URLs. Share the static
HTML report with an investigator who doesn't have the CLI.

To watch one firewall, copy the [Sentinel feed policy](examples/sentinel/feed-policy.json).
It keeps the five default checks and adds `producer-stale`. If you already use a policy,
add the producer to that file and keep the checks you need. `gate_classes` replaces the
default list.

```sh
cp docs/examples/sentinel/feed-policy.json policy.json
```

<details markdown="1">
<summary>View the policy or save it as <code>policy.json</code></summary>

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
    "owner": "Network operations",
    "runbook": "https://wiki.example.net/runbooks/firewall-log-delivery"
  }]
}
```

</details>

Replace `fw-lon-01` with the exact `DeviceName` your firewall reports. Set `max_stale` to
a delay worth investigating. Update the owner and runbook, then save a scan.

```sh
deadair scan --policy policy.json --state-file state.json --json-out before.json
deadair inspect --producer london-edge before.json
```

The [lab policy](examples/sentinel/policy.json) checks both clocks and samples Dublin's
`SourceIP`. Only a stale feed can fail that lab scan.

In a fleet, use `policy_file` on the instance that owns
the workspace. [Supported fields and query limits](usage.md#monitor-an-expected-feed)

### Choose the clock

Use `event_time` when you need recent event timestamps. Sentinel defaults to `ingestion_time`
for a feed, so the limit applies to when records arrived. `compare_clocks` adds the other
reading for diagnosis. A feed fails on its primary clock. Measure lag with paired timestamps
from the same row.

Scheduled Sentinel rules use event time and NRT rules use ingestion time. If they share a
table, inspect each rule on its own clock.

### Schedule expected quiet periods

To suppress an expected quiet period for one feed, prefix its policy ID with `producer:`.

```json
{"windows": [{
  "name": "firewall maintenance",
  "sources": ["producer:london-edge"],
  "days": ["sat"],
  "start": "22:00",
  "end": "23:00",
  "timezone": "Europe/London"
}]}
```

Pass the file with `--downtime-file downtime.json` or set `downtime_file` on the fleet instance.
The observation stays visible. Check for fresh events after the window to confirm recovery.

## Track a summary pipeline

If a Sentinel rule reads an Analytics summary table, check the job that populates it from
lower-cost raw storage. deadair follows the dependency to the latest completed run in `LASummaryLogs`.
Enable the workspace's Summary Logs diagnostic setting and grant the scan identity access to
the table. [Sentinel credential guide](credentials/sentinel.md)

A `summary-pipeline` finding means the run failed or the last success is overdue after allowing
for the schedule, delay and Azure retries. Add the class to `gate_classes` to block on that
finding. Missing or unreadable runtime records leave the evidence unavailable.

## Follow the failure through recovery

Use the same policy, scope and state file for both scans. The first scan can exit `1` and still
write a valid report.

```sh
deadair scan --policy policy.json --state-file state.json --json-out before.json
# Restore the feed or fix the summary job, then scan again.
deadair scan --policy policy.json --state-file state.json --json-out after.json
deadair diff before.json after.json
```

To close the case, confirm a fresh observation for the same feed or a newer successful
summary run. For a rule with a measured filter, look for fresh events that match the filter.
Keep the case open if the newer scan loses read access.

`diff` exits `0` if no new gated problem appears. Read the latest verdict and the findings
still open before closing the case. Use `diff --verbose` for more detail and `diff --json`
for automation.

For continuous checks, run `serve` with the same policy and downtime settings. Route missing
permissions to the credential owner and delivery delays to the feed owner.
[Prometheus examples for availability, gated findings and maintenance](https://github.com/alephnull-sh/deadair/blob/main/contrib/prometheus-alerts.yml)

## Add an owner and runbook to a source

Use a source pattern to assign the same owner and runbook to a group of sources. Omit
`max_stale` to keep the default.

```json
{"version": 1, "gate_classes": ["dead-detection", "impaired-detection", "source-degraded", "volume-low", "schema-drift"], "sources": [{
  "pattern": "logs-system.auth-*",
  "owner": "Linux platform",
  "runbook": "https://wiki.example.net/runbooks/linux-auth-logs"
}]}
```

The owner and runbook appear in the report. Use your alerting system to notify the team.
Redacted reports pseudonymize owners and omit runbook and SIEM links.
