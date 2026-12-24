# Best practices

Use the first scan to audit coverage. Use later scans to catch changes.

- [Roll out with a baseline](#roll-out-in-this-order) and [route findings](#route-to-the-right-owners).
- [Set a feed expectation and close a finding](#monitor-and-verify-a-feed).
- [Set up credentials](#credentials), [run fleets](#fleets-and-mssps), and
  [protect scan output](#handle-artifacts-carefully).

## Roll out in this order

1. Run `deadair check`. Fix failures marked `BLOCKED` and review any limits before saving the
   first scan with `deadair scan --json-out first-report.json --html-out first-report.html`.
   Open it with `deadair inspect first-report.json`. Verify a known-good rule and source pair,
   then review the largest groups of failures with detection engineering and telemetry owners.
   [Read the findings](usage.md#read-the-findings).
2. Classify findings by action. Record accepted gaps, ticket missing integrations, correct stale
   patterns, and investigate credential or query limitations. Review rules for out-of-scope
   integrations with their owners. Put expected quiet periods in a downtime file.
3. Use [`alephnull-sh/deadair-action`](https://github.com/alephnull-sh/deadair-action) (with
   `changed-only: true` and advisory `fail-on: never` during week 1) or
   `deadair scan --rule candidate-rule.json --json-out candidate.json` in detection PRs.
   Treat exit `1` as a gated finding and exit `2` as a scan or evidence problem. Keep the
   policy and allowed Sentinel workspace mappings under review, outside an untrusted PR's
   control. Use `deadair diff yesterday.json today.json` in scheduled jobs while the first-scan
   backlog is open. [CI setup](usage.md#run-a-candidate-check-in-github-actions).
4. When you're ready for continuous monitoring, run
   `deadair serve --state-file /var/lib/deadair/state.json --interval 15m`.
   Keep the same state file across scans so baselines can warm up. Start with tickets or chat
   notifications and reserve paging for findings your team knows how to act on.

## Keep findings actionable

Include the instance, rule, configured pattern, resolved sources, source status, whether the
finding is new, and the first owner. For a producer, add its ID, primary clock, and threshold.
Include the field counts and window when the ticket concerns field coverage. Keep the JSON
report in restricted storage so the owner can check the evidence.

```text
Instance          acme-prod
Rule              Suspicious PowerShell execution
Finding           no matching source
Pattern           winlogbeat-*
Matched sources   none
First seen        2026-07-16T08:00:00Z
Owner             detection engineering
```

- Verify one known-good rule/source pair before routing no-match findings. A source outside
  the scanner credential's permissions can look absent.
- Set `--max-stale` or a source policy to match expected delivery. Use `--downtime-file` for
  scheduled quiet periods so the source stays visible and the idle period stays out of the volume
  baseline.
- Keep the baseline defaults until you have enough comparable samples. Run `deadair tune` after
  collecting history and tune `--volume-warmup`, `--volume-hysteresis`, or `--volume-min-samples` from
  observed variance.
- Enable `--schema` with `--state-file` where parser changes have caused misses. Check drift
  findings against package and pipeline releases before paging.
- If many sources show `unknown`, check timestamp mappings, read privileges, and the underlying
  queries.

## Route to the right owners

| Signal | First owner |
|---|---|
| No matching source (`disconnected`) | Detection engineering after checking credential scope. |
| All matched sources stale or empty (`starved`) | Telemetry pipeline owner, with detection engineering copied. |
| Stale, empty, or low-volume source | Collector, pipeline, or source-system owner. |
| Missing fields or schema drift | Parser or integration owner and detection engineering. |
| Lag blind window | Detection engineering and telemetry pipeline owner. |
| Unused telemetry | Detection engineering and the cost or platform owner. |
| Failed tenant scan | Tenant onboarding, credential, or network owner. |
| Quiet expected feed | Owner of the sender and collector. |
| Field below its expected presence threshold | Parser, mapping, or ingestion transform owner. |
| Unverified feed or field check | Scanner access or policy owner. |
| Failed or overdue summary job | Summary-query owner and Log Analytics platform team. |

A quiet firewall can share `CommonSecurityLog` with other devices that still send data. Attach the
detections whose filters require that firewall. List the remaining rules as table consumers.
[Source and producer views](investigate.md).

## Monitor and verify a feed

1. Start with one regular sender in a shared source. Set its primary clock and threshold from the
   cadence the team expects. Record an owner and runbook. Add `producer-stale` to the policy
   when the team is ready to gate on missed freshness. Use field checks and the Sentinel comparison
   clock for diagnosis. [Producer policy and backend limits](usage.md#monitor-an-expected-feed).
2. Save a before report and run `deadair inspect --producer ID before.json` to collect the latest
   timestamp, field counts, and the first check. A small sample needs more events. A missing or
   unreadable field needs a schema or access check. Verify the feed's primary clock and identity
   before assigning a delivery outage.
3. Keep the same policy, scan scope, and state file for the follow-up scan. Close a quiet-feed
   finding when the diff confirms recovery from a newer primary-clock observation outside
   maintenance. Investigate `unverified_recoveries` and keep existing findings in the queue
   after a passing diff. [Compare scans](usage.md#compare-scheduled-scans).

## Credentials

Scope each reader to the SIEM instances and sources it needs. Run `deadair setup <backend>` for
the role and `deadair check` after rotation. For daemons that use secret files, set mode `0600` and
keep them readable by the service user.

[Elastic](credentials/elastic.md) · [OpenSearch](credentials/opensearch.md) ·
[Microsoft Sentinel](credentials/sentinel.md)

Trusted Elastic and OpenSearch integration tests verify the documented roles and representative
write denials. Sentinel uses a separate recorded conformance lab. [Validation status](validation.md).

## Fleets and MSSPs

- Keep instance names stable. Metrics, state, baselines, and redacted digests use them.
- Run `deadair check --fleet fleet.json` after onboarding a tenant or rotating its credential.
- Size the interval from observed fleet scan time. The default is sequential. Use
  `--fleet-concurrency` to run independent scans in parallel.
- Route `deadair_instance_up == 0` to the owner of the affected tenant's credential and network
  path. The report still includes successful tenants.

[MSSP deployment guide](mssp.md).

## Handle artifacts carefully

- Store unredacted JSON and HTML reports and state files as sensitive SOC data. POSIX builds write
  them with mode `0600`. On Windows, restrict output directories with ACLs.
- Use `--redact` before authorized sharing. Review the remaining evidence, including counts,
  timing, volumes, and finding classes.
- Keep the exporter on loopback or behind authenticated scraping. Metric labels can reveal tenant
  and source names.
- Use `--ca-cert` for private CAs. Reserve `--insecure-skip-verify` for labs.

<span id="know-the-limits"></span>

## Know what the result means

deadair checks whether an enabled rule can access its data prerequisites. Verify rule execution
and alerts in the SIEM, where you can also test rule logic and replay events. A missing source can
come from a pattern change, onboarding gap, outage, or credential scope. Check the evidence before
assigning a cause.

Unmapped Elastic and OpenSearch cross-cluster inputs appear in `remote_rules`. Scan the remote
cluster as a separate fleet instance to assess it. Sentinel can check explicitly mapped literal
`workspace()` references. Cross-subscription execution requires a recent matching
`SentinelHealth` event for the installed rule. [Cross-workspace evidence](usage.md#cross-workspace-rules).
