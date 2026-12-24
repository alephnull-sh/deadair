# Examples

[Start with 500 rules](#one-source-behind-200-failures) ·
[Trace a delayed firewall](#two-firewalls-share-a-table) ·
[Find missing Windows command lines](#the-command-line-was-present-but-unsearchable)

All three investigations run offline. If you have deadair v0.10.0 or later, run
`cd docs/examples` from the repository root. To build from source with Go 1.27.5 or
later, start at the repository root and run these commands.

```sh
go build -o ./bin/deadair ./cmd/deadair
export PATH="$PWD/bin:$PATH"
cd docs/examples
```

## One source behind 200 failures

```sh
deadair inspect scale/scan.json
deadair inspect --source logs-windows.sysmon_operational-use1 scale/scan.json
```

![The scan groups 235 affected rules under seven inputs. One Sysmon stream accounts for 200.](../assets/scale-scan.png)

The newest Sysmon event was 2 hours and 16 minutes old. The longest measured delay
across 24 earlier events was just 11 seconds. Those records arrived quickly. What
happened to the next batch?

Check the Windows senders and the collector first. Use `-v` or pipe the source view to list all 200 affected rules.

```sh
deadair inspect -v --source logs-windows.sysmon_operational-use1 scale/scan.json
```

Four other stale or empty sources account for 31 rules. Another four rules point at
patterns that match nothing. Restoring Sysmon alone would leave all 35 to investigate.

We ran the CLI against local simulations of Elasticsearch and Kibana. The
[original scan](scale/scan.cast) and [saved report](scale/scan.json) came from that run.
The [video](../assets/scale-scan.mp4) and [terminal recording](../assets/scale-scan.cast)
show the scan followed by a [closer look at Sysmon](../assets/scale-source.png).

## Lab reports

We sent simulated events to disposable Sentinel, Elastic and OpenSearch deployments.
The timestamps and counts come from those systems. We kept two sample events from each lab
so you can compare them with the findings. A scan doesn't export raw events.

| Lab | Inputs | Saved reports | Terminal recording |
|---|---|---|---|
| Sentinel, UK South | [Sample events](sentinel/events.json) · [Policy](sentinel/policy.json) | [Before](sentinel/before.json) · [After](sentinel/after.json) | [Video](../assets/sentinel-firewalls.mp4) · [Cast](../assets/sentinel-firewalls.cast) |
| Elastic 9.5.6 | [Sample events](elastic/events.json) · [Policy](elastic/policy.json) | [Before](elastic/before.json) · [After](elastic/after.json) | [Video](../assets/elastic-sysmon.mp4) · [Cast](../assets/elastic-sysmon.cast) |
| OpenSearch 3.10.0 | [Sample events](opensearch/events.json) · [Policy](opensearch/policy.json) | [Before](opensearch/before.json) · [After](opensearch/after.json) | [Video](../assets/opensearch-sysmon.mp4) · [Cast](../assets/opensearch-sysmon.cast) |

## Two firewalls share a table

[Open the Sentinel report](sentinel/report.html#producers-heading) to compare London's event
and arrival times and see how often Dublin sent a `SourceIP`.

```sh
deadair inspect sentinel/before.json
deadair diff sentinel/before.json sentinel/after.json
```

![Sentinel shows a delayed London feed and recent Dublin events missing SourceIP](../assets/sentinel-firewalls.png)

At 11:12 UTC, `CommonSecurityLog` looked current. London's newest record had arrived
less than two minutes earlier, but the event was an hour old. The London rule needs
recent events. Start with the collector queue and the device clock.

Dublin's events were recent. All 20 had blank source IPs. After the next batch,
80 of 100 events had values. The original 20 were still in the sample.

![London recovered and Dublin met its field target. Three rules may still miss late events.](../assets/sentinel-recovery.png)

Only a stale feed could fail this scan. London recovered. Dublin met its field target.
Three rules still warrant a look. The table's p95 ingest delay was 59m12s, more than
twice the 25 minutes of overlap between rule runs.
[Follow the investigation](../investigate.md).

The report lists one source but says it checked two. The lab used `--include` to show
only `CommonSecurityLog`. The rules still needed their other inputs checked.

We sent 140 simulated PAN-OS traffic denials directly into
[CommonSecurityLog](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)
through the [Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview).
The fields follow the [PAN-OS traffic log reference](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields)
and [Microsoft's CEF mapping](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping/).
The test started with normalized records, after CEF parsing.

## The command line was present but unsearchable

```sh
deadair inspect elastic/before.json
deadair diff elastic/before.json elastic/after.json
deadair inspect opensearch/before.json
deadair diff opensearch/before.json opensearch/after.json
```

![Elastic shows one stale Windows host and another with only five indexed command lines](../assets/elastic-sysmon.png)

We fed Elastic and OpenSearch the same kind of [Sysmon Event ID 1](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
process creation records. `pack-ws-017` missed its 30-minute target. `dispatch-ws-023`
was current. Its raw documents held 20 command lines, but only five were indexed.

The test mapping set `ignore_above` to 128. Fifteen routine diagnostic commands were longer.
We raised the limit to 8191, indexed those documents again and sent fresh records
for the quiet host. Both hosts reached 20 indexed command lines out of 20.
Changing the mapping alone wouldn't have fixed the existing documents.

![OpenSearch shows the same field and freshness checks for the two hosts](../assets/opensearch-sysmon.png)

The logs use the [Windows integration dataset](https://www.elastic.co/docs/reference/integrations/windows#sysmon-operational)
and [ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process).
Both labs used a `wildcard` mapping. The 128-character limit was a test setting.
See [Elasticsearch indexing limits](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/ignore-above)
and the [OpenSearch wildcard field](https://docs.opensearch.org/latest/mappings/supported-field-types/wildcard/).

The Elastic test installed a rule. The OpenSearch test seeded a detector inventory record.
Neither exercise establishes whether a detection would generate an alert.

## Record the examples

From the repository root on Unix, run `make verify-examples` to compare the checked-in
terminal recordings with the current build. This needs Go, Make and Python 3.8 or later.
The check also reports the size of the scale examples. Reuse `scale/scan.json` for new
views of the same incident.

To update the screenshots, MP4s and asciinema casts, put
[agg](https://github.com/asciinema/agg) and FFmpeg with libx264 on `PATH` and run `make record-examples`.
The [script](record.py) replays `inspect` and `diff` in an 80-column terminal.
The 500-rule video starts with the original `scan` capture. The script checks its counts
against the report and records the follow-up command with the current build. Only the
prompts and typing times are staged.

To rebuild the Sentinel HTML report from the saved scan, run this from the repository root.

```sh
DEADAIR_UPDATE_SENTINEL_HTML=1 go test ./internal/report -run '^TestSentinelExampleHTML$' -count=1
```

The regular Go tests check that the HTML matches the current renderer.

## Earlier Elastic scan

The earlier Elastic 9.5.6 scan used the [read-only Elastic role](../credentials/elastic.md)
and included healthy, missing, stale, late and unused sources plus a missing field.

Start with the [terminal output](sample-scan.txt), then open the [HTML report](sample-report.html)
or [JSON evidence](sample-report.json). For example, the rule `Sysmon registry run-key modification`
selected `winlogbeat-sysmon-*`. The lab had no matching data stream or index. The JSON reason
`disconnected` describes that rule's input.

```sh
jq '.dead_detections[] | {name, reason, patterns, sources}' sample-report.json
```

These files record their original build. `make record-scan-lab` regenerates them against
the configured disposable Elastic stack. Keep real reports private and review
[how to share a redacted copy](../usage.md#share-reports-safely).
