---
layout: default
cover: true
title: Detections that run but can't see
author: Nikhil Satyakrishna
description: The firewall logs arrived two minutes ago. The events were an hour old. Which clock did the rule use?
date: 2026-07-16
updated: 2026-12-24
hero_image: /assets/coverage-hero.png
---

At 11:12 UTC, the newest event in `CommonSecurityLog` was four minutes old.
It came from Dublin. London's most recent record had arrived
less than two minutes earlier, but the event itself was an hour old. A scheduled rule
looked back 30 minutes for traffic denied by the London firewall. By the time that
record reached Sentinel, it was already outside the window.

Dublin's rule grouped denied connections by source and destination IP. All 20 recent
Dublin events had an empty `SourceIP`. The query could count the denials, but it couldn't
tell us which machines made the connections.

<figure class="bordered" id="firewall-replay">
  <video controls playsinline preload="none" poster="{{ '/assets/sentinel-firewalls.png' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" aria-label="Inspecting two firewall feeds and comparing their recovery in Microsoft Sentinel">
    <source src="{{ '/assets/sentinel-firewalls.mp4' | relative_url }}" type="video/mp4">
    <a href="{{ '/assets/sentinel-firewalls.mp4' | relative_url }}">Watch the firewall replay</a>
  </video>
  <figcaption>Two saved scans from the same UK South workspace. Watch the event age, arrival age and the three rules still at risk after the repair.</figcaption>
</figure>

We sent simulated PAN-OS traffic denials to a real Sentinel workspace through the Logs
Ingestion API. We started with normalized records, downstream of the CEF parser.
You can [read two sample records](examples/sentinel/events.json) and
[replay the investigation](examples/README.md#two-firewalls-share-a-table) offline.

The rule schedule matters here. Every five minutes the rule searches the previous 30.
That gives the next run 25 minutes of overlap. Once fresh London events arrived, the
feed passed its 15-minute check. The timing warning stayed open. The sample still
included the delayed batch, with a 95th-percentile delay of just under an hour.

## When 200 rules share one stream

If one collector stops, how many detections go with it? We gave deadair 500 enabled
Elastic rules and 40 sources to find out.

<figure class="bordered" id="scale-demo">
  <video controls playsinline preload="none" poster="{{ '/assets/scale-scan.png' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" aria-label="An Elastic scan groups 235 failures by input, then opens the Sysmon stream behind 200 of them">
    <source src="{{ '/assets/scale-scan.mp4' | relative_url }}" type="video/mp4">
    <a href="{{ '/assets/scale-scan.mp4' | relative_url }}">Watch the 500-rule scan</a>
  </video>
  <figcaption>deadair ran against simulated Elasticsearch and Kibana APIs. The first screen ranks inputs by the number of rules that lost them. The second shows which rules read the top input.</figcaption>
</figure>

Of the 235 rules that couldn't fire, 200 needed one Sysmon stream. Its newest event
was over two hours old. The longest measured delay among the previous 24 events was
11 seconds. Check delivery from the Windows machines to the collector first.

The other 35 rules need a different investigation. Four point to patterns that match
nothing. The remaining 31 depend on four other stale or empty sources.
[Try the same scan](examples/README.md#one-source-behind-200-failures) with deadair v0.10.0 or later.

## Resolving sources and affected rules

Suppose you move Windows logging from Beats to Elastic Agent. Events now land in
`logs-windows.sysmon_operational-default`. Your rule still looks for `winlogbeat-*`.
At first the old indices exist but have no fresh events. Once they age out, the
same rule has no matching source.

In Elastic and OpenSearch, deadair asks the backend to resolve names, aliases and
patterns. In Sentinel it follows the tables named in KQL and checks the catalog
and the Logs API. It can follow a saved function, watchlist or remote workspace
when the inputs are fixed. It leaves runtime choices unassessed.

Two details matter before you open a ticket.

- **What can the scan account see?** A permissions error leaves a gap in the evidence.
  Some roles can also hide entire indices. Check that a familiar rule resolves to the
  sources you expect.
- **Should this source exist?** A rule pack may expect NetFlow on a network where you
  never collected it. The same finding after a migration could mean you need to
  change the rule's index pattern.

<figure class="bordered" id="elastic-demo">
  <video controls playsinline preload="none" poster="{{ '/assets/scan-lab.png' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" aria-label="Investigating missing fields and delayed events in an Elastic lab">
    <source src="{{ '/assets/scan-lab.mp4' | relative_url }}" type="video/mp4">
    <a href="{{ '/assets/scan-lab.gif' | relative_url }}">Watch the Elastic recording</a>
  </video>
  <figcaption>Earlier live scan on Elastic 9.5.6. One rule lacks a field it expects. A separate source is sending events late.</figcaption>
</figure>

<span id="when-a-field-quietly-disappears"></span>

## When a live source still cannot match

In the [Windows labs](https://github.com/alephnull-sh/deadair/blob/main/docs/examples/README.md),
we could open a Sysmon document and read the full command line. A search for that field
found only five of the host's 20 documents. The other 15 commands exceeded the lab's
`ignore_above: 128` setting. Both Elastic and OpenSearch kept the text in `_source`
and skipped indexing it.

Raising the limit helped new documents. We had to reindex the old ones to get back
to 20 searchable command lines. The OpenSearch lab used a seeded detector record.
[Compare the reports](examples/README.md#the-command-line-was-present-but-unsearchable).

That example needs two separate checks. On Elastic, a rule can list `required_fields`.
Those declarations are optional. deadair asks `field_caps` whether each field is
searchable on each index the rule reads. To see how often recent documents actually
have an indexed value, add a field check to the feed policy.

### One quiet firewall in a busy table

A [Sentinel discussion about silent firewalls](https://www.reddit.com/r/AzureSentinel/comments/1ergp0a/)
suggested checking `DeviceVendor` when several vendors share `CommonSecurityLog`.
Filtering by vendor helps when PAN-OS goes quiet and FortiGate keeps sending. In the
London and Dublin example, both firewalls report the same vendor. We needed `DeviceName`.

A rule that's looking for a rare event can legitimately go weeks without a match.
Set the reporting interval on a feed you expect to hear from regularly. For a supported
literal filter on one local Analytics table, deadair can show which rules require
that exact feed. It lists other readers of the table separately.
The [investigation guide](https://github.com/alephnull-sh/deadair/blob/main/docs/investigate.md)
shows how to set the interval and allow for maintenance.

<figure class="bordered" id="sentinel-demo">
  <video controls playsinline preload="none" poster="{{ '/assets/sentinel-lab.png' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" aria-label="A Sentinel firewall feed stops and recovers inside a busy shared table">
    <source src="{{ '/assets/sentinel-lab.mp4' | relative_url }}" type="video/mp4">
    <a href="{{ '/assets/sentinel-lab.gif' | relative_url }}">Watch the Sentinel recording</a>
  </video>
  <figcaption>An earlier Sentinel test used two vendors and a two-minute limit. We stopped the London PAN-OS feed while FortiGate kept sending. The next scan after delivery resumed confirmed recovery.</figcaption>
</figure>

A rule can also read an Analytics table that a summary job fills from a Basic or
Auxiliary table. In that case, follow the job. deadair reports the latest run it
can find in [LASummaryLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/lasummarylogs).
In the lab we compared the raw and summary counts for the same 20-minute bin.

## Ingest lag

Take a rule that runs every five minutes and searches the last six. An event happens at
10:04:30 and becomes searchable at 10:07:30. The 10:05 run is too early. The 10:10 run can
still find it. An event at 10:03:30 with the same delay
falls between runs.

Let `P` be the lookback, `I` the interval between runs and `L` the delay before an
event becomes searchable. Once the event arrives, there's a window of `P − L` in which
a run can catch it. Assume a fixed schedule, constant delay and events spread uniformly
across the interval.

<div class="keystat" markdown="0">
  <p class="formula">catch rate&nbsp; C(L) = clamp( (P − L) / I, 0, 1 )</p>
  <p class="note">In this model every event is visible to at least one run when <strong>L ≤ P − I</strong>. Beyond that margin, coverage falls linearly to zero at L = P.</p>
</div>

<details class="aside">
<summary>Where that fraction comes from</summary>
<p>A run at time <code>R</code> catches an event at <code>T</code> only if the run is inside the window (<code>T ∈ [R−P, R]</code>, equivalently <code>R ∈ [T, T+P]</code>) and after the event was ingested (<code>R ≥ T+L</code>). So a scheduled run, some multiple of <code>I</code>, has to fall in the interval <code>[T+L, T+P]</code>. That interval is <code>P − L</code> wide. Under a fixed cadence with events at all offsets relative to the schedule, the chance a run lands inside it is <code>(P − L) / I</code>, clamped to <code>[0, 1]</code>.</p>
</details>

<figure>
  <img class="theme-art-light" src="{{ '/assets/lag-curve-light.svg' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" alt="Catch rate versus ingest lag: flat at 100% up to the reliable margin, then a straight linear decline to zero at the lookback, then flat at zero">
  <img class="theme-art-dark" src="{{ '/assets/lag-curve.svg' | relative_url }}?v={{ site.github.build_revision | default: 'local' }}" alt="Catch rate versus ingest lag: flat at 100% up to the reliable margin, then a straight linear decline to zero at the lookback, then flat at zero">
  <figcaption>A six-minute lookback on a five-minute schedule leaves one minute of overlap. The line shows the model. The open points show the simulation.</figcaption>
</figure>

With three minutes of delay, the rule sees about **60% of events** in this
[simulation](https://github.com/alephnull-sh/deadair/blob/main/docs/assets/lagsim.py).
A p95 delay from a live source can't tell you how many events a rule missed. For that,
you need the actual event timestamps, arrival times and runs.

On Elastic, deadair checks the rule's timestamp field, `from` and interval against
paired `@timestamp` and `event.ingested` values. On Sentinel Scheduled rules it uses
`queryPeriod` and `queryFrequency` with `TimeGenerated` and `ingestion_time()`.
Sentinel NRT rules use the arrival clock. The same table can serve both kinds of rule.

## The check I got wrong

I originally compared a rule's lookback with index retention. If a rule looked back
90 days and ILM kept 30, the check reported two thirds of the window as empty.

It fired on nearly every rule. For a scheduled rule looking for new events, the
question was whether the data survived long enough for the next run to read it.
An event caught last month didn't have to be there today. I removed the check.

Some rules really do need the history. Elastic New Terms rules use `history_window_start`
to establish a baseline. A useful retention check would need to understand that rule type.

<span id="existing-elastic-coverage"></span>

## What native health already covers

Elastic's [SIEM Readiness](https://www.elastic.co/docs/solutions/security/get-started/siem-readiness)
shows missing integrations and log categories.
[Data Quality](https://www.elastic.co/docs/solutions/security/dashboards/data-quality-dashboard)
checks ECS mappings. [Rule monitoring](https://www.elastic.co/docs/solutions/security/detect-and-alert/monitor-rule-executions)
shows execution problems and gaps. If lag is the issue, check the rule's
[timestamp override and extra lookback](https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings).

In OpenSearch, the [detector configuration](https://docs.opensearch.org/latest/security-analytics/sec-analytics-config/detectors-config/)
ties a data source to a log type, field mappings and a schedule. deadair reports the
detectors that read each index. It doesn't infer a list of required fields for every
rule inside a detector.

Sentinel's [`SentinelHealth`](https://learn.microsoft.com/en-us/azure/sentinel/monitor-analytics-rule-integrity)
records Scheduled and NRT rule runs. One useful distinction is who ran the query.
A scanner may still have access to a remote workspace after the rule creator loses it.
For installed rules, deadair looks for a recent successful run where it can.
The live test covered two workspaces in one subscription. We tested the execution
evidence separately with fixtures.

## Implementation and limits

deadair reads rule definitions, metadata, counts and bounded timestamp samples.
In the Sentinel lab, the scan account could list rules and tables. It couldn't delete
them or retrieve shared keys.

A scan can tell you that the logs a rule needs are available. You still need a separate
test to show that the rule matches and that an alert reaches the right person.

[Run your first scan](usage.md) · [See what we tested](validation.md) ·
[Get deadair on GitHub](https://github.com/alephnull-sh/deadair)
