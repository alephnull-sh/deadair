<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img alt="deadair" src="docs/assets/banner-light.svg" width="640">
  </picture>
</p>

<p align="center">
  <strong>Which detection rules lost their logs?</strong><br>
  A read-only CLI for Microsoft Sentinel, Elastic Security and OpenSearch Security Analytics.
</p>

<p align="center">
  <a href="https://github.com/alephnull-sh/deadair/releases/latest"><strong>Download deadair</strong></a> ·
  <a href="https://alephnull-sh.github.io/deadair/examples/sentinel/report.html#producers-heading">Open a sample report</a> ·
  <a href="#connect-a-siem">Connect a SIEM</a>
</p>

<p align="center">
  <a href="https://github.com/alephnull-sh/deadair/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/alephnull-sh/deadair?style=flat&amp;color=286da8"></a>
  <a href="https://github.com/alephnull-sh/deadair/actions/workflows/ci.yml"><img alt="Build and test status" src="https://github.com/alephnull-sh/deadair/actions/workflows/ci.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="https://alephnull-sh.github.io/deadair/">Technical write-up</a><br>
  Featured in <a href="https://www.detectionengineering.net/i/208193682/detection-engineering-gem">Detection Engineering Weekly</a>,
  <a href="https://tldrsec.com/p/tldr-sec-341">tl;dr sec #341</a>, and
  <a href="https://ctoatncsc.substack.com/p/cto-at-ncsc-summary-week-ending-july-70e#%C2%A7deadair">CTO at NCSC</a>
</p>

<a name="why-deadair"></a>
In the sample scan below, 235 of 500 enabled rules had no recent data to search.
`deadair inspect` traced 200 of them to the same Sysmon stream. Its newest event
was over two hours old.

[![500 enabled rules, 40 sources. The first row points to the stale Sysmon stream behind 200 failures.](docs/assets/scale-scan.png)](docs/examples/README.md#one-source-behind-200-failures)

[Watch the 17-second scan](docs/assets/scale-scan.mp4) ·
[Reproduce this view](#replay-the-500-rule-scan) ·
[Inspect the affected rules](docs/investigate.md#start-with-the-input-that-affects-the-most-rules)

## Quick start

[Download a binary](https://github.com/alephnull-sh/deadair/releases) for macOS,
Linux or Windows. Rename it to `deadair` (`deadair.exe` on Windows) and put it on your
`PATH`. On macOS or Linux, run `chmod +x deadair` first.

Try a [saved Elastic report](https://alephnull-sh.github.io/deadair/examples/sample-report.json)
without SIEM credentials.

```sh
curl -fsSLO https://alephnull-sh.github.io/deadair/examples/sample-report.json
deadair inspect --rule "Sysmon registry run-key modification" sample-report.json
```

The rule searches `winlogbeat-sysmon-*`. Nothing in the lab matched that pattern.

<details>
<summary>Install with Go</summary>

Use Go 1.27.5 or later.

```sh
go install github.com/alephnull-sh/deadair/cmd/deadair@latest
```

</details>

<details>
<summary>Verify a downloaded binary</summary>

Use the [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) to check the
build provenance before running it. Substitute the filename and tag you downloaded.

```sh
gh attestation verify deadair_v1.0.0_linux-amd64 -R alephnull-sh/deadair \
  --signer-workflow alephnull-sh/deadair/.github/workflows/release.yml \
  --source-ref refs/tags/v1.0.0
```

</details>

### Replay the 500-rule scan

With deadair v0.10.0 or later, download the saved scan and see which source affects the most rules.

```sh
curl -fsSLO https://alephnull-sh.github.io/deadair/examples/scale/scan.json
deadair inspect scan.json
deadair inspect --source logs-windows.sysmon_operational-use1 scan.json
```

The terminal shows four rules. Add `-v` or pipe the source view to list all 200.

## How it works

`scan` checks the inputs of enabled rules. `inspect` traces a finding to a rule,
source or sender. `diff` shows what changed after a repair.

In our Sentinel lab, `CommonSecurityLog` had fresh events from Dublin. London was
sending hour-old records. Only London missed its [15-minute target](docs/usage.md#monitor-an-expected-feed).

[![The London feed failed its 15-minute limit. Dublin's missing SourceIP values triggered a warning.](docs/assets/sentinel-firewalls.png)](docs/examples/README.md#two-firewalls-share-a-table)

[Replay the repair](docs/examples/README.md) · [Watch the recording](docs/assets/sentinel-firewalls.mp4) · [See sample events](docs/examples/sentinel/events.json)

[Copy the Sentinel policy](docs/examples/sentinel/feed-policy.json) to watch one of your own
firewalls. Set the device name, time limit, owner and runbook URL. You can also
[draft a policy from the senders in your logs](docs/usage.md#draft-a-feed-policy).

## Findings

London recovered. Dublin's `SourceIP` went from empty in all 20 events to present
in 80 of 100. Three rules could still miss late events. The [walkthrough](docs/investigate.md)
explains why.

The [usage guide](docs/usage.md) covers missing sources, unsearchable fields, ingest
delay and gaps in the evidence. Test rule logic and alert delivery separately.

## Connect a SIEM

Each setup command prints the read-only permissions and connection steps.

| Backend | Setup | Permissions |
|---|---|---|
| Microsoft Sentinel | `deadair setup sentinel` | [Workspace and Logs access](docs/credentials/sentinel.md) |
| Elastic Security | `deadair setup elastic` | [Elasticsearch and Kibana](docs/credentials/elastic.md) |
| OpenSearch Security Analytics | `deadair setup opensearch` | [OpenSearch role](docs/credentials/opensearch.md) |

```sh
deadair check
deadair scan --json-out report.json --html-out report.html
deadair inspect report.json
```

Check a familiar rule against its expected source. For Sentinel, see
[cross-workspace setup](docs/usage.md#microsoft-sentinel).

## CI, fleets, and monitoring

- [Check detections in PRs and scheduled runs](docs/usage.md#run-a-candidate-check-in-github-actions) with the official [deadair GitHub Action](https://github.com/alephnull-sh/deadair-action) ([write-up](https://alephnull.sh/research/detection-pr-gating/)) or the CLI.
- [Scan several tenants](docs/mssp.md) and review findings by instance.
- [Use the Prometheus alerts and Grafana dashboard](contrib/).

## Tested backends

Elastic Security 8.19.25 and 9.5.6, OpenSearch Security Analytics 2.19.7 and 3.10.0,
and [Microsoft Sentinel in UK South](docs/validation.md#sentinel-live-conformance).

Earlier demos show [Elastic](https://alephnull-sh.github.io/deadair/#elastic-demo)
([screenshot](docs/assets/scan-lab.png)) and [Sentinel](https://alephnull-sh.github.io/deadair/#sentinel-demo)
([screenshot](docs/assets/sentinel-lab.png)).

## Security model

deadair runs locally, reads from your SIEM and sends no telemetry home. Reports
can reveal internal names and coverage gaps. [Redact and review](docs/usage.md#share-reports-safely)
before sharing.

## Documentation

[Saved examples](docs/examples/README.md) · [CLI guide](docs/usage.md) ·
[Rollout](docs/best-practices.md) · [Validation](docs/validation.md) ·
[Architecture](docs/architecture.md) · [Detections that run but can't see](https://alephnull-sh.github.io/deadair/)

## Contributing

If deadair disagrees with your SIEM, [show us what you found](https://github.com/alephnull-sh/deadair/issues/new?template=dogfood_report.md).
See [CONTRIBUTING.md](CONTRIBUTING.md) for what to include.

## License

[Apache-2.0](LICENSE).
