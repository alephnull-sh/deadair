# Architecture

deadair is a read-only client. It installs nothing in the SIEM and does not create SIEM objects or
write events.

- [How evidence becomes a rule verdict](#rule-verdicts) and [which clocks it uses](#freshness-clocks).
- [API reads and measurement bounds](#api-usage) and [local state](#state).
- [Tested backends](#backend-test-matrix) and [security properties](#security-properties).

A scan collects these inputs.

1. detection rule metadata
2. source inventory and freshness
3. backend-native input resolution evidence
4. optional source schema and history data
5. rule prerequisites and optional lineage and provenance metadata
6. policy-defined feed measurements for installed scans

It builds the dependency graph from native input resolution.

```text
enabled rule -> declared input -> native resolver -> index, data stream, or table -> health evidence
```

Backends can also attach informational evidence to the graph.

```text
enabled rule -> non-telemetry dependency -> bounded dependency evidence
enabled rule -> exact native template or package provenance
raw table -> summary rule -> Analytics output table -> enabled rule
```

The graph identifies enabled detections that read a failing source and shows the condition of their
other inputs. Where inventory and resolution evidence is complete, it also identifies stored
telemetry with no enabled consumers.

## Data model

deadair normalizes every backend into a small set of objects.

| Object | Meaning |
|---|---|
| rule | SIEM detection metadata: id, name, enabled state, query type, index patterns, lookback, interval, required fields |
| source | credential-visible index, data stream, or table with the count, freshness, ingest-lag, and schema evidence that the backend can authoritatively provide |
| input resolution | evidence that a declared selector resolved, resolved empty, or could not be safely assessed |
| edge | rule-to-source relationship created only from a successful backend-native resolution |
| dependency evidence | status of a backend prerequisite such as a literal Sentinel watchlist or native ASIM call. Source-health edges require concrete monitorable tables. |
| provenance evidence | informational exact-ID relationship between a rule and a native template or content package |
| lineage evidence | informational structural relationship between a source, transform, and output table |
| producer expectation | operator-defined feed identity in one named source, reporting interval, clock, and optional field check and owner information |
| source investigation | source observations beside its enabled consumers, with producer-specific dependencies kept separate |
| report | versioned rule findings, source findings, resolution evidence, capabilities, and summary counts |
| fleet report | per-instance reports plus cross-tenant rollups and instance errors |

An explicit permission or API failure makes input resolution `unavailable`. Scope the reader to
every intended source, including producer sources and their backing indices where applicable.
Check a known-good rule and source after narrowing access because preflight checks a sample.

Reports declare `schema_version`, metadata identifying the deadair version, backend capabilities,
and observed resolution methods. JSON Schemas describe the additive
[single-instance](schemas/report-v1.schema.json) and [fleet](schemas/fleet-report-v1.schema.json)
contracts.

## Rule verdicts

| JSON code or status | Human wording | Evidence retained in the report |
|---|---|---|
| `consumes_source` | reads this source | a source consumer with no dead, impaired, or unassessed rule verdict. Its freshness can still be unknown. |
| `disconnected` | no matching source | the native resolver understood the input and positively returned an empty result |
| `starved` | all matching sources stale or empty | degraded source names are retained with source age, document count, and status |
| `source-plan-incompatible` | source configuration is incompatible with the rule | affected source names and native resolution evidence are retained |
| `missing-fields` | missing fields | declared missing fields and matched sources are retained when schema was fetched |
| `lag-blind-window` | lag blind window | affected sources, measured lag, rule lookback, and interval are retained |
| `unsupported` | not assessed | the rule input or query type is outside the resolver's coverage |
| `unavailable` | not assessed | permissions, transport, or a backend API prevented resolution |
| `remote` | remote dependency | the input belongs to another deployment and could not be assessed. A verified mapped Sentinel workspace table can resolve normally. |
| `ambiguous` | not assessed | the input declarations or native evidence leave the intended source uncertain |
| `incompatible` | assessed | the input names a known source whose configuration cannot be used by the rule type |

The saved report retains the rule selectors and matched sources under `input_resolutions` and the
affected sources and consumer statuses under `source_impacts`. Inspect the JSON for the field or
timing evidence behind an impaired finding.

Impaired findings require positive field, lag, or source evidence. Unknown freshness leaves source
health unverified. A disconnected verdict requires `empty` resolution evidence. For an otherwise
assessed rule, all-incompatible inputs yield a dead finding. When usable inputs remain, an
incompatible input can yield an impaired finding.
Unused-telemetry findings are also withheld when an enabled local input is unsupported,
unavailable, or ambiguous, because zero consumers cannot be proved from incomplete coverage.

## Source health

| Status | Meaning |
|---|---|
| `ok` | source has data inside the stale threshold |
| `stale` | the latest event is past the threshold, or a bounded query found no events across at least the threshold window |
| `empty` | source inventory shows zero documents |
| `unknown` | freshness could not be measured |
| `maintenance` | source is currently inside a declared downtime window |

Volume baselines are stateful. They compare a source against its own weekday/hour history after
warmup, minimum samples, and consecutive low scans. This keeps low-volume alerts quiet until there
is enough local history to make the comparison meaningful.

### Freshness clocks

| Backend | Rule input freshness | Expected feed freshness |
|---|---|---|
| Elastic Security | `@timestamp` by default. `event.ingested` overrides can use per-document `@timestamp` fallback when enabled. Other overrides are unassessed. | `@timestamp` on one literal local index or stream |
| OpenSearch Security Analytics | `@timestamp` | `@timestamp` on one literal local index or stream |
| Microsoft Sentinel | `TimeGenerated` for Scheduled rules and `ingestion_time()` for NRT rules | Either clock on one local Analytics table, with an optional comparison on the other |

A source can have separate observations for rules that use different clocks. One observation
cannot substitute for a missing clock. A recent arrival beside an old event timestamp can help
diagnose a backlog, replay, or clock problem. Ingest lag requires timestamp pairs from the same
events.

### Expected feeds

[`suggest`](usage.md#draft-a-feed-policy) runs separately from a scan. It requests one
day of event-time activity for one identity field. The backend returns occupied five-minute
intervals for up to 20 values and one extra value to flag truncation. deadair validates
the draft with the same policy and selector checks as `scan`. Sampling writes no scan
state and establishes no rule dependency.

Installed scans measure each declared identity separately from source-wide health. The primary
clock drives `producer-stale` findings and recovery. Freshness queries look back 24 hours, so an
empty observation describes that window. Add `producer-stale` to the policy's gate classes to
fail a scan on an assessed stale or empty feed outside maintenance. An unreadable feed stays
unassessed. Field coverage and clock comparisons are advisory.

Sentinel can confirm an enabled rule as a feed consumer when a supported predicate requires every
identity equality. Elastic and OpenSearch report source consumers without claiming a dependency
on the specific feed. A field check measures one exact field over the producer's `max_stale`
window on its primary clock. Sentinel counts nonempty string representations. Elastic and
OpenSearch count documents with indexed values. An insufficient sample or an unsupported or
unreadable field leaves the field check inconclusive.

## API usage

Scans are built around cheap metadata calls first. Per-source queries are bounded.

| Need | Elastic API | Cost |
|---|---|---|
| rule inventory | Kibana `GET /api/detection_engine/rules/_find` | paginated metadata read |
| rule input resolution | Elasticsearch `GET /_resolve/index/<expression>` | read-only metadata call per distinct rule expression |
| data stream stats | `GET /_data_stream/_stats` | one call |
| index inventory | `GET /_cat/indices` | one call |
| event-time freshness fallback | size-0 `max(@timestamp)` aggregation | per undated source, limited to resolved inputs in candidate scans |
| ingestion-time rule freshness | size-0 `event.ingested` maximum with a separate fallback bucket when needed | one search per source used by rules with a supported ingestion-time override |
| declared-field check | targeted `POST /<index>/_field_caps?include_unmapped=true` | sources used by rules that declare required fields, bounded concurrency |
| schema snapshots | `GET /<index>/_field_caps` | opt-in, per source, bounded concurrency |
| ingest lag | paired `event.ingested` and `@timestamp` values from up to 500 recent events | only sources used by an applicable event-time rule, bounded concurrency |

OpenSearch reads the Security Analytics detector search API for rule metadata. Its event-time
fallback search uses a one-hit collector and returns only completion and aggregate metadata.
Candidate scans on both search backends resolve inputs against the full catalog before scheduling
source freshness searches.

For each declared feed on Elastic or OpenSearch, deadair resolves the literal index or stream and
checks field capabilities and physical mappings before searching. Each freshness and optional
field-presence measurement uses two field metadata reads and one aggregate search when all
prerequisites pass. deadair rechecks stream membership before accepting the results. A change leaves the
affected evidence unassessed. Each policy reserves up to 20 producer measurements per scan across
primary freshness, field presence, and Sentinel clock comparisons. Metadata reads are additional.

Sentinel uses ARM metadata and bounded Logs queries.

| Need | Sentinel API | Boundary |
|---|---|---|
| rule and local source inventory | Sentinel alert-rule GETs and Log Analytics workspace and table GETs | core read path |
| function, watchlist, ASIM, and table proof | Logs metadata plus zero-row queries with permission and data-source evidence, plus Sentinel watchlist GETs when referenced | bounded per dependency. `PartialError` leaves the dependency unassessed. |
| filtered source activity | bounded Logs query over one parser-proved local Analytics table and closed literal predicate | advisory rule evidence. It has its own query allowance. |
| remote Sentinel onboarding | exact GA `onboardingStates/default` resource | a verified match is required before table or Logs calls. Missing, denied, malformed, or mismatched evidence is unavailable. |
| configured literal `workspace()` table | remote workspace/table GETs and workspace-scoped Logs evidence | textual aliases require catalog and original-literal Logs proof. Verified GUID and canonical ARM-ID mappings skip the alias check. |
| cross-workspace limits | verified workspace IDs and ARM locations | deadair counts the home workspace and marks more than 20 workspaces or at least 20 regions incompatible. Missing location evidence is unavailable. Microsoft's lower performance warnings remain guidance. |
| summary lineage | Log Analytics `summaryLogs` and table GETs for outputs consumed by enabled detections | ARM metadata supplies the structure. Azure Monitor reports `binDelay` in minutes. |
| expected producers | bounded Logs query for each configured local Analytics-table identity and clock, plus an optional count query for one field | draws from the shared Logs budget |
| summary-rule runtime | bounded seven-day `LASummaryLogs` latest-completed-run query for relevant active, successfully provisioned summary rules, capped at 50 rules per scan | runs must match the current ARM definition. Failed or overdue runs produce findings that an explicit policy can gate. |
| native template and Content Hub provenance | exact-ID Sentinel template/package GETs | informational, based on ID and version metadata |

Summary-lineage, summary-runtime, and provenance rights are optional scan enrichment. Permission
or list failures mark that evidence unavailable. `check` can pass while these rights are absent.

For same-subscription Sentinel mappings, positive source evidence can resolve the dependency. For
cross-subscription analytics rules, Microsoft uses the creator's credentials rather than an
independent access token. Scanner-positive evidence therefore does not prove execution. Only an
exact successful `SentinelHealth` record for an eligible installed rule can corroborate its
execution identity. The record must follow the latest rule change and still be current for the
rule's cadence plus scheduling delay. Candidate, absent, old, mismatched, or non-successful evidence
remains unassessed. deadair leaves tenant boundaries unidentified. The execution-identity path,
Azure Lighthouse, and other cross-tenant topologies await live validation.

A failed source-level read leaves its evidence unknown. Candidate scans return exit `2` when
required input checks are incomplete.

## Commands

| Command | Role |
|---|---|
| `setup` | print least-privilege credential setup for a backend |
| `check` | verify connectivity, required privileges, and optional capabilities |
| `scan` | produce a terminal, JSON, HTML, or SARIF report |
| `suggest` | preview feed identities and limits or save a new policy draft |
| `inspect` | read source, producer, or rule evidence from a saved JSON report without contacting the SIEM |
| `scan --rule` | evaluate candidate rule files or directories without installing them |
| `diff` | compare two reports and fail on regressions |
| `serve` | run periodic scans, expose cached Prometheus metrics, and optionally persist the latest report |
| `tune` | suggest baseline settings from accumulated state |

For `scan`, exit `0` means the gate passed, `1` means findings matched the gate, and `2` means a
scan error, an incomplete fleet scan, or incomplete required candidate evidence. A passing installed
scan can still contain warnings and unassessed inputs. `diff` exits `1` for regressions and `2` if
the reports cannot be compared.

## State

State is a local JSON file written `0600` on POSIX systems. It stores baseline, schema, and
finding history.

- source volume buckets by weekday and hour
- last successful schema snapshot per source
- finding lifecycle, including unresolved findings awaiting enough evidence to confirm recovery
- timestamps used for pruning old inactive sources

State stays local. deadair does not create indices, tables, or hidden objects in the SIEM.

## Fleet model

A fleet is a list of SIEM instances. An instance is usually a tenant, customer, environment, or
deployment.

The fleet changes how scans run and how results are stored.

- instances scan sequentially by default, or in parallel with `--fleet-concurrency` while preserving fleet-file order
- tenant metrics carry an `instance` label
- multi-instance fleets use a separate state file per instance. Each instance can override `--policy`
  and `--downtime-file`
- failed instances are reported without hiding successful ones
- cross-tenant rollups key on rule name because rule IDs can differ by tenant
- `--redact` treats instance names as sensitive

## Backend test matrix

| Backend | Live validation |
|---|---|
| Elastic Security | trusted CI on 8.19.25 and 9.5.6 |
| OpenSearch Security Analytics | trusted CI on 2.19.7 and 3.10.0 |
| Microsoft Sentinel | recorded opt-in conformance in disposable UK South workspaces |

`check` labels other Elastic 8.x and 9.x and OpenSearch 2.x and 3.x versions best-effort. It rejects
unrecognized major versions. Feature coverage varies by backend and test path.
[Validation status](validation.md).

## Security properties

- The backend interface has no write methods.
- Disposable Elastic and OpenSearch integration tests provision the documented scoped read-only
  roles and assert representative writes are rejected. The Sentinel conformance lab uses its own
  workspace-scoped reader and separate write-denial probes.
- JSON, HTML and SARIF reports and state files atomically replace their destination with a `0600`
  file on POSIX systems. A draft policy contains literal identity values. `suggest --policy-out`
  creates it with the same permissions and never replaces an existing file.
- `--redact` replaces tenant, source, rule, pattern, field, producer, owner, dependency, lineage,
  provenance, workspace, watchlist, template, and package identifiers with HMAC-SHA256 pseudonyms.
  It removes producer runbook URLs. Reports omit producer match values and validated dependency
  probe expressions. A caller-held key file enables controlled cross-run correlation.
- The exporter binds `127.0.0.1` by default.
- deadair has no phone-home behavior and no usage telemetry.

## Requirements

The client is a static binary for macOS, Linux, and Windows on amd64 and arm64. It needs network
access to the SIEM HTTP(S) APIs and, for Sentinel, connectivity for the configured Azure identity.

On Windows, POSIX file modes do not apply. Protect report and state directories with ACLs.

## Non-goals

The scope excludes these capabilities.

- rule authoring
- rule tuning advice
- event replay or inline event evaluation
- ingest pipeline management
- built-in dashboards or alert delivery
- a UI
