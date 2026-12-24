# Microsoft Sentinel read-only credentials

The core Sentinel scan needs read access to three areas.

1. Microsoft Sentinel analytics-rule metadata.
2. Log Analytics workspace and table metadata.
3. The local tables used by enabled rules, for bounded permission, freshness, and ingest-lag
   queries.

Some rules and optional report sections require additional reads.

- Sentinel watchlist metadata and a bounded `_GetWatchlist()` query when a rule names a literal
  watchlist alias.
- ARM metadata, Sentinel onboarding state, and Logs access on each referenced and explicitly mapped
  `workspace()` target.
- Logs access to each local Analytics table named in a producer policy, including tables that
  enabled rules do not use.
- Log Analytics summary-rule metadata when an enabled detection consumes a summary destination.
- `SentinelHealth` and `LASummaryLogs` table reads for execution-identity and summary runtime
  evidence.
- Alert-rule-template and Content Hub metadata for exact-ID provenance.

A candidate scan uses read-only table and dependency evidence. Producer measurements, summary
lineage, summary runtime, and provenance are part of installed scans.

## What has been tested

The disposable UK South lab used a workspace-scoped custom role limited to the read and query
operations below. Rule deletion, table deletion, and shared-key retrieval all returned `403`. The
[validation record](../validation.md#sentinel-live-conformance) lists the exact live and contract
coverage.

## Assign the roles

For the simplest setup, use the two built-in reader roles.

- `Microsoft Sentinel Reader`
- `Log Analytics Reader`

Use workspace scope unless one identity needs to scan several workspaces in the same resource
group. The built-in roles cover more than the custom role used in the lab. These commands assign
them to a service principal at workspace scope.

```sh
sentinel_scope='/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-resource-name>'

az role assignment create \
  --assignee-object-id '<service-principal-object-id>' \
  --assignee-principal-type ServicePrincipal \
  --role "Microsoft Sentinel Reader" \
  --scope "$sentinel_scope"

az role assignment create \
  --assignee-object-id '<service-principal-object-id>' \
  --assignee-principal-type ServicePrincipal \
  --role "Log Analytics Reader" \
  --scope "$sentinel_scope"
```

The adapter uses these Azure read operations.

| Operation | Scope | Why deadair needs it |
|---|---|---|
| `Microsoft.SecurityInsights/alertRules/read` | core | read Scheduled and NRT analytics rules |
| `Microsoft.OperationalInsights/workspaces/read` | core and each mapped remote | discover and verify the Log Analytics workspace customer ID and normalized location |
| `Microsoft.OperationalInsights/workspaces/tables/read` | core and each mapped remote | read table catalogs, plans, provisioning state, and schema |
| `Microsoft.OperationalInsights/workspaces/query/read` | core and each queried remote | run Log Analytics queries |
| `Microsoft.OperationalInsights/workspaces/query/*/read` | home and each queried remote | read tables used by rules and local producer policies. A custom role can grant individual table actions. |
| `Microsoft.OperationalInsights/workspaces/query/Watchlist/read` | home workspace, rules with literal watchlists | narrow table action for the ordinary Watchlist table used by bounded watchlist proof |
| `Microsoft.OperationalInsights/workspaces/query/ConfidentialWatchlist/read` | home workspace, rules with literal watchlists | narrow table action for the ConfidentialWatchlist table used by bounded watchlist proof |
| `Microsoft.OperationalInsights/workspaces/query/SentinelHealth/read` | optional different-subscription execution evidence | read exact current rule-health records when Sentinel auditing and health monitoring is enabled |
| `Microsoft.OperationalInsights/workspaces/query/LASummaryLogs/read` | optional summary runtime evidence | read bounded latest-completed-run records when the summary-rule diagnostic setting is enabled |
| `Microsoft.SecurityInsights/onboardingStates/read` | each mapped remote | prove that Sentinel is deployed on the referenced workspace before table or Logs assessment |
| `Microsoft.SecurityInsights/Watchlists/read` | rules with literal watchlists | inventory watchlist aliases before a bounded Logs proof |
| `Microsoft.OperationalInsights/workspaces/summarylogs/read` | optional scan enrichment | read structural summary-rule definitions |
| `Microsoft.SecurityInsights/ContentTemplates/read` | optional scan enrichment | link an exact installed content template ID to its package ID |
| `Microsoft.SecurityInsights/ContentPackages/read` | optional scan enrichment | read installed Content Hub package versions |
| `Microsoft.SecurityInsights/ContentProductPackages/read` | optional scan enrichment | read currently available Content Hub package versions |

With table-scoped roles, grant query actions for each table used by rules or producer policies
and for the optional paths you need. Granular Log Analytics RBAC also supports the corresponding
`Microsoft.OperationalInsights/workspaces/tables/data/read` data action with table or row conditions.

deadair marks a denied table query as unavailable. Check `deadair check` for the failed read
path, then inspect a known-good enabled rule and its table in the first saved report. Review table
permissions and optional diagnostic settings where runtime evidence is unavailable.

Microsoft documents the current permission names under
[Microsoft Sentinel roles](https://learn.microsoft.com/en-us/azure/sentinel/roles) and
[Log Analytics workspace access](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access).
Azure does not publish a separate `alertRuleTemplates/read` operation, and its documentation for
the summary-rule action varies. In the recorded lab,
`Microsoft.SecurityInsights/alertRules/read` authorized the alert-rule-template GET. If you use a
custom role, confirm the optional summary, template, and package sections in the first report.
Missing optional rights leave those sections unavailable without blocking the core scan.

## Authenticate and scan

For a local interactive scan, sign in with Azure CLI and select `AzureCLICredential` in
`DefaultAzureCredential`.

```sh
az login --tenant '<tenant-id>'
az account set --subscription '<subscription-id>'

export AZURE_TOKEN_CREDENTIALS=AzureCLICredential
export DEADAIR_BACKEND=sentinel
export DEADAIR_AZURE_SUBSCRIPTION_ID='<subscription-id>'
export DEADAIR_AZURE_RESOURCE_GROUP='<resource-group>'
export DEADAIR_SENTINEL_WORKSPACE='<workspace-resource-name>'

deadair check
deadair scan --json-out report.json --html-out report.html
```

For CI or a service, use a workload identity, managed identity, or the standard
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and either `AZURE_CLIENT_SECRET` or
`AZURE_CLIENT_CERTIFICATE_PATH` variables understood by `DefaultAzureCredential`. Keep credentials
in the runner's secret store. Tenant, client, and subscription IDs are identifiers rather than
secrets. Keep them in protected environment variables so an untrusted change cannot redirect the
workflow to another Azure target.

The GitHub Action supports a caller-owned OIDC login. Configure an Entra federated credential for a
protected GitHub Environment or a tightly scoped branch, grant its identity only the read roles
above, and run [`azure/login`](https://github.com/Azure/login/) before the deadair step. Azure Login
exchanges GitHub's OIDC token and signs the runner into Azure CLI. deadair then reaches that session
through the `AzureCLICredential` member of
[`DefaultAzureCredential`](https://learn.microsoft.com/en-us/azure/developer/go/sdk/authentication/credential-chains).
Configure OIDC and Azure CLI authentication in the caller workflow. The Action reuses the caller's
environment-backed `DefaultAzureCredential` session and does not expose Azure credential or
federated-token file inputs. See the
[Sentinel gate example](../usage.md#gate-detection-changes) and Microsoft's
[OIDC setup guide](https://learn.microsoft.com/en-us/azure/developer/github/connect-from-azure-openid-connect).

Match the federated credential to the repository's actual OIDC subject. New GitHub.com repositories
created after July 15, 2026 include immutable owner and repository IDs, for example
`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/main`. Older repositories may still use the name-only
form. An environment-bound job uses an environment subject instead of a branch subject. Check
[GitHub's subject formats](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims)
when setting up the trust. If Azure reports `AADSTS700213`, compare the subject, issuer and audience
shown by Azure Login with the Entra federated credential. Correct any mismatch in the Entra trust.

`DEADAIR_SENTINEL_WORKSPACE` is the ARM resource name. deadair reads its Log Analytics customer ID
through ARM. If you set `DEADAIR_SENTINEL_WORKSPACE_ID`, it must match the customer ID from ARM.

For cross-workspace rules, pass `--sentinel-remotes FILE` or set `DEADAIR_SENTINEL_REMOTES` to the
JSON allowlist described in the [usage guide](../usage.md#microsoft-sentinel). The Azure identity
needs ARM read, table metadata, and Logs query access on every mapped workspace that an enabled
rule references.

Textual aliases require a remote table-catalog read and one bounded zero-row query using the
original literal. GUID and canonical ARM-ID mappings skip that alias check. Every referenced
workspace must return its exact `onboardingStates/default` resource before deadair reads tables or
runs a Logs query there.

Use separate runners when customers require different Azure identities. Sentinel runs
cross-subscription rules with the creator's credentials. To corroborate execution for an eligible
installed rule, grant access to its current `SentinelHealth` records.
The [usage guide](../usage.md#cross-workspace-rules) covers identity evidence, workspace and region
limits, and Azure Lighthouse.

## Calls deadair makes

- `GET` the Log Analytics workspace through Azure Resource Manager
- `GET` the workspace table catalog through Azure Resource Manager
- `GET` the Sentinel alert-rule collection using the stable API and the NRT preview API
- `POST /v1/workspaces/<workspace-id>/metadata` to read saved workspace-function definitions
- `POST /v1/workspaces/<workspace-id>/query` with `Prefer: include-permissions=true,include-dataSources=true`
- when an enabled rule needs them, `GET` the Sentinel watchlist collection and run bounded zero-row
  `_GetWatchlist()` or native ASIM queries
- for an eligible parser-proved predicate over one direct local Analytics table, run a bounded
  rule-specific freshness query. Reports omit the literal predicate and query text.
- for declared producers, query the latest timestamp on the primary clock and, when configured, on
  the other clock. An optional field-presence query counts matching rows and nonempty string
  representations for one schema-verified column within the primary clock's `max_stale` window.
- for referenced, configured remote workspaces, `GET` the workspace and table catalog and run
  bounded queries whose permission and data-source evidence must identify that workspace
- before those remote catalog/query calls, `GET` the GA 2025-09-01 Sentinel
  `onboardingStates/default` resource and require an exact matching ARM ID
- as optional scan enrichment, `GET` Log Analytics `summaryLogs` and Sentinel
  `alertRuleTemplates`, `contentTemplates`, `contentPackages`, and `contentProductPackages`
- as optional scan enrichment, query the latest completed runs from seven days of `LASummaryLogs` for the exact ARM
  names of relevant active summary rules, capped at 50 rules per scan
- for eligible installed rules that reference another subscription, query current `SentinelHealth`
  evidence and accept only an exact successful match to the rule identity

The rule input path probes table permissions with zero-row queries. The source evidence pass is
capped at 60 tables and the scan has a shared budget of 180 Logs queries. Rule-filtered activity
has a separate 20-query cap. A policy can reserve up to 20 producer measurements, counting one
per feed and one each for a configured comparison or field check. Those measurements
also draw from the shared Logs budget. Summary runtime is capped at 50 rules.
The [usage guide](../usage.md#microsoft-sentinel) explains the freshness clocks and evidence model.

Watchlist responses can contain content and creator metadata. deadair keeps only the identity and
status fields it needs and never serializes watchlist content, creator email, or dependency-probe
KQL.

The Sentinel adapter permits only Azure Resource Manager `GET` requests and Log Analytics metadata
and query `POST` requests. If an audit shows a control-plane write or a request for shared
workspace keys, treat that as a bug.

<span id="current-limits"></span>

## Coverage

deadair assesses enabled Scheduled and NRT rules with direct tables, joins, unions, `let` aliases,
saved functions with closed scalar arguments, literal watchlists, supported ASIM calls, and mapped
literal `workspace()` tables. Every ordinary join or union leg is required. A `union isfuzzy=true`
can retain partial coverage when one leg is absent.

It does not assess tabular function parameters, row-derived arguments, parameter-driven `table()`,
dynamic watchlist or workspace targets, external data, `app()`, `resource()`, ADX/cluster, or ARG.
Basic and Auxiliary tables are incompatible with Sentinel Scheduled and NRT analytics rules.

`SentinelHealth` and `LASummaryLogs` require their Azure monitoring settings and table permissions.
`SentinelHealth` corroborates rule execution. Failed or overdue summary runs produce
`summary-pipeline` findings. Add that class to your policy to gate on them. Required-field and
unused-telemetry findings remain unavailable on Sentinel. A producer field check uses a column
named in the policy and reports advisory counts. A missing or unreadable column leaves the check
unassessed. The CLI targets Azure public cloud endpoints.

See the [Sentinel usage guide](../usage.md#microsoft-sentinel) for report behavior and
[validation status](../validation.md#microsoft-sentinel) for the live and fixture-tested paths.

## Defender portal migration

Microsoft is retiring the Sentinel views in the Azure portal on March 31, 2027 in favor of the
Microsoft Defender portal (`security.microsoft.com`). Workspace-backed Scheduled and NRT rules
still live under `Microsoft.SecurityInsights/alertRules` and query Log Analytics, so deadair's
authentication, RBAC roles, and checks don't change when a workspace moves to the Defender portal.
Defender XDR custom detections managed through Microsoft Graph (`/security/rules/detectionRules`)
are separate from workspace `alertRules` and aren't read by this adapter.
