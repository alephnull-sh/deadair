# OpenSearch least-privilege credentials

deadair needs read access to two areas.

1. Security Analytics detector metadata.
2. OpenSearch index, alias, and data-stream resolution, plus source inventory, freshness, and
   optional field metadata and feed measurements.

It does not need detector writes, document writes, index management, or user/role management.

Live integration tests cover OpenSearch 2.19.7 and 3.10.0. Each version is scanned with only the
roles below. The tests exercise native input resolution and require representative write attempts
to be rejected.

## Roles

Use the built-in `security_analytics_read_access` role for Security Analytics metadata.

Add an index-monitor role for inventory, resolution, and search reads.

```jsonc
// PUT _plugins/_security/api/roles/deadair_index_monitor
{
  "cluster_permissions": [
    "cluster_monitor"
  ],
  "index_permissions": [
    {
      "index_patterns": ["*"],
      "allowed_actions": [
        "read",
        "indices_monitor"
      ]
    }
  ]
}
```

Assign both roles to the deadair user or backend role.

- `security_analytics_read_access`
- `deadair_index_monitor`

Narrow `index_patterns` from `"*"` when telemetry follows known patterns such as `logs-*`,
`winlogbeat-*`, or `audit-*`. deadair can report only on sources visible to its role.

If a detector expects `winlogbeat-*` and the role can read only `logs-*`, existing Winlogbeat
indices may appear absent. `deadair check` verifies representative API calls. After tightening the
role, verify a known-good detector and source in the first JSON report before triaging no-match
findings. With a scoped role, verify metadata and search access to every backing index of each
producer data stream, including after rollover.

## Basic auth

```sh
export DEADAIR_BACKEND=opensearch
export DEADAIR_OPENSEARCH_URL=https://opensearch.example.internal:9200
export DEADAIR_OPENSEARCH_USERNAME=deadair
export DEADAIR_OPENSEARCH_PASSWORD='<password>'

deadair check
deadair scan
```

For a long-running service, have your secret store write the password to
`/etc/deadair/opensearch-password` with mode `0600` and access for the service user. `serve`
rereads the file each cycle. Clear `DEADAIR_OPENSEARCH_PASSWORD` when using the file.

```sh
unset DEADAIR_OPENSEARCH_PASSWORD

deadair serve \
  --backend opensearch \
  --opensearch-url https://opensearch.example.internal:9200 \
  --opensearch-username deadair \
  --opensearch-password-file /etc/deadair/opensearch-password
```

## API key auth

API key auth is supported when your OpenSearch deployment accepts `Authorization: ApiKey`.
Clear any basic-auth variables before switching. For file-backed keys, use `--api-key-file`
with neither `DEADAIR_OPENSEARCH_API_KEY` nor `DEADAIR_API_KEY` set.

```sh
export DEADAIR_BACKEND=opensearch
export DEADAIR_OPENSEARCH_URL=https://opensearch.example.internal:9200
unset DEADAIR_OPENSEARCH_USERNAME DEADAIR_OPENSEARCH_PASSWORD
export DEADAIR_OPENSEARCH_API_KEY='<api key>'

deadair check
deadair scan
```

## Calls deadair makes

- `GET /` for backend version discovery
- `POST /_plugins/_security_analytics/detectors/_search`
- `GET /_resolve/index/<expression>?ignore_unavailable=true`
- `GET /_data_stream/_stats`
- `GET /_cat/indices?format=json&h=index,docs.count,store.size&bytes=b`
- `POST /<source>/_search` for source event-time freshness. The fallback uses a one-hit collector
  and returns only completion metadata and the maximum timestamp.
- `GET /<source>/_field_caps` when `--schema` is enabled.
- For declared feeds, `GET /_resolve/index/<source>`, `GET /<source>/_field_caps`, and
  `GET /<source>/_mapping/field/<fields>`, followed by size-zero aggregate searches.
  deadair resolves a data stream again after its searches to check for membership changes.

The `read` actions cover the targeted field-mapping and search calls for producer checks. A feed
uses `@timestamp` and exact indexed identity values on one literal open index or data stream. An
optional field check counts documents with indexed values. Mapping proof must cover every backing
index. Field aliases and derived fields leave the affected check unassessed. The report lists
source consumers at the detector level. [Feed evidence and bounds](../architecture.md#expected-feeds).

For a rejected detector inventory request, verify the Security Analytics role mapping. If
inventory is readable and search or mapping reads fail, check the index-monitor role and whether
its index patterns include the expected source and backing indices.

If an audit shows deadair requesting detector writes, document writes, index creation/deletion, or
user and role management APIs, treat that as a bug.
