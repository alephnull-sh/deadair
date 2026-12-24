# Elastic least-privilege credentials

deadair needs read access to three areas.

1. Elastic Security detection-rule metadata through Kibana.
2. Data-view metadata through Kibana when a rule uses a data view.
3. Elasticsearch index, alias, and data-stream resolution, plus source inventory, freshness, and
   field metadata for declared requirements and optional schema or feed checks.

It does not need document writes, rule writes, index management, cluster admin, or Kibana write
privileges.

Live integration tests cover Elastic 8.19.25 and 9.5.6. Each version is scanned with only this role.
The tests exercise native input resolution and require representative write attempts to return
`403`.

## Create the role

```jsonc
// PUT _security/role/deadair_monitor
{
  "cluster": ["monitor"],
  "indices": [
    {
      "names": ["*"],
      "privileges": ["monitor", "view_index_metadata", "read"]
    }
  ],
  "applications": [
    {
      "application": "kibana-.kibana",
      "privileges": ["feature_siem.read", "feature_siemV2.read", "feature_indexPatterns.read"],
      "resources": ["space:default"]
    }
  ]
}
```

| Privilege | Why deadair needs it |
|---|---|
| `cluster: monitor` | read data-stream and index stats |
| `indices: monitor` | read index and data-stream metadata |
| `view_index_metadata` | resolve index, alias, and data-stream selectors, read field capabilities, and verify producer fields against index mappings |
| `read` | run source and producer freshness aggregations, count indexed field values, and read a bounded sample of paired timestamps for lag checks |
| `feature_siem.read`, `feature_siemV2.read` | read detection rules through Kibana |
| `feature_indexPatterns.read` | read Data View Management objects referenced by detection rules |

Narrow `indices.names` from `"*"` when telemetry follows known patterns such as `logs-*`,
`winlogbeat-*`, or `audit-*`. deadair can report only on sources visible to its role.

If an enabled rule expects `winlogbeat-*` and the role can read only `logs-*`, existing Winlogbeat
indices may appear absent. `deadair check` verifies representative API calls. After tightening the
role, verify a known-good rule and source in the first JSON report before triaging no-match
findings. For a producer on a data stream, verify metadata and search access across all backing
indices, including after rollover.

For a non-default Kibana space, change the role resource and use `--kibana-space` for preflight
and scans.

```jsonc
"resources": ["space:soc"]
```

```sh
deadair check --kibana-space soc
deadair scan --kibana-space soc
```

## Create an API key

```jsonc
// POST _security/api_key
{
  "name": "deadair",
  "role_descriptors": {
    "deadair_monitor": {
      /* role body from above */
    }
  }
}
```

Use the response's `encoded` value. Put the role body in `role_descriptors` to scope the API key.

Set these values for an interactive scan.

```sh
export DEADAIR_BACKEND=elastic
export DEADAIR_ES_URL=https://es.example.internal:9200
export DEADAIR_KIBANA_URL=https://kibana.example.internal:5601
export DEADAIR_API_KEY='<encoded>'

deadair check
deadair scan
```

For a long-running service, have your secret store write the encoded value to
`/etc/deadair/api-key` with mode `0600` and access for the service user. `serve` rereads the file
each cycle.

```sh
deadair serve \
  --backend elastic \
  --es-url https://es.example.internal:9200 \
  --kibana-url https://kibana.example.internal:5601 \
  --api-key-file /etc/deadair/api-key
```

## Calls deadair makes

- `GET /` for backend version discovery
- `GET /api/detection_engine/rules/_find`
- `GET /api/data_views/data_view/<id>` for data-view-backed rules
- `GET /_resolve/index/<expression>?ignore_unavailable=true`
- `GET /_data_stream/_stats`
- `GET /_cat/indices`
- `POST /<source>/_search` with a size-zero aggregation for freshness. A rule with an `event.ingested`
  override gets that clock and a separate `@timestamp` fallback bucket when fallback is enabled.
- `POST /<source>/_search` for up to 500 recent events, limited to paired `event.ingested` and
  `@timestamp` fields, when an enabled event-time rule can be affected by lag.
- `POST /<source>/_field_caps` for targeted declared-field checks. With `--schema`, deadair also reads
  a full `fields=*` snapshot with `GET`.
- For declared feeds, `GET /_resolve/index/<source>`, `GET /<source>/_field_caps`, and
  `GET /<source>/_mapping` with selected mapping properties, followed by aggregate searches.
  deadair resolves a data stream again after its searches to check for membership changes.

Feed freshness uses `@timestamp` on one literal open index or data stream. The optional field
check counts documents with an indexed value. Both require supported physical mappings across
the source. A missing mapping, denied read, or detected rollover during measurement leaves the
affected evidence unassessed. [Feed evidence and bounds](../architecture.md#expected-feeds).

For a rejected rule inventory request, verify the Kibana application privileges and space. If
the rule is readable and its data view is unavailable, check `feature_indexPatterns.read` in
that space. For a rejected Elasticsearch query or missing index, check the index names in the role
and any scope on the API key.

If an audit shows deadair requesting a write API or broader privileges than this document, treat
that as a bug.
