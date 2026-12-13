# OmnisStreamD Runbook (oncall)

## Quick triage

1) **Is the daemon up?**

- `GET /healthz`
- `GET /metrics`

2) **Is the node rejecting writes?**

- Check `omnisstream_quota_reject_total` and `omnisstream_parts_bytes_current` vs `omnisstream_parts_hard_limit_bytes`.

3) **Is there corruption?**

- Check `omnisstream_part_verify_fail_total`.
- Check scrub counters: `omnisstream_scrub_verified_parts_total{result="corrupt"}` and `omnisstream_scrub_heal_total{result="failure"}`.

4) **Is replication lagging?**

- `omnisstream_replication_queue_depth{peer="..."}`
- `omnisstream_replication_lag_seconds` histogram (p95)

## Admin operations (bearer token required)

### Run GC

- `POST /v1/admin/gc/run`
- `GET /v1/admin/gc/status`

GC uses a trash-first sweep (`parts/_trash/…`) and is designed to be crash-safe and idempotent.

### Expire inactive uploads

- `POST /v1/admin/uploads/expire`

Expires uploads that have not had activity within `uploads_ttl_seconds` and cleans up temp files under `parts/_tmp`.

### Rebuild catalog

- `POST /v1/admin/catalog/rebuild`
- `GET /v1/admin/catalog/status`

Check manifests, part digests, client receipts and on-disk `latest`
pointers after an interruption. Earlier releases could acknowledge a
local completion while the index write failed. The latest endpoint
returns HTTP 409 if SQLite and the published pointer disagree. The
object list also returns HTTP 409 if a row in the requested page
disagrees with disk. An index with a missing row may omit a newly
published object until reconciled. Inventory the files directly and
read verified versions by explicit ID while investigating.

Stop writes and preserve a consistent offline snapshot, including sessions,
SQLite and its WAL files. Test rebuild on a separate working copy. The
rebuild reindexes manifests and recreates version durability labels as
`local`. Preserve peer acknowledgements and reconcile quorum separately.
Rebuilding cannot restore missing bytes or prove which version was published.
Check every retained version and compare the resulting object list and
latest responses with verified pointers before returning to service.

### Run scrubber

- `POST /v1/admin/scrub/run`
- `GET /v1/admin/scrub/status`
- `GET /v1/admin/parts/{digest}/health`

Scrub verifies stored parts and can heal from trusted peers when configured.

### Storage geometry

- `GET /v1/admin/storage/geometry`

Returns detected geometry for `parts_root` and `manifests_root` and the daemon’s chosen alignment contract (used for aligned IO and direct IO).

## What to page on

Start with the alert rules in `ops/prometheus/omnisstreamd-alerts.yml` and tune thresholds to your environment:

- sustained 5xx/other responses
- quota rejects
- verify failures / corruption
- replication backlog/lag
- GC failures
- scrub corruption / heal failures

## Logs

`omnisstreamd` logs via `tracing_subscriber`. Increase verbosity with:

```bash
RUST_LOG=info,omnisstream_service=debug,omnisstreamd=debug omnisstreamd serve ...
```

