# OmnisStream Service (`omnisstreamd`)

HTTP service for serving and ingesting OmnisStream objects.

## Build

```bash
nix build
```

## Run

```bash
./result/bin/omnisstreamd serve \
  --bind 127.0.0.1:8080 \
  --manifests-root /data/repo \
  --parts-root /data/repo/parts
```

Endpoints:

- `GET /v1/objects/{object_id}/versions/{version}/manifest`
- `GET /v1/parts/{blake3_hex}` (supports HTTP Range)
- `GET /v1/objects/{object_id}/versions/{version}/cat` (supports HTTP Range across parts)
- `GET /healthz`
- `GET /metrics`

The replication endpoints require a separate replication token. Configure
`OMNISSTREAMD_REPL_AUTH_TOKEN` or the corresponding entry in the token file.

- `PUT /v1/replication/parts/{blake3_hex}`
- `PUT /v1/replication/objects/{object_id}/versions/{version}/manifest`
- `PUT /v1/replication/objects/{object_id}/latest`

Replicator CLI:

```bash
OMNISSTREAM_REPL_AUTH_TOKEN=... ./result/bin/omnisstream-replicate \
  push --src http://127.0.0.1:8080 --dst http://127.0.0.1:8081 \
  --object <object_id> --version <version> --set-latest
```

## Read integrity

The server validates the manifest layout and object name. Versioned HTTP
reads require the native version computed from the ordered parts, including
for manifests that use relative paths. For externally named versions, check
the standalone manifest against trusted records with Core before migration.
Keep a trusted copy of manifests and client receipts.

Each body is staged from the same chunks used for verification. The Service
checks BLAKE3 for raw parts and checks CRC32C as well for object reads. Full
and range responses verify every touched part before sending the first byte.
The legacy verification cache options are accepted and ignored. Requested
payloads up to 256 KiB are buffered in memory. Larger responses require a
private temporary file the size of the requested bytes per active response.
Allow space in the system temporary directory and protect it like the store.
This trades first-byte latency and temporary I/O for consistency.

## Retrying an interrupted upload

Retry the same completion request before the pending upload expires. The
service saves the manifest digest, version timestamp, prior publication
state, durability mode and required quorum peers before publishing. A retry
must match that intent. A different manifest, changed durability requirement
or intervening publication can return HTTP 409. Check the current version
before starting a new upload. Pending completion prevents part changes and
abort. Use the original upload ID for retries. A second session can have
different provenance even for identical object bytes. Replacing a retained
manifest or reusing an unresolved replication record returns HTTP 409.
A retry of a retained completed upload checks its existing manifest
and never reinstates a collected version or moves the latest pointer back.

These guarantees cover one daemon per repository. When the catalog is
enabled, a failed catalog write leaves completion pending even if the
on-disk pointer was already published. Resolve the database error and
retry the same request. A stale latest lookup or a mismatch in a returned
object list row now yields HTTP 409. The index may omit newly published
objects until reconciled. Consult the [recovery runbook](docs/RUNBOOK.md#rebuild-catalog)
before rebuilding.

A local success confirms storage on this node only. If the replication queue
write fails, repair the catalog and repeat the identical completion request
with the same upload ID while the session and version are retained. This
checks the bytes again and queues missing work for currently configured
peers. It preserves existing retries, terminal failures and acknowledgements.
The worker cannot discover a missing job without a replay. Check each peer's
acknowledgement before relying on a replica. With one publishing source,
the worker serializes latest updates per object and peer and skips promotion
of superseded versions. This does not coordinate independent writers.

Quorum completion requires enqueue success. HTTP 202 means that peer
acknowledgements are still pending. Do not downgrade a store that has pending
intents. Older partial sessions may lack enough information for recovery.
If a legacy completed session has no intent and its version differs from
the current latest pointer, status and completion both return HTTP 409.
The service cannot distinguish an interruption from a later publication.
Read retained versions by explicit ID. Preserve an offline copy and check
the manifests and client receipts before deciding which version to restore.

Part publication uses hard links within the parts filesystem. Existing
parts count once. At the hard limit, exact verified duplicates can still
succeed. New bytes and repairs require staging capacity. Temporary files
left by interruption can count toward quota until expiry and recount.

## Compatibility

Use uncompressed parts for object reconstruction and replication. A successful
hash check on stored compressed bytes does not imply the server can decode
them. The pinned reader does not support seekable Zstd objects.

## Test

```bash
nix flake check
```

## Bench

For a report on one backend, set `BENCH_BACKEND`. The default is `uring`.
For a head-to-head comparison, use the benchmark binary on a Linux host
that supports both backends.

```bash
BENCH_BACKEND=posix BENCH_PRESET=ci nix run .#bench-report
./result/bin/omnisstreamd_bench compare --preset ci --out-dir bench_out
```

Run the extended soak on a suitable Linux host with the flake app.

```bash
nix run .#soak-nightly
```

## Benchmarks

<!-- BENCHMARKS:START -->
No benchmark results have been published here.
<!-- BENCHMARKS:END -->

## Ops

- Grafana dashboard: `ops/grafana/omnisstreamd-dashboard.json`
- Prometheus alerts: `ops/prometheus/omnisstreamd-alerts.yml`

## Docs

- TLS + auth posture: `docs/SECURITY_POSTURE.md`
- Oncall runbook: `docs/RUNBOOK.md`

## Packaging

`nix build .#release-archive` creates a ZIP with the license, NOTICE, locked
[Cargo notices](tools/RELEASE_NOTICES.md) and checksums. The Nix image also
includes the Mozilla NSS certificate source and MPL 2.0 text under
`/share/omnisstream/nss-cacert`. Check the final image and its runtime closure
before redistribution. The separate Debian Dockerfile places application notices
in `/usr/local/share/omnisstream`.

## License

This repository is licensed under the Apache License, Version 2.0. See LICENSE.

The OmnisStream specification lives in the OmnisStream Spec repository and is licensed separately. See that repository's LICENSE.
