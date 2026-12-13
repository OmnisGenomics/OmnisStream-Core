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
