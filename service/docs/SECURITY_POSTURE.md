# Security posture (TLS + auth)

## Inbound TLS stance

`omnisstreamd` supports two production-safe deployment patterns:

1) **TLS terminated by a reverse proxy (recommended for client-facing traffic)**

- Run `omnisstreamd` bound to `127.0.0.1` or a private interface.
- Terminate HTTPS, handle routing, and optionally rate-limit at the proxy layer.
- Keep `omnisstreamd` focused on correctness + storage semantics.

2) **Built-in TLS (rustls) for node-to-node traffic (recommended for replication/healing)**

- Enable TLS directly in `omnisstreamd` using `--tls-cert-path` and `--tls-key-path`.
- For replication, you can also request client certificates (mTLS) and enforce peer identity allowlists.

Both approaches are compatible: many deployments terminate public HTTPS at a proxy while using built-in TLS/mTLS on the internal replication network.

## Enabling TLS in `omnisstreamd`

Enable HTTPS:

```bash
omnisstreamd serve \
  --bind 0.0.0.0:8443 \
  --tls-cert-path /etc/omnisstream/tls.crt \
  --tls-key-path  /etc/omnisstream/tls.key \
  --manifests-root /data/repo \
  --parts-root /data/repo/parts
```

To request client certs during the TLS handshake:

```bash
omnisstreamd serve --tls-request-client-cert ...
```

`omnisstreamd` will also request client certs automatically when `replication_allowed_peers` is configured.

## Auth tokens and scopes

`omnisstreamd` uses independent bearer tokens for:

- **Read** (optional): gates read endpoints when set.
- **Write**: gates upload endpoints.
- **Replication**: gates replication import endpoints.
- **Admin**: gates admin endpoints (GC, scrub, catalog rebuild, storage geometry, replication status).

Recommended defaults:

- Bind to localhost by default.
- Require a write token for uploads in any non-dev environment.
- Use a *separate* token for replication, and do not expose replication endpoints publicly.

### Token rotation without restart

When `--auth-tokens-path` is set, `omnisstreamd` reloads tokens on an interval (`--auth-tokens-reload-interval-ms`).

This enables safe rotation in production without restarts.

## Peer identity allowlist (replication)

For hardened replication (and any workflow that fetches bytes from peers), prefer:

- TLS enabled (`https://…`)
- A replication auth token
- Peer identity allowlisting via `replication_allowed_peers`

This defends against “token-only” compromise on untrusted networks.

