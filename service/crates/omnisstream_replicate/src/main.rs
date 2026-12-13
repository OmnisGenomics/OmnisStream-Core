#![forbid(unsafe_code)]

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use prost::Message as _;

use omnisstream_service::pb::omnisstream::v1 as pbv1;

#[derive(Debug, Parser)]
#[command(name = "omnisstream-replicate")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Push a single object version from a source daemon to a destination daemon.
    Push {
        /// Source daemon base URL (e.g. http://127.0.0.1:8080).
        #[arg(long)]
        src: String,

        /// Destination daemon base URL (e.g. http://127.0.0.1:8081).
        #[arg(long)]
        dst: String,

        /// Object ID.
        #[arg(long)]
        object: String,

        /// Object version (64 hex).
        #[arg(long)]
        version: String,

        /// Replication bearer token for destination `/v1/replication/*` endpoints.
        #[arg(long, env = "OMNISSTREAM_REPL_AUTH_TOKEN")]
        token: String,

        /// Also set destination latest pointer to this version after import.
        #[arg(long, default_value_t = false)]
        set_latest: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()))
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Push {
            src,
            dst,
            object,
            version,
            token,
            set_latest,
        } => push(src, dst, object, version, token, set_latest).await?,
    }
    Ok(())
}

async fn push(
    src: String,
    dst: String,
    object_id: String,
    version: String,
    token: String,
    set_latest: bool,
) -> anyhow::Result<()> {
    let src = src.trim_end_matches('/').to_string();
    let dst = dst.trim_end_matches('/').to_string();

    let client = reqwest::Client::builder()
        .http1_only()
        .user_agent(format!(
            "omnisstream-replicate/{}",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .context("failed to build HTTP client")?;

    let manifest_url = format!("{src}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = http_get_bytes(&client, &manifest_url)
        .await
        .with_context(|| format!("GET manifest failed: {manifest_url}"))?;

    let digests = parse_part_digests(&manifest_bytes)?;
    tracing::info!(
        object_id = object_id,
        version = version,
        parts = digests.len(),
        "fetched manifest"
    );

    let mut missing = Vec::new();
    for digest in &digests {
        let url = format!("{dst}/v1/parts/{digest}");
        match http_head_status(&client, &url).await? {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::NOT_FOUND => missing.push(digest.clone()),
            other => anyhow::bail!("HEAD {url} failed with status {other}"),
        }
    }

    for digest in &missing {
        push_part(&client, &src, &dst, &token, digest).await?;
    }

    let manifest_put_url =
        format!("{dst}/v1/replication/objects/{object_id}/versions/{version}/manifest");
    let mut import = http_put_bytes_auth(&client, &manifest_put_url, &token, &manifest_bytes).await;
    if import.is_err() {
        // Robustness rule: if import fails due to missing/corrupt, force re-push and retry once.
        tracing::warn!("manifest import failed; forcing re-push of all parts and retrying");
        for digest in &digests {
            push_part(&client, &src, &dst, &token, digest).await?;
        }
        import = http_put_bytes_auth(&client, &manifest_put_url, &token, &manifest_bytes).await;
    }
    import.with_context(|| format!("PUT manifest failed: {manifest_put_url}"))?;

    if set_latest {
        let latest_url = format!("{dst}/v1/replication/objects/{object_id}/latest");
        http_put_json_auth(
            &client,
            &latest_url,
            &token,
            &serde_json::json!({ "version": version }),
        )
        .await
        .with_context(|| format!("PUT latest failed: {latest_url}"))?;
    }

    tracing::info!(
        object_id = object_id,
        version = version,
        pushed_parts = missing.len(),
        "replication complete"
    );
    Ok(())
}

async fn push_part(
    client: &reqwest::Client,
    src: &str,
    dst: &str,
    token: &str,
    digest: &str,
) -> anyhow::Result<()> {
    let get_url = format!("{src}/v1/parts/{digest}");
    let bytes = http_get_bytes(client, &get_url)
        .await
        .with_context(|| format!("GET part failed: {get_url}"))?;

    let put_url = format!("{dst}/v1/replication/parts/{digest}");
    http_put_bytes_auth(client, &put_url, token, &bytes)
        .await
        .with_context(|| format!("PUT part failed: {put_url}"))?;
    Ok(())
}

fn parse_part_digests(manifest_bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    let pb = pbv1::ObjectManifest::decode(manifest_bytes)
        .context("failed to decode manifest protobuf")?;

    let mut out = Vec::with_capacity(pb.parts.len());
    for part in pb.parts {
        let digest = part
            .hashes
            .into_iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("manifest part missing blake3 digest")?
            .digest;
        if digest.len() != 32 {
            anyhow::bail!("manifest part blake3 digest has invalid length");
        }
        out.push(hex::encode(digest));
    }
    Ok(out)
}

async fn http_get_bytes(client: &reqwest::Client, url: &str) -> anyhow::Result<Vec<u8>> {
    let resp = client.get(url).send().await.context("request failed")?;
    if resp.status() != reqwest::StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("unexpected status {status}: {body}");
    }
    Ok(resp.bytes().await.context("failed to read body")?.to_vec())
}

async fn http_put_bytes_auth(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let resp = client
        .put(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.to_vec())
        .send()
        .await
        .context("request failed")?;
    if resp.status() != reqwest::StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("unexpected status {status}: {body}");
    }
    Ok(())
}

async fn http_put_json_auth(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: &serde_json::Value,
) -> anyhow::Result<()> {
    let resp = client
        .put(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .json(body)
        .send()
        .await
        .context("request failed")?;
    if resp.status() != reqwest::StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("unexpected status {status}: {body}");
    }
    Ok(())
}

async fn http_head_status(
    client: &reqwest::Client,
    url: &str,
) -> anyhow::Result<reqwest::StatusCode> {
    let resp = client.head(url).send().await.context("request failed")?;
    Ok(resp.status())
}
