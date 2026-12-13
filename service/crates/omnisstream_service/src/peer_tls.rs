use std::sync::Arc;
use std::time::Duration;

use sha2::Digest as _;

use crate::error::ApiError;

pub(crate) const PEER_IDENTITY_MISMATCH_ERROR: &str = "pinned peer identity mismatch";

#[derive(Clone, Debug)]
pub(crate) struct PeerTlsPins {
    cert_sha256: Vec<[u8; 32]>,
    spki_sha256: Vec<[u8; 32]>,
}

impl PeerTlsPins {
    pub(crate) fn from_hex(
        cert_sha256_hex: &[String],
        spki_sha256_hex: &[String],
    ) -> Result<Option<Self>, ApiError> {
        let cert_sha256 = decode_pin_list("server_cert_sha256_hex", cert_sha256_hex)?;
        let spki_sha256 = decode_pin_list("server_spki_sha256_hex", spki_sha256_hex)?;

        if cert_sha256.is_empty() && spki_sha256.is_empty() {
            return Ok(None);
        }

        Ok(Some(Self {
            cert_sha256,
            spki_sha256,
        }))
    }

    fn matches(&self, cert_der: &[u8], spki_der: &[u8]) -> bool {
        if !self.cert_sha256.is_empty() {
            let got: [u8; 32] = sha2::Sha256::digest(cert_der).into();
            if self.cert_sha256.contains(&got) {
                return true;
            }
        }
        if !self.spki_sha256.is_empty() {
            let got: [u8; 32] = sha2::Sha256::digest(spki_der).into();
            if self.spki_sha256.contains(&got) {
                return true;
            }
        }
        false
    }
}

pub(crate) fn build_pinned_reqwest_client(
    pins: PeerTlsPins,
    user_agent: String,
    timeout: Duration,
) -> Result<reqwest::Client, ApiError> {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::ParsedCertificate;
    use rustls::DigitallySignedStruct;
    use rustls::{Error, SignatureScheme};

    #[derive(Debug)]
    struct PinnedServerCertVerifier {
        pins: PeerTlsPins,
        supported: rustls::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for PinnedServerCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let parsed = ParsedCertificate::try_from(end_entity)?;
            let spki = parsed.subject_public_key_info();
            if self.pins.matches(end_entity.as_ref(), spki.as_ref()) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(Error::General(PEER_IDENTITY_MISMATCH_ERROR.to_string()))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(message, cert, dss, &self.supported)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(message, cert, dss, &self.supported)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.supported.supported_schemes()
        }
    }

    let supported = CryptoProvider::get_default()
        .map(|provider| provider.signature_verification_algorithms)
        .unwrap_or_else(|| {
            rustls::crypto::ring::default_provider().signature_verification_algorithms
        });
    let verifier = Arc::new(PinnedServerCertVerifier { pins, supported });

    let mut tls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    reqwest::Client::builder()
        .http1_only()
        .use_preconfigured_tls(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent(user_agent)
        .build()
        .map_err(|e| ApiError::Internal(format!("failed to build pinned HTTP client: {e}")))
}

fn decode_sha256_hex(label: &str, value: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(value)
        .map_err(|_| ApiError::InvalidArgument(format!("{label} must be hex")))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::InvalidArgument(format!("{label} must be 32 bytes")))?;
    Ok(arr)
}

fn decode_pin_list(label: &str, values: &[String]) -> Result<Vec<[u8; 32]>, ApiError> {
    values
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| decode_sha256_hex(label, s))
        .collect()
}
