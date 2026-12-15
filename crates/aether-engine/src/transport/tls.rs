//! Shared `tokio-rustls` TLS client dialer (SNI, ALPN, optional `insecure`).

use std::sync::Arc;

use aether_runtime::TlsConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;

use crate::EngineError;
use crate::outbound::BoxedStream;

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Builds a `rustls::ClientConfig` matching `tls` (SNI/ALPN/insecure).
pub fn build_tls_client_config(tls: &TlsConfig) -> Result<Arc<rustls::ClientConfig>, EngineError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EngineError::OutboundFailed(format!("TLS config init: {e}")))?;

    let mut cfg = if tls.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if !tls.alpn.is_empty() {
        cfg.alpn_protocols = tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

/// Upgrades an underlying stream to TLS using `tokio-rustls`.
pub async fn wrap_tls(
    stream: BoxedStream,
    default_host: &str,
    tls: &TlsConfig,
) -> Result<BoxedStream, EngineError> {
    let cfg = build_tls_client_config(tls)?;
    let sni_host = tls
        .server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_host);
    let server_name = ServerName::try_from(sni_host.to_string())
        .map_err(|e| EngineError::OutboundFailed(format!("invalid TLS SNI '{sni_host}': {e}")))?;
    let tls_stream = TlsConnector::from(cfg)
        .connect(server_name, stream)
        .await
        .map_err(|e| EngineError::OutboundFailed(format!("TLS handshake failed: {e}")))?;
    Ok(Box::new(tls_stream))
}
