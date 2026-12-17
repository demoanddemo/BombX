//! Leaf certificates for decrypted hosts (ADR-0022 §4): ECDSA P-256, one
//! leaf key for the whole tunnel run, SAN + EKU serverAuth, signed by the
//! user's CA. Recently used leaves are cached (LRU, [`limits::MITM_LEAF_CACHE`]).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};

use crate::EngineError;
use crate::limits;

fn mitm_err(msg: &str) -> EngineError {
    EngineError::OutboundFailed(format!("MITM: {msg}"))
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The loaded CA plus the shared leaf key.
pub(crate) struct LeafIssuer {
    ca_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaf_signer: Arc<dyn SigningKey>,
    cache: Mutex<LeafCache>,
}

impl std::fmt::Debug for LeafIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafIssuer").finish_non_exhaustive()
    }
}

impl LeafIssuer {
    /// `ca_der` / `ca_key_pkcs8` come from the Keychain. The key bytes are
    /// parsed and not kept.
    pub(crate) fn new(ca_der: &[u8], ca_key_pkcs8: &[u8]) -> Result<Self, EngineError> {
        let ca_key = KeyPair::try_from(ca_key_pkcs8).map_err(|_| mitm_err("unusable CA key"))?;
        if !key_matches_cert(ca_der, &ca_key) {
            return Err(mitm_err("CA key does not belong to the CA certificate"));
        }
        let ca_der = CertificateDer::from(ca_der.to_vec());
        let issuer = Issuer::from_ca_cert_der(&ca_der, ca_key)
            .map_err(|_| mitm_err("unusable CA certificate"))?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|_| mitm_err("cannot generate the leaf key"))?;
        let leaf_signer = provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                leaf_key.serialize_der(),
            )))
            .map_err(|_| mitm_err("cannot load the leaf key"))?;
        let this = Self {
            ca_der,
            issuer,
            leaf_key,
            leaf_signer,
            cache: Mutex::new(LeafCache::default()),
        };
        // Fail now, not on the first connection, if the CA cannot sign.
        this.issue("bombx-ca-self-test.invalid")?;
        Ok(this)
    }

    /// A certificate chain for `host`, from the cache or freshly signed.
    pub(crate) fn certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>, EngineError> {
        if let Ok(mut cache) = self.cache.lock()
            && let Some(hit) = cache.get(host)
        {
            return Ok(hit);
        }
        let key = Arc::new(self.issue(host)?);
        if let Ok(mut cache) = self.cache.lock() {
            cache.put(host.to_string(), Arc::clone(&key));
        }
        Ok(key)
    }

    pub(crate) fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Leaves in the cache now (`GetMitmStatus`).
    pub(crate) fn cached(&self) -> usize {
        self.cache.lock().map_or(0, |c| c.map.len())
    }

    fn issue(&self, host: &str) -> Result<CertifiedKey, EngineError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(host.try_into().map_err(|_| mitm_err("bad host name"))?),
        }];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(limits::MITM_LEAF_VALIDITY_DAYS);
        let mut serial = [0u8; 16];
        getrandom::getrandom(&mut serial).map_err(|_| mitm_err("no randomness"))?;
        if let Some(first) = serial.first_mut() {
            *first &= 0x7F; // positive
        }
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let leaf = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|_| mitm_err("cannot sign a leaf certificate"))?;
        Ok(CertifiedKey::new(
            vec![leaf.der().clone(), self.ca_der.clone()],
            Arc::clone(&self.leaf_signer),
        ))
    }

    /// TLS server settings for one decrypted connection: the leaf for
    /// `host`, ALPN `http/1.1` only (Q40).
    pub(crate) fn server_config(
        &self,
        host: &str,
    ) -> Result<Arc<rustls::ServerConfig>, EngineError> {
        let key = self.certified_key(host)?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| mitm_err("TLS server config"))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(key)));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

fn key_matches_cert(cert_der: &[u8], key: &KeyPair) -> bool {
    use rcgen::PublicKeyData as _;
    match x509_parser::parse_x509_certificate(cert_der) {
        Ok((_, cert)) => cert.public_key().subject_public_key.data.as_ref() == key.der_bytes(),
        Err(_) => false,
    }
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Tiny LRU: at most [`limits::MITM_LEAF_CACHE`] entries.
#[derive(Default)]
struct LeafCache {
    map: HashMap<String, Arc<CertifiedKey>>,
    order: VecDeque<String>,
}

impl LeafCache {
    fn get(&mut self, host: &str) -> Option<Arc<CertifiedKey>> {
        let hit = self.map.get(host).cloned()?;
        if let Some(pos) = self.order.iter().position(|h| h == host) {
            self.order.remove(pos);
        }
        self.order.push_back(host.to_string());
        Some(hit)
    }

    fn put(&mut self, host: String, key: Arc<CertifiedKey>) {
        if self.map.insert(host.clone(), key).is_some() {
            if let Some(pos) = self.order.iter().position(|h| *h == host) {
                self.order.remove(pos);
            }
        }
        self.order.push_back(host);
        while self.order.len() > limits::MITM_LEAF_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}
