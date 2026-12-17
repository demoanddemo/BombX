//! M4.15 T3: MITM CA (ADR-0022 §3, plan §2.2).
//!
//! Generate, PKCS#12 import (legacy RC2 / 3DES and PBES2), `.mobileconfig`,
//! the trust-check certificate, delete. The private key never reaches SQLite
//! or the shared directory.
//!
//! These tests run with the crate's `test-memory-keystore` feature (enabled
//! by its own dev-dependency), so the key sits in process memory instead of
//! the Apple Keychain and the flow runs on every platform. Without that
//! feature non-Apple builds answer `Unsupported` (unit test in
//! `mitm_keystore`).
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, MitmCaSource};
use base64::Engine as _;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

const PASS: &str = "bombx-test";
const TRUST_HOST: &str = "trust-check.bombx.invalid";
/// DER prefix of every PKCS#8 ECDSA P-256 private key (version 0,
/// id-ecPublicKey, prime256v1), and its base64 form.
const PKCS8_P256_PREFIX: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const PKCS8_P256_PREFIX_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH";

fn data(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/mitm")
        .join(name);
    std::fs::read(p).unwrap()
}

struct Env {
    base: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "aether-m415-mitm-{tag}-{}-{nanos}",
            std::process::id()
        ));
        Self { base }
    }
    fn facade(&self) -> ControlPlaneFacade {
        ControlPlaneFacade::init(
            self.base.join("data").to_string_lossy().to_string(),
            self.base.join("shared").to_string_lossy().to_string(),
            self.base.join("ipc.sock").to_string_lossy().to_string(),
        )
        .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

#[allow(deprecated)] // same ring provider the facade uses (unlock_check.rs)
fn verifier(ca_der: &[u8]) -> Arc<WebPkiServerVerifier> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap()
}

/// True when `leaf` chains to `ca` as a server certificate for `host`.
fn verifies(ca_der: &[u8], leaf_der: &[u8], host: &str) -> bool {
    verifier(ca_der)
        .verify_server_cert(
            &CertificateDer::from(leaf_der.to_vec()),
            &[],
            &ServerName::try_from(host.to_string()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Fails if any file under `data/` or `shared/` (SQLite, its WAL, generations)
/// holds one of `needles`.
fn assert_absent_on_disk(env: &Env, needles: &[(&str, Vec<u8>)]) {
    let mut files = Vec::new();
    files_under(&env.base.join("data"), &mut files);
    files_under(&env.base.join("shared"), &mut files);
    assert!(
        files
            .iter()
            .any(|f| f.to_string_lossy().contains("control.sqlite")),
        "expected the SQLite file among {files:?}"
    );
    for f in &files {
        let bytes = std::fs::read(f).unwrap_or_default();
        for (what, needle) in needles {
            assert!(!contains(&bytes, needle), "{what} found in {}", f.display());
        }
    }
}

fn generic_key_needles() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("PKCS#8 P-256 key (DER)", PKCS8_P256_PREFIX.to_vec()),
        (
            "PKCS#8 P-256 key (base64)",
            PKCS8_P256_PREFIX_B64.as_bytes().to_vec(),
        ),
        ("PEM private key", b"PRIVATE KEY".to_vec()),
    ]
}

fn specific_key_needles(pk8: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(pk8);
    let hex: String = pk8.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        ("PKCS#8 key bytes", pk8.to_vec()),
        // A middle slice catches the key inside any re-encoding wrapper.
        ("key body", pk8.get(36..68).unwrap().to_vec()),
        ("key base64", b64.get(..48).unwrap().as_bytes().to_vec()),
        ("key hex", hex.get(..64).unwrap().as_bytes().to_vec()),
    ]
}

#[test]
fn generate_shows_info_profile_and_a_trusted_test_certificate() {
    let env = Env::new("gen");
    let f = env.facade();
    assert!(f.mitm_ca_info().unwrap().is_none());
    assert_eq!(
        f.mitm_ca_profile().unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let info = f.generate_mitm_ca().unwrap();
    assert!(
        info.common_name.starts_with("BombX MITM CA "),
        "{}",
        info.common_name
    );
    assert_eq!(info.source, MitmCaSource::Generated);
    assert_eq!(info.key_algorithm, "ECDSA P-256");
    assert!(info.private_key_available);
    let ten_years_ms = 3650 * 86_400_000_u64;
    assert!(info.not_after_ms - info.not_before_ms >= ten_years_ms);
    let fp: Vec<String> = Sha256::digest(&info.certificate_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert_eq!(info.fingerprint_sha256, fp.join(":"));

    let again = f.mitm_ca_info().unwrap().unwrap();
    assert_eq!(again.fingerprint_sha256, info.fingerprint_sha256);
    assert!(again.private_key_available);

    // .mobileconfig: a root-certificate payload carrying exactly this cert.
    let profile = String::from_utf8(f.mitm_ca_profile().unwrap()).unwrap();
    assert!(profile.starts_with("<?xml"));
    assert!(profile.contains("<string>com.apple.security.root</string>"));
    assert!(profile.contains("<string>Configuration</string>"));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&info.certificate_der);
    assert!(profile.contains(&format!("<data>{b64}</data>")));
    assert!(profile.contains(&info.common_name));
    assert!(!profile.contains("PRIVATE"));

    // Trust check: the leaf chains to the CA for the test host only.
    let t = f.mitm_trust_test_certificate().unwrap();
    assert_eq!(t.hostname, TRUST_HOST);
    assert_eq!(t.ca_der, info.certificate_der);
    assert!(verifies(&t.ca_der, &t.leaf_der, TRUST_HOST));
    assert!(!verifies(&t.ca_der, &t.leaf_der, "example.com"));
    let other = Env::new("gen-other");
    let other_ca = other.facade().generate_mitm_ca().unwrap();
    assert!(!verifies(
        &other_ca.certificate_der,
        &t.leaf_der,
        TRUST_HOST
    ));
}

#[test]
fn generated_key_never_reaches_sqlite_or_the_shared_dir() {
    let env = Env::new("gen-disk");
    let f = env.facade();
    let info = f.generate_mitm_ca().unwrap();
    // The certificate (public) is in SQLite; check the scan can see it.
    let mut files = Vec::new();
    files_under(&env.base.join("data"), &mut files);
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(&info.certificate_der);
    let seen = files.iter().any(|p| {
        contains(
            &std::fs::read(p).unwrap_or_default(),
            cert_b64.get(..40).unwrap().as_bytes(),
        )
    });
    assert!(seen, "certificate should be stored in SQLite");
    assert_absent_on_disk(&env, &generic_key_needles());
    drop(f);

    // A new process finds the certificate but no key: the key was never
    // written anywhere on disk.
    let f2 = env.facade();
    let info2 = f2.mitm_ca_info().unwrap().unwrap();
    assert_eq!(info2.fingerprint_sha256, info.fingerprint_sha256);
    assert!(!info2.private_key_available);
    let err = f2.mitm_trust_test_certificate().unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(!err.message.contains("PRIVATE"));
}

#[test]
fn imports_legacy_rsa_p12_like_surge_writes() {
    let env = Env::new("rsa");
    let f = env.facade();
    let info = f
        .import_mitm_ca_p12(data("ca_rsa_legacy.p12"), PASS.to_string())
        .unwrap();
    assert_eq!(info.source, MitmCaSource::Imported);
    assert_eq!(info.key_algorithm, "RSA 2048");
    assert_eq!(info.common_name, "Example Surge-Style Test CA");
    assert_eq!(info.certificate_der, data("rsa_ca.der"));
    assert!(info.private_key_available);

    // Leaves signed with the imported RSA key chain to the original cert.
    let t = f.mitm_trust_test_certificate().unwrap();
    assert!(verifies(&data("rsa_ca.der"), &t.leaf_der, TRUST_HOST));

    let mut needles = generic_key_needles();
    needles.extend(specific_key_needles(&data("rsa_key.pk8.der")));
    needles.push(("p12 file", data("ca_rsa_legacy.p12")));
    needles.push(("passphrase", PASS.as_bytes().to_vec()));
    assert_absent_on_disk(&env, &needles);
}

#[test]
fn imports_pbes2_ec_p12() {
    let env = Env::new("ec");
    let f = env.facade();
    let info = f
        .import_mitm_ca_p12(data("ca_ec_aes.p12"), PASS.to_string())
        .unwrap();
    assert_eq!(info.key_algorithm, "ECDSA P-256");
    assert_eq!(info.common_name, "Example EC Test CA");
    assert_eq!(info.certificate_der, data("ec_ca.der"));
    let t = f.mitm_trust_test_certificate().unwrap();
    assert!(verifies(&data("ec_ca.der"), &t.leaf_der, TRUST_HOST));

    let mut needles = generic_key_needles();
    needles.extend(specific_key_needles(&data("ec_key.pk8.der")));
    needles.push(("p12 file", data("ca_ec_aes.p12")));
    assert_absent_on_disk(&env, &needles);
}

#[test]
fn bad_p12_files_are_refused_and_keep_the_current_ca() {
    let env = Env::new("bad");
    let f = env.facade();
    let current = f.generate_mitm_ca().unwrap();

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "wrong passphrase",
            data("ca_ec_aes.p12"),
            "not-the-passphrase",
        ),
        ("not a CA", data("leaf_not_ca.p12"), PASS),
        ("garbage", b"definitely not pkcs12".to_vec(), PASS),
        ("empty", Vec::new(), PASS),
        ("certificate only", data("ec_ca.der"), PASS),
    ];
    for (what, bytes, pass) in cases {
        let err = f.import_mitm_ca_p12(bytes, pass.to_string()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{what}: {err}");
        assert!(!err.message.contains(pass) || pass == PASS, "{what}");
        let now = f.mitm_ca_info().unwrap().unwrap();
        assert_eq!(now.fingerprint_sha256, current.fingerprint_sha256, "{what}");
        assert!(now.private_key_available, "{what}");
    }
}

#[test]
fn regenerating_replaces_the_old_ca() {
    let env = Env::new("regen");
    let f = env.facade();
    let first = f.generate_mitm_ca().unwrap();
    let old_leaf = f.mitm_trust_test_certificate().unwrap().leaf_der;
    let second = f.generate_mitm_ca().unwrap();
    assert_ne!(first.fingerprint_sha256, second.fingerprint_sha256);
    assert_ne!(first.common_name, second.common_name);
    let new_leaf = f.mitm_trust_test_certificate().unwrap().leaf_der;
    assert!(verifies(&second.certificate_der, &new_leaf, TRUST_HOST));
    assert!(!verifies(&second.certificate_der, &old_leaf, TRUST_HOST));
    assert_eq!(
        f.mitm_ca_info().unwrap().unwrap().fingerprint_sha256,
        second.fingerprint_sha256
    );
}

#[test]
fn delete_removes_certificate_and_key() {
    let env = Env::new("del");
    let f = env.facade();
    f.import_mitm_ca_p12(data("ca_ec_aes.p12"), PASS.to_string())
        .unwrap();
    f.delete_mitm_ca().unwrap();
    assert!(f.mitm_ca_info().unwrap().is_none());
    assert_eq!(
        f.mitm_ca_profile().unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        f.mitm_trust_test_certificate().unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    // Deleting twice is fine; a new CA can be made afterwards.
    f.delete_mitm_ca().unwrap();
    assert!(f.generate_mitm_ca().unwrap().private_key_available);
}
