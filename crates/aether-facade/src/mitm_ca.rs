//! MITM CA on the control plane (ADR-0022 §3, plan M4.15 §2.2, T3):
//! generation, PKCS#12 import, the `.mobileconfig` installer and the
//! certificate the App uses to check that iOS trusts the CA.
//!
//! The private key only travels from here to [`crate::mitm_keystore`]; the
//! certificate (public) is also kept in SQLite for the UI. Nothing in this
//! module logs, formats or returns the key.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::mitm_keystore::{CaMaterial, MAX_CA_CERT_BYTES, MAX_CA_KEY_BYTES};
use crate::{AetherError, ErrorCode, MitmCaInfo, MitmCaSource, MitmTrustTest};

/// CA lifetime (plan §2.2: 10 years).
const CA_VALIDITY_DAYS: i64 = 3650;
/// The trust-check certificate only has to live through one check.
const TRUST_TEST_VALIDITY_DAYS: i64 = 7;
/// Host name in the trust-check certificate (`.invalid` never resolves).
pub(crate) const TRUST_TEST_HOSTNAME: &str = "trust-check.bombx.invalid";
/// Largest `.p12` we read (a CA with a short chain is a few KiB).
pub(crate) const MAX_P12_BYTES: usize = 64 * 1024;

fn invalid(msg: &str) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg, false)
}

fn internal(msg: &str) -> AetherError {
    AetherError::new(ErrorCode::InternalError, msg, false)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn offset_days(now: i64, days: i64) -> Result<time::OffsetDateTime, AetherError> {
    time::OffsetDateTime::from_unix_timestamp(now.saturating_add(days.saturating_mul(86_400)))
        .map_err(|_| internal("certificate date out of range"))
}

fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// A positive 16-byte serial derived from `seed` (top bit cleared).
fn serial_from(seed: &[u8]) -> SerialNumber {
    let digest = Sha256::digest(seed);
    let mut bytes = digest.get(..16).map(<[u8]>::to_vec).unwrap_or_default();
    if let Some(first) = bytes.first_mut() {
        *first &= 0x7F;
        if *first == 0 {
            *first = 0x01;
        }
    }
    SerialNumber::from(bytes)
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, AetherError> {
    if der.is_empty() || der.len() > MAX_CA_CERT_BYTES {
        return Err(invalid("certificate has an unexpected size"));
    }
    match X509Certificate::from_der(der) {
        Ok(([], cert)) => Ok(cert),
        _ => Err(invalid("not a valid X.509 certificate")),
    }
}

fn load_key(pkcs8: &[u8]) -> Result<KeyPair, AetherError> {
    if pkcs8.is_empty() || pkcs8.len() > MAX_CA_KEY_BYTES {
        return Err(invalid("private key has an unexpected size"));
    }
    KeyPair::try_from(pkcs8).map_err(|_| {
        invalid("unsupported private key (ECDSA P-256 / P-384 or RSA 2048+ PKCS#8 expected)")
    })
}

/// True when `key` is the private half of the certificate's public key.
fn cert_matches_key(cert: &X509Certificate<'_>, key: &KeyPair) -> bool {
    use rcgen::PublicKeyData as _;
    cert.public_key().subject_public_key.data.as_ref() == key.der_bytes()
}

fn is_ca(cert: &X509Certificate<'_>) -> bool {
    matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca)
}

/// Generates a new CA: ECDSA P-256, 10 years, `BombX MITM CA <suffix>`.
pub(crate) fn generate() -> Result<CaMaterial, AetherError> {
    use rcgen::PublicKeyData as _;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| internal("could not generate the CA key"))?;
    let spki_hash = Sha256::digest(key.der_bytes());
    let suffix = upper_hex(spki_hash.get(..3).unwrap_or_default());
    let now = now_unix();

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("BombX MITM CA {suffix}"));
    dn.push(DnType::OrganizationName, "BombX");
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = offset_days(now, -1)?;
    params.not_after = offset_days(now, CA_VALIDITY_DAYS)?;
    let mut seed = spki_hash.to_vec();
    seed.extend_from_slice(&now.to_be_bytes());
    params.serial_number = Some(serial_from(&seed));

    let cert = params
        .self_signed(&key)
        .map_err(|_| internal("could not sign the CA certificate"))?;
    Ok(CaMaterial {
        cert_der: cert.der().to_vec(),
        key_pkcs8: Zeroizing::new(key.serialize_der()),
    })
}

/// Reads a CA (certificate + private key) out of a PKCS#12 file, e.g. the
/// `ca-p12` of a Surge / Quantumult X configuration. Accepts the legacy
/// 3DES / RC2 encryption Apple and older OpenSSL write as well as PBES2.
pub(crate) fn import_p12(p12: &[u8], passphrase: &str) -> Result<CaMaterial, AetherError> {
    use p12_keystore::KeyStore;

    if p12.is_empty() || p12.len() > MAX_P12_BYTES {
        return Err(invalid("PKCS#12 file is empty or too large"));
    }
    let store = KeyStore::from_pkcs12(p12, passphrase)
        .map_err(|_| invalid("cannot open the PKCS#12 file: wrong passphrase or damaged file"))?;
    let (_alias, chain) = store
        .private_key_chain()
        .ok_or_else(|| invalid("the PKCS#12 file holds no private key"))?;
    let key_der = Zeroizing::new(chain.key().to_vec());
    let key = load_key(&key_der)?;

    let mut found = None;
    for c in chain.chain() {
        let cert = parse_cert(c.as_der())?;
        if cert_matches_key(&cert, &key) {
            if !is_ca(&cert) {
                return Err(invalid(
                    "the certificate in the PKCS#12 file is not a CA (basicConstraints CA:TRUE missing)",
                ));
            }
            if cert.validity().not_after.timestamp() <= now_unix() {
                return Err(invalid(
                    "the CA certificate in the PKCS#12 file has expired",
                ));
            }
            found = Some(c.as_der().to_vec());
            break;
        }
    }
    let cert_der = found
        .ok_or_else(|| invalid("no certificate in the PKCS#12 file matches its private key"))?;
    Ok(CaMaterial {
        cert_der,
        key_pkcs8: key_der,
    })
}

/// SHA-256 of the DER as `AB:CD:…`, the way iOS Settings shows it.
pub(crate) fn fingerprint(cert_der: &[u8]) -> String {
    Sha256::digest(cert_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn key_algorithm(cert: &X509Certificate<'_>) -> String {
    use x509_parser::public_key::PublicKey;
    match cert.public_key().parsed() {
        Ok(PublicKey::EC(p)) => match p.key_size() {
            256 => "ECDSA P-256".to_string(),
            384 => "ECDSA P-384".to_string(),
            bits => format!("ECDSA {bits}"),
        },
        Ok(PublicKey::RSA(r)) => format!("RSA {}", r.key_size()),
        _ => "unknown".to_string(),
    }
}

fn millis(t: i64) -> u64 {
    u64::try_from(t).unwrap_or(0).saturating_mul(1000)
}

/// What the UI shows about the stored CA certificate.
pub(crate) fn info(
    cert_der: &[u8],
    source: MitmCaSource,
    private_key_available: bool,
) -> Result<MitmCaInfo, AetherError> {
    let cert = parse_cert(cert_der)?;
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("")
        .to_string();
    Ok(MitmCaInfo {
        common_name,
        fingerprint_sha256: fingerprint(cert_der),
        not_before_ms: millis(cert.validity().not_before.timestamp()),
        not_after_ms: millis(cert.validity().not_after.timestamp()),
        source,
        key_algorithm: key_algorithm(&cert),
        private_key_available,
        certificate_der: cert_der.to_vec(),
    })
}

/// True when the stored key belongs to `cert_der` (both parse and match).
pub(crate) fn material_matches(material: &CaMaterial, cert_der: &[u8]) -> bool {
    if material.cert_der != cert_der {
        return false;
    }
    match (parse_cert(cert_der), load_key(&material.key_pkcs8)) {
        (Ok(cert), Ok(key)) => cert_matches_key(&cert, &key),
        _ => false,
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A stable UUID (version 4 layout) for a payload, derived from the certificate.
fn payload_uuid(cert_der: &[u8], label: &str) -> String {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update(cert_der);
    let d = h.finalize();
    let mut b = d.get(..16).map(<[u8]>::to_vec).unwrap_or_default();
    if let Some(x) = b.get_mut(6) {
        *x = (*x & 0x0F) | 0x40;
    }
    if let Some(x) = b.get_mut(8) {
        *x = (*x & 0x3F) | 0x80;
    }
    let hex = upper_hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        hex.get(0..8).unwrap_or(""),
        hex.get(8..12).unwrap_or(""),
        hex.get(12..16).unwrap_or(""),
        hex.get(16..20).unwrap_or(""),
        hex.get(20..32).unwrap_or(""),
    )
}

/// The configuration profile Safari downloads to install the CA
/// (`com.apple.security.root` payload). Holds only the public certificate.
pub(crate) fn mobileconfig(cert_der: &[u8]) -> Result<Vec<u8>, AetherError> {
    let cert = parse_cert(cert_der)?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("BombX MITM CA");
    let cn = xml_escape(cn);
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert_der);
    let fp = Sha256::digest(cert_der);
    let id = upper_hex(fp.get(..8).unwrap_or_default()).to_ascii_lowercase();
    let cert_uuid = payload_uuid(cert_der, "cert");
    let profile_uuid = payload_uuid(cert_der, "profile");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>BombX-MITM-CA.cer</string>
			<key>PayloadContent</key>
			<data>{b64}</data>
			<key>PayloadDescription</key>
			<string>Root certificate BombX uses to decrypt HTTPS for the hosts in its MITM list.</string>
			<key>PayloadDisplayName</key>
			<string>{cn}</string>
			<key>PayloadIdentifier</key>
			<string>com.bombx.mitm-ca.{id}.certificate</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{cert_uuid}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Installs the BombX MITM root certificate. After installing, turn it on in Settings, General, About, Certificate Trust Settings.</string>
	<key>PayloadDisplayName</key>
	<string>{cn}</string>
	<key>PayloadIdentifier</key>
	<string>com.bombx.mitm-ca.{id}</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#
    );
    Ok(xml.into_bytes())
}

/// A short-lived server certificate for [`TRUST_TEST_HOSTNAME`] signed by the
/// CA. If iOS accepts it with an SSL policy for that host, the user has
/// turned on full trust for the CA.
pub(crate) fn trust_test(material: &CaMaterial) -> Result<MitmTrustTest, AetherError> {
    use rcgen::PublicKeyData as _;
    let ca_key = load_key(&material.key_pkcs8)?;
    let issuer = Issuer::from_ca_cert_der(&material.cert_der.as_slice().into(), ca_key)
        .map_err(|_| invalid("cannot use the stored CA certificate as an issuer"))?;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| internal("could not generate a test key"))?;
    let now = now_unix();

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, TRUST_TEST_HOSTNAME);
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        TRUST_TEST_HOSTNAME
            .try_into()
            .map_err(|_| internal("bad test host name"))?,
    )];
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = offset_days(now, 0)?
        .checked_sub(time::Duration::hours(1))
        .ok_or_else(|| internal("certificate date out of range"))?;
    params.not_after = offset_days(now, TRUST_TEST_VALIDITY_DAYS)?;
    let mut seed = Sha256::digest(leaf_key.der_bytes()).to_vec();
    seed.extend_from_slice(&now.to_be_bytes());
    params.serial_number = Some(serial_from(&seed));

    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .map_err(|_| internal("could not sign the test certificate"))?;
    Ok(MitmTrustTest {
        hostname: TRUST_TEST_HOSTNAME.to_string(),
        leaf_der: leaf.der().to_vec(),
        ca_der: material.cert_der.clone(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn generated_ca_is_a_p256_ca_with_matching_key() {
        let m = generate().unwrap();
        let cert = parse_cert(&m.cert_der).unwrap();
        assert!(is_ca(&cert));
        assert!(cert_matches_key(&cert, &load_key(&m.key_pkcs8).unwrap()));
        let i = info(&m.cert_der, MitmCaSource::Generated, true).unwrap();
        assert!(i.common_name.starts_with("BombX MITM CA "));
        assert_eq!(i.key_algorithm, "ECDSA P-256");
        let span = i.not_after_ms - i.not_before_ms;
        assert!(span >= 3650 * 86_400_000, "{span}");
        assert_eq!(i.fingerprint_sha256.len(), 32 * 3 - 1);
    }

    #[test]
    fn two_generations_differ() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_ne!(a.cert_der, b.cert_der);
        assert_ne!(a.key_pkcs8.as_slice(), b.key_pkcs8.as_slice());
    }

    #[test]
    fn uuid_has_v4_layout() {
        let u = payload_uuid(b"x", "cert");
        assert_eq!(u.len(), 36);
        assert_eq!(u.get(14..15), Some("4"));
        assert!(matches!(u.get(19..20), Some("8" | "9" | "A" | "B")));
    }

    #[test]
    fn material_must_match_the_certificate() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert!(material_matches(&a, &a.cert_der));
        assert!(!material_matches(&a, &b.cert_der));
        let mixed = CaMaterial {
            cert_der: a.cert_der.clone(),
            key_pkcs8: b.key_pkcs8.clone(),
        };
        assert!(!material_matches(&mixed, &a.cert_der));
    }
}
