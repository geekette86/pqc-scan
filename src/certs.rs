//! Parse X.509 certificates and rate how exposed they are to quantum (and classical) attacks.
//!
//! A certificate signature only has to resist forgery *during* a handshake, so a quantum-vulnerable
//! certificate is `MEDIUM`: it must be migrated, but it is not exposed to "harvest now, decrypt later".
//! `HIGH` is kept for certificates that are weak today.

use anyhow::{Context, Result, anyhow};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, Pem, X509Certificate, oid_registry, oid2sn};
use x509_parser::public_key::PublicKey;

use crate::risk::{Assessment, Risk};

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";

/// Signature algorithms that are broken today, quantum computers or not.
const WEAK_SIGNATURE_OIDS: &[(&str, &str)] = &[
    ("1.2.840.113549.1.1.2", "MD2"),
    ("1.2.840.113549.1.1.4", "MD5"),
    ("1.2.840.113549.1.1.5", "SHA-1"),
    ("1.2.840.10045.4.1", "SHA-1"),
    ("1.2.840.10040.4.3", "SHA-1"),
];

/// FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) OIDs, from NIST's CSOR registry.
const PQ_SIGNATURE_OIDS: &[(&str, &str, &str)] = &[
    ("2.16.840.1.101.3.4.3.17", "ML-DSA", "44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA", "65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA", "87"),
    ("2.16.840.1.101.3.4.3.20", "SLH-DSA", "SHA2-128s"),
    ("2.16.840.1.101.3.4.3.21", "SLH-DSA", "SHA2-128f"),
    ("2.16.840.1.101.3.4.3.22", "SLH-DSA", "SHA2-192s"),
    ("2.16.840.1.101.3.4.3.23", "SLH-DSA", "SHA2-192f"),
    ("2.16.840.1.101.3.4.3.24", "SLH-DSA", "SHA2-256s"),
    ("2.16.840.1.101.3.4.3.25", "SLH-DSA", "SHA2-256f"),
    ("2.16.840.1.101.3.4.3.26", "SLH-DSA", "SHAKE-128s"),
    ("2.16.840.1.101.3.4.3.27", "SLH-DSA", "SHAKE-128f"),
    ("2.16.840.1.101.3.4.3.28", "SLH-DSA", "SHAKE-192s"),
    ("2.16.840.1.101.3.4.3.29", "SLH-DSA", "SHAKE-192f"),
    ("2.16.840.1.101.3.4.3.30", "SLH-DSA", "SHAKE-256s"),
    ("2.16.840.1.101.3.4.3.31", "SLH-DSA", "SHAKE-256f"),
];

const CURVES: &[(&str, &str)] = &[
    ("1.2.840.10045.3.1.7", "P-256"),
    ("1.3.132.0.34", "P-384"),
    ("1.3.132.0.35", "P-521"),
];

/// The algorithm of a certificate's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Rsa {
        bits: usize,
    },
    Ecdsa {
        curve: String,
    },
    Ed25519,
    Ed448,
    /// ML-DSA or SLH-DSA.
    PostQuantum {
        family: &'static str,
        parameter_set: &'static str,
    },
    Unknown,
}

impl KeyAlgorithm {
    /// Short family name for the report: `RSA`, `ECDSA`, `ML-DSA`, ...
    pub fn family(&self) -> &str {
        match self {
            KeyAlgorithm::Rsa { .. } => "RSA",
            KeyAlgorithm::Ecdsa { .. } => "ECDSA",
            KeyAlgorithm::Ed25519 => "Ed25519",
            KeyAlgorithm::Ed448 => "Ed448",
            KeyAlgorithm::PostQuantum { family, .. } => family,
            KeyAlgorithm::Unknown => "UNKNOWN",
        }
    }

    /// Key size or parameter set: `2048`, `P-256`, `65`, or `-`.
    pub fn size(&self) -> String {
        match self {
            KeyAlgorithm::Rsa { bits } => bits.to_string(),
            KeyAlgorithm::Ecdsa { curve } => curve.clone(),
            KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448 | KeyAlgorithm::Unknown => "-".into(),
            KeyAlgorithm::PostQuantum { parameter_set, .. } => (*parameter_set).into(),
        }
    }

    /// One human-readable name, e.g. `RSA-2048`, `ECDSA-P-256`, `ML-DSA-65`.
    pub fn display_name(&self) -> String {
        match self.size().as_str() {
            "-" => self.family().to_string(),
            size => format!("{}-{size}", self.family()),
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, KeyAlgorithm::PostQuantum { .. })
    }
}

/// Everything the scanner needs to know about one certificate.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub key: KeyAlgorithm,
    pub key_oid: String,
    /// Registry name when known (`sha256WithRSAEncryption`), otherwise the dotted OID.
    pub signature_algorithm: String,
    pub signature_oid: String,
}

/// Parses the first certificate of a PEM bundle (the leaf, in a Kubernetes `tls.crt`).
pub fn parse_pem(pem_bytes: &[u8]) -> Result<CertInfo> {
    for pem in Pem::iter_from_buffer(pem_bytes) {
        let pem = pem.context("invalid PEM")?;
        if pem.label == "CERTIFICATE" {
            return parse_der(&pem.contents);
        }
    }
    Err(anyhow!("no CERTIFICATE block found"))
}

/// Parses one DER-encoded certificate (as sent in a TLS handshake).
pub fn parse_der(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("invalid X.509 certificate: {e}"))?;
    let spki = cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = oid2sn(&cert.signature_algorithm.algorithm, oid_registry())
        .map(str::to_string)
        .unwrap_or_else(|_| signature_oid.clone());

    let key = match key_oid.as_str() {
        OID_RSA => match spki.parsed() {
            Ok(PublicKey::RSA(rsa)) => KeyAlgorithm::Rsa { bits: rsa.key_size() },
            _ => return Err(anyhow!("malformed RSA public key")),
        },
        OID_EC => {
            let curve_oid = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
            let curve_oid = curve_oid.map(|o| o.to_id_string()).unwrap_or_default();
            let curve = lookup(CURVES, &curve_oid).map_or(curve_oid, str::to_string);
            KeyAlgorithm::Ecdsa { curve }
        }
        OID_ED25519 => KeyAlgorithm::Ed25519,
        OID_ED448 => KeyAlgorithm::Ed448,
        other => PQ_SIGNATURE_OIDS.iter().find(|(oid, ..)| *oid == other).map_or(
            KeyAlgorithm::Unknown,
            |(_, family, parameter_set)| KeyAlgorithm::PostQuantum {
                family,
                parameter_set,
            },
        ),
    };

    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.to_datetime(),
        not_after: cert.validity().not_after.to_datetime(),
        key,
        key_oid,
        signature_algorithm,
        signature_oid,
    })
}

/// Rates a certificate. `now` is a parameter so results are reproducible in tests.
pub fn assess(cert: &CertInfo, now: OffsetDateTime, expiry_warning: Duration) -> Assessment {
    let mut reasons = Vec::new();
    let mut risk = match cert.key {
        KeyAlgorithm::PostQuantum { .. } => Risk::Low,
        _ => Risk::Medium,
    };
    let mut flag = |reason: String| {
        risk = Risk::High;
        reasons.push(reason);
    };

    if cert.not_after < now {
        flag("expired".into());
    }
    if let KeyAlgorithm::Rsa { bits } = cert.key {
        if bits < 2048 {
            flag("RSA < 2048".into());
        }
    }
    if let Some(digest) = lookup(WEAK_SIGNATURE_OIDS, &cert.signature_oid) {
        flag(format!("{digest} signature"));
    }
    if cert.key == KeyAlgorithm::Unknown {
        reasons.push(format!("unrecognised key algorithm {}", cert.key_oid));
    }
    let remaining = cert.not_after - now;
    if remaining >= Duration::ZERO && remaining <= expiry_warning {
        reasons.push(format!("expires in {}d", remaining.whole_days()));
    }
    Assessment { risk, reasons }
}

fn lookup<'a>(table: &[(&str, &'a str)], oid: &str) -> Option<&'a str> {
    table.iter().find(|(k, _)| *k == oid).map(|(_, v)| *v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn fixture(name: &str) -> CertInfo {
        let path = format!("{}/tests/fixtures/{name}.pem", env!("CARGO_MANIFEST_DIR"));
        parse_pem(&std::fs::read(path).unwrap()).unwrap()
    }

    const NOW: OffsetDateTime = datetime!(2026-12-07 00:00 UTC);
    const WARN: Duration = Duration::days(30);

    #[test]
    fn parses_key_algorithms_and_sizes() {
        let cases = [
            ("rsa2048", "RSA", "2048"),
            ("rsa1024", "RSA", "1024"),
            ("ec-p256", "ECDSA", "P-256"),
            ("ec-p384", "ECDSA", "P-384"),
            ("ed25519", "Ed25519", "-"),
        ];
        for (name, family, size) in cases {
            let cert = fixture(name);
            assert_eq!(
                (cert.key.family(), cert.key.size().as_str()),
                (family, size),
                "{name}"
            );
            assert_eq!(cert.subject, format!("CN={name}.example.com"));
        }
    }

    #[test]
    fn reads_only_the_leaf_of_a_chain() {
        assert_eq!(fixture("chain").key, KeyAlgorithm::Rsa { bits: 2048 });
    }

    #[test]
    fn names_signature_algorithms() {
        assert_eq!(fixture("rsa2048").signature_algorithm, "sha256WithRSAEncryption");
        assert_eq!(
            fixture("rsa2048-sha1").signature_algorithm,
            "sha1WithRSAEncryption"
        );
    }

    #[test]
    fn rejects_input_without_a_certificate() {
        assert!(parse_pem(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_err());
        assert!(parse_pem(b"garbage").is_err());
        assert!(parse_der(b"\x30\x03\x02\x01\x00").is_err());
    }

    #[test]
    fn classical_certificates_are_medium() {
        for name in ["rsa2048", "ec-p256", "ec-p384", "ed25519"] {
            let a = assess(&fixture(name), NOW, WARN);
            assert_eq!(
                a,
                Assessment {
                    risk: Risk::Medium,
                    reasons: vec![]
                },
                "{name}"
            );
        }
    }

    #[test]
    fn weak_today_is_high() {
        assert_eq!(
            assess(&fixture("rsa1024"), NOW, WARN).to_string(),
            "HIGH (RSA < 2048)"
        );
        assert_eq!(
            assess(&fixture("rsa2048-sha1"), NOW, WARN).to_string(),
            "HIGH (SHA-1 signature)"
        );
    }

    #[test]
    fn expiry_is_reported() {
        let mut cert = fixture("rsa2048");
        cert.not_after = NOW + Duration::days(12);
        assert_eq!(assess(&cert, NOW, WARN).to_string(), "MEDIUM (expires in 12d)");
        cert.not_after = NOW - Duration::days(1);
        assert_eq!(assess(&cert, NOW, WARN).to_string(), "HIGH (expired)");
    }

    #[test]
    fn post_quantum_keys_are_low() {
        let mut cert = fixture("ec-p256");
        cert.key = KeyAlgorithm::PostQuantum {
            family: "ML-DSA",
            parameter_set: "65",
        };
        assert_eq!(assess(&cert, NOW, WARN).risk, Risk::Low);
        assert_eq!(cert.key.display_name(), "ML-DSA-65");
    }
}
