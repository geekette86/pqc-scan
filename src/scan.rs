//! Scan results: what was found, how risky it is, and the overall score.

use time::{Duration, OffsetDateTime};

use crate::certs::{self, CertInfo};
use crate::k8s::{Endpoint, TlsSecret};
use crate::probe::ProbeResult;
use crate::risk::{Assessment, Risk};

#[derive(Debug, Clone)]
pub struct CertFinding {
    pub namespace: String,
    pub name: String,
    pub cert_manager_certificate: Option<String>,
    /// The parsed leaf and its rating, or why it could not be read.
    pub outcome: Result<(CertInfo, Assessment), String>,
}

#[derive(Debug, Clone)]
pub struct EndpointFinding {
    pub endpoint: Endpoint,
    pub outcome: Result<ProbeResult, String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    /// `payments` or `all namespaces`.
    pub scope: String,
    pub certificates: Vec<CertFinding>,
    pub endpoints: Vec<EndpointFinding>,
}

pub fn analyse_secrets(
    secrets: &[TlsSecret],
    now: OffsetDateTime,
    expiry_warning: Duration,
) -> Vec<CertFinding> {
    secrets
        .iter()
        .map(|secret| CertFinding {
            namespace: secret.namespace.clone(),
            name: secret.name.clone(),
            cert_manager_certificate: secret.cert_manager_certificate.clone(),
            outcome: match &secret.tls_crt {
                None => Err("no tls.crt".into()),
                Some(pem) => certs::parse_pem(pem)
                    .map(|cert| {
                        let assessment = certs::assess(&cert, now, expiry_warning);
                        (cert, assessment)
                    })
                    .map_err(|e| e.to_string()),
            },
        })
        .collect()
}

/// A classical key exchange is exposed to "harvest now, decrypt later": recorded traffic can be
/// decrypted once a quantum computer exists. That is the urgent risk, so it is `HIGH`.
pub fn assess_endpoint(result: &ProbeResult) -> Assessment {
    if result.pqc_ready {
        Assessment {
            risk: Risk::Low,
            reasons: vec![],
        }
    } else {
        Assessment {
            risk: Risk::High,
            reasons: vec!["harvest now, decrypt later".into()],
        }
    }
}

impl ScanReport {
    /// Share of reachable endpoints that negotiate a post-quantum key exchange, in percent.
    ///
    /// Certificates are deliberately left out: no public CA issues post-quantum certificates yet,
    /// so including them would pin every cluster near 0% and hide the progress that is possible.
    pub fn score(&self) -> Option<u32> {
        let probed: Vec<_> = self
            .endpoints
            .iter()
            .filter_map(|e| e.outcome.as_ref().ok())
            .collect();
        let ready = probed.iter().filter(|r| r.pqc_ready).count();
        (!probed.is_empty()).then(|| (ready * 100 / probed.len()) as u32)
    }

    /// True when the findings span more than one namespace.
    pub fn is_multi_namespace(&self) -> bool {
        let mut namespaces = self
            .certificates
            .iter()
            .map(|c| &c.namespace)
            .chain(self.endpoints.iter().map(|e| &e.endpoint.namespace));
        namespaces
            .next()
            .is_some_and(|first| namespaces.any(|ns| ns != first))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use time::macros::datetime;

    pub const NOW: OffsetDateTime = datetime!(2026-12-07 00:00 UTC);

    pub fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}.pem",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    pub fn secret(name: &str, pem: Option<Vec<u8>>) -> TlsSecret {
        TlsSecret {
            namespace: "payments".into(),
            name: name.into(),
            cert_manager_certificate: None,
            tls_crt: pem,
        }
    }

    pub fn endpoint(host: &str, outcome: Result<(&str, bool), &str>) -> EndpointFinding {
        EndpointFinding {
            endpoint: Endpoint {
                namespace: "payments".into(),
                ingress: "web".into(),
                host: host.into(),
                port: 443,
                addresses: vec![],
            },
            outcome: outcome
                .map(|(group, pqc_ready)| ProbeResult {
                    address: "10.0.0.1:443".parse().unwrap(),
                    tls_version: "TLS 1.3".into(),
                    key_exchange: group.into(),
                    pqc_ready,
                    certificate: None,
                })
                .map_err(str::to_string),
        }
    }

    #[test]
    fn secrets_are_parsed_and_rated() {
        let secrets = [
            secret("api-tls", Some(fixture("rsa2048"))),
            secret("old-tls", Some(fixture("rsa1024"))),
            secret("broken", Some(b"nope".to_vec())),
            secret("empty", None),
        ];
        let findings = analyse_secrets(&secrets, NOW, Duration::days(30));
        let risks: Vec<String> = findings
            .iter()
            .map(|f| {
                f.outcome
                    .as_ref()
                    .map(|(_, a)| a.to_string())
                    .unwrap_or_else(|e| e.clone())
            })
            .collect();
        assert_eq!(
            risks,
            [
                "MEDIUM",
                "HIGH (RSA < 2048)",
                "no CERTIFICATE block found",
                "no tls.crt"
            ]
        );
    }

    #[test]
    fn score_counts_only_reachable_endpoints() {
        let mut report = ScanReport::default();
        assert_eq!(report.score(), None);
        report.endpoints = vec![
            endpoint("a", Ok(("X25519MLKEM768", true))),
            endpoint("b", Ok(("X25519", false))),
            endpoint("c", Ok(("X25519", false))),
            endpoint("d", Err("timeout")),
        ];
        assert_eq!(report.score(), Some(33));
    }

    #[test]
    fn classical_key_exchange_is_high_risk() {
        let classical = endpoint("a", Ok(("X25519", false))).outcome.unwrap();
        assert_eq!(assess_endpoint(&classical).risk, Risk::High);
        let hybrid = endpoint("a", Ok(("X25519MLKEM768", true))).outcome.unwrap();
        assert_eq!(assess_endpoint(&hybrid).risk, Risk::Low);
    }

    #[test]
    fn detects_multiple_namespaces() {
        let mut report = ScanReport {
            endpoints: vec![endpoint("a", Err("x"))],
            ..Default::default()
        };
        assert!(!report.is_multi_namespace());
        report.certificates = analyse_secrets(&[secret("s", None)], NOW, Duration::ZERO);
        report.certificates[0].namespace = "other".into();
        assert!(report.is_multi_namespace());
    }
}
