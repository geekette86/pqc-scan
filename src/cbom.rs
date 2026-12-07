//! CycloneDX 1.6 CBOM (Cryptography Bill of Materials), the format CBOMkit reads.
//!
//! Certificates and TLS endpoints become `cryptographic-asset` components that reference shared
//! algorithm components through `bom-ref`s.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::certs::{CertInfo, KeyAlgorithm};
use crate::scan::{ScanReport, assess_endpoint};

pub const SPEC_VERSION: &str = "1.6";
const TOOL: &str = "kubectl-pqc_scan";

/// Builds the CBOM. `serial` and `timestamp` are parameters so the output is reproducible in tests.
pub fn build(report: &ScanReport, serial: Uuid, timestamp: OffsetDateTime) -> Value {
    let mut algorithms = BTreeMap::new();
    let mut components = Vec::new();

    for finding in &report.certificates {
        let Ok((cert, assessment)) = &finding.outcome else {
            continue;
        };
        let mut properties = vec![
            prop("namespace", &finding.namespace),
            prop("secret", &finding.name),
            prop("risk", &assessment.to_string()),
        ];
        if let Some(owner) = &finding.cert_manager_certificate {
            properties.push(prop("certManagerCertificate", owner));
        }
        let bom_ref = format!("secret:{}/{}", finding.namespace, finding.name);
        components.push(certificate(
            &bom_ref,
            &finding.name,
            cert,
            &mut algorithms,
            properties,
        ));
    }

    for finding in &report.endpoints {
        let Ok(probe) = &finding.outcome else { continue };
        let ep = &finding.endpoint;
        let bom_ref = format!("endpoint:{}/{}:{}", ep.namespace, ep.host, ep.port);
        let mut refs = vec![algorithm(
            &mut algorithms,
            key_exchange_algorithm(&probe.key_exchange),
        )];
        if let Some(cert) = &probe.certificate {
            let cert_ref = format!("{bom_ref}/certificate");
            let properties = vec![prop("namespace", &ep.namespace), prop("host", &ep.host)];
            components.push(certificate(
                &cert_ref,
                &ep.host,
                cert,
                &mut algorithms,
                properties,
            ));
            refs.push(cert_ref);
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": ep.host,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": probe.tls_version.trim_start_matches("TLS "),
                    "cryptoRefArray": refs,
                },
            },
            "properties": [
                prop("namespace", &ep.namespace),
                prop("ingress", &ep.ingress),
                prop("keyExchange", &probe.key_exchange),
                prop("pqcReady", &probe.pqc_ready.to_string()),
                prop("risk", &assess_endpoint(probe).to_string()),
            ],
        }));
    }

    components.extend(algorithms.into_values());
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial.urn().to_string(),
        "version": 1,
        "metadata": {
            "timestamp": rfc3339(timestamp),
            "tools": { "components": [{ "type": "application", "name": TOOL, "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "platform", "name": format!("kubernetes: {}", report.scope) },
        },
        "components": components,
    })
}

fn certificate(
    bom_ref: &str,
    name: &str,
    cert: &CertInfo,
    algorithms: &mut BTreeMap<String, Value>,
    properties: Vec<Value>,
) -> Value {
    let level = quantum_level(&cert.key);
    let key_ref = algorithm(
        algorithms,
        Algorithm {
            name: cert.key.display_name(),
            oid: Some(cert.key_oid.clone()),
            primitive: "signature",
            functions: &["sign", "verify"],
            parameter_set: Some(cert.key.size()).filter(|s| s != "-"),
            quantum_level: level,
        },
    );
    let signature_ref = algorithm(
        algorithms,
        Algorithm {
            name: cert.signature_algorithm.clone(),
            oid: Some(cert.signature_oid.clone()),
            primitive: "signature",
            functions: &["sign", "verify"],
            parameter_set: None,
            quantum_level: level,
        },
    );
    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": cert.subject,
                "issuerName": cert.issuer,
                "notValidBefore": rfc3339(cert.not_before),
                "notValidAfter": rfc3339(cert.not_after),
                "signatureAlgorithmRef": signature_ref,
                "subjectPublicKeyRef": key_ref,
                "certificateFormat": "X.509",
                "certificateExtension": "crt",
            },
        },
        "properties": properties,
    })
}

struct Algorithm {
    name: String,
    oid: Option<String>,
    primitive: &'static str,
    functions: &'static [&'static str],
    parameter_set: Option<String>,
    quantum_level: u8,
}

/// Registers an algorithm component once and returns its `bom-ref`.
fn algorithm(algorithms: &mut BTreeMap<String, Value>, alg: Algorithm) -> String {
    let bom_ref = format!("algorithm:{}", alg.name);
    algorithms.entry(bom_ref.clone()).or_insert_with(|| {
        let mut properties = json!({
            "primitive": alg.primitive,
            "cryptoFunctions": alg.functions,
            "nistQuantumSecurityLevel": alg.quantum_level,
        });
        if let Some(set) = alg.parameter_set {
            properties["parameterSetIdentifier"] = json!(set);
        }
        let mut crypto = json!({ "assetType": "algorithm", "algorithmProperties": properties });
        if let Some(oid) = alg.oid {
            crypto["oid"] = json!(oid);
        }
        json!({ "type": "cryptographic-asset", "bom-ref": bom_ref, "name": alg.name, "cryptoProperties": crypto })
    });
    bom_ref
}

/// Key exchange groups as named by rustls: `X25519MLKEM768`, `secp256r1`, `MLKEM1024`...
fn key_exchange_algorithm(group: &str) -> Algorithm {
    let post_quantum = group.contains("MLKEM");
    Algorithm {
        name: group.to_string(),
        oid: None,
        primitive: if post_quantum { "kem" } else { "key-agree" },
        functions: if post_quantum {
            &["encapsulate", "decapsulate"]
        } else {
            &["keygen"]
        },
        parameter_set: None,
        quantum_level: match (post_quantum, group.contains("1024")) {
            (false, _) => 0,
            (true, false) => 3,
            (true, true) => 5,
        },
    }
}

/// NIST PQC security category (1-5); 0 means broken by a quantum computer.
fn quantum_level(key: &KeyAlgorithm) -> u8 {
    match key {
        KeyAlgorithm::PostQuantum { parameter_set, .. } => match *parameter_set {
            "44" => 2,
            "65" => 3,
            "87" => 5,
            set if set.contains("128") => 1,
            set if set.contains("192") => 3,
            _ => 5,
        },
        _ => 0,
    }
}

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": format!("pqc-scan:{name}"), "value": value })
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::analyse_secrets;
    use crate::scan::tests::{NOW, endpoint, fixture, secret};
    use std::collections::HashSet;
    use time::Duration;

    fn sample() -> Value {
        let mut endpoints = vec![
            endpoint("api.example.com", Ok(("X25519", false))),
            endpoint("web.example.com", Ok(("X25519MLKEM768", true))),
            endpoint("down.example.com", Err("timeout")),
        ];
        let served = crate::certs::parse_pem(&fixture("ec-p256")).unwrap();
        endpoints[1].outcome.as_mut().unwrap().certificate = Some(served);
        let report = ScanReport {
            scope: "payments".into(),
            certificates: analyse_secrets(
                &[
                    secret("api-tls", Some(fixture("rsa2048"))),
                    secret("other-tls", Some(fixture("rsa2048"))),
                ],
                NOW,
                Duration::days(30),
            ),
            endpoints,
        };
        build(&report, Uuid::nil(), NOW)
    }

    fn component<'a>(bom: &'a Value, bom_ref: &str) -> &'a Value {
        bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == bom_ref)
            .unwrap()
    }

    #[test]
    fn has_cyclonedx_header() {
        let bom = sample();
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(
            bom["serialNumber"],
            "urn:uuid:00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(bom["metadata"]["timestamp"], "2026-12-07T00:00:00Z");
    }

    #[test]
    fn every_reference_resolves_and_bom_refs_are_unique() {
        let bom = sample();
        let components = bom["components"].as_array().unwrap();
        let refs: Vec<&str> = components
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        assert_eq!(
            refs.len(),
            refs.iter().collect::<HashSet<_>>().len(),
            "duplicate bom-ref"
        );

        let mut used = Vec::new();
        for c in components {
            let crypto = &c["cryptoProperties"];
            if let Some(cert) = crypto.get("certificateProperties") {
                used.push(cert["signatureAlgorithmRef"].as_str().unwrap());
                used.push(cert["subjectPublicKeyRef"].as_str().unwrap());
            }
            if let Some(p) = crypto.get("protocolProperties") {
                used.extend(
                    p["cryptoRefArray"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r.as_str().unwrap()),
                );
            }
        }
        assert!(!used.is_empty());
        for r in used {
            assert!(refs.contains(&r), "dangling reference {r}");
        }
    }

    #[test]
    fn describes_certificates() {
        let bom = sample();
        let cert = &component(&bom, "secret:payments/api-tls")["cryptoProperties"];
        assert_eq!(cert["assetType"], "certificate");
        assert_eq!(
            cert["certificateProperties"]["subjectPublicKeyRef"],
            "algorithm:RSA-2048"
        );
        let rsa = &component(&bom, "algorithm:RSA-2048")["cryptoProperties"];
        assert_eq!(rsa["oid"], "1.2.840.113549.1.1.1");
        assert_eq!(rsa["algorithmProperties"]["parameterSetIdentifier"], "2048");
        assert_eq!(rsa["algorithmProperties"]["nistQuantumSecurityLevel"], 0);
    }

    #[test]
    fn describes_endpoints_and_skips_failed_probes() {
        let bom = sample();
        let web = component(&bom, "endpoint:payments/web.example.com:443");
        let protocol = &web["cryptoProperties"]["protocolProperties"];
        assert_eq!(protocol["version"], "1.3");
        assert_eq!(
            protocol["cryptoRefArray"],
            json!([
                "algorithm:X25519MLKEM768",
                "endpoint:payments/web.example.com:443/certificate"
            ])
        );
        let kem = &component(&bom, "algorithm:X25519MLKEM768")["cryptoProperties"]["algorithmProperties"];
        assert_eq!(
            (
                kem["primitive"].as_str(),
                kem["nistQuantumSecurityLevel"].as_u64()
            ),
            (Some("kem"), Some(3))
        );
        let x25519 = &component(&bom, "algorithm:X25519")["cryptoProperties"]["algorithmProperties"];
        assert_eq!(x25519["primitive"], "key-agree");
        assert!(!bom.to_string().contains("down.example.com"));
    }

    #[test]
    fn quantum_levels_follow_nist_categories() {
        let pq = |parameter_set| KeyAlgorithm::PostQuantum {
            family: "X",
            parameter_set,
        };
        assert_eq!(quantum_level(&pq("44")), 2);
        assert_eq!(quantum_level(&pq("87")), 5);
        assert_eq!(quantum_level(&pq("SHA2-128s")), 1);
        assert_eq!(quantum_level(&KeyAlgorithm::Rsa { bits: 4096 }), 0);
    }
}
