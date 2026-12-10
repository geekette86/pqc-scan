//! Probes real TLS servers started on localhost: one with post-quantum key exchange, one without.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqc_scan::k8s::Endpoint;
use pqc_scan::probe::{CLASSICAL_GROUPS, probe, probe_all};
use rustls::crypto::{SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Starts a TLS server for `localhost` on a random port and returns that port.
fn start_server(groups: Option<&[&'static dyn SupportedKxGroup]>) -> u16 {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert = CertificateDer::from(cert.der().to_vec());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

    let mut provider = aws_lc_rs::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups.to_vec();
    }
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], private_key)
        .unwrap();
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (Ok(mut stream), config) = (stream, config.clone()) else {
                continue;
            };
            std::thread::spawn(move || {
                let mut conn = ServerConnection::new(config).unwrap();
                // Errors are expected: the probe aborts handshakes that offer the wrong groups.
                while conn.complete_io(&mut stream).is_ok() {
                    if conn.reader().read(&mut [0; 64]).is_ok_and(|n| n == 0) {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn endpoint(port: u16, addresses: &[&str]) -> Endpoint {
    Endpoint {
        namespace: "test".into(),
        ingress: "test".into(),
        host: "localhost".into(),
        port,
        addresses: addresses.iter().map(|a| a.to_string()).collect(),
    }
}

#[test]
fn server_with_ml_kem_is_pqc_ready() {
    let port = start_server(None); // rustls defaults include X25519MLKEM768
    let result = probe(&endpoint(port, &["127.0.0.1"]), TIMEOUT).unwrap();
    assert!(result.pqc_ready);
    assert_eq!(result.key_exchange, "X25519MLKEM768");
    assert_eq!(result.tls_version, "TLS 1.3");
    let cert = result.certificate.expect("served certificate is parsed");
    assert_eq!(cert.key.display_name(), "ECDSA-P-256");
}

#[test]
fn classical_only_server_is_not_pqc_ready() {
    let port = start_server(Some(CLASSICAL_GROUPS));
    let result = probe(&endpoint(port, &["127.0.0.1"]), TIMEOUT).unwrap();
    assert!(!result.pqc_ready);
    assert_eq!(result.key_exchange, "X25519");
}

#[test]
fn falls_back_to_the_host_name_when_load_balancer_is_unreachable() {
    let port = start_server(None);
    // Nothing listens on 127.0.0.2: the probe must then resolve "localhost".
    let result = probe(&endpoint(port, &["127.0.0.2"]), TIMEOUT).unwrap();
    assert!(result.address.ip().is_loopback());
    assert!(result.pqc_ready);
}

#[test]
fn unreachable_and_wildcard_endpoints_are_errors() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(probe(&endpoint(closed, &[]), TIMEOUT).is_err());

    let mut wildcard = endpoint(443, &[]);
    wildcard.host = "*.example.com".into();
    assert!(
        probe(&wildcard, TIMEOUT)
            .unwrap_err()
            .to_string()
            .contains("wildcard")
    );
}

#[test]
fn probe_all_keeps_input_order() {
    let pq = start_server(None);
    let classical = start_server(Some(CLASSICAL_GROUPS));
    let endpoints = [
        endpoint(classical, &[]),
        endpoint(pq, &[]),
        endpoint(classical, &[]),
    ];
    let ready: Vec<bool> = probe_all(&endpoints, TIMEOUT, 2)
        .into_iter()
        .map(|r| r.unwrap().pqc_ready)
        .collect();
    assert_eq!(ready, [false, true, false]);
}

#[test]
fn a_server_trickling_bytes_cannot_stall_the_probe() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                // A TLS record header announcing 16 KiB, then one byte every 100 ms: each read
                // succeeds well within the timeout, but the record would take ~27 minutes.
                let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
                while stream.write_all(&[0]).is_ok() {
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
    });
    let start = Instant::now();
    let error = probe(&endpoint(port, &["127.0.0.1"]), Duration::from_secs(1)).unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "took {:?}",
        start.elapsed()
    );
    assert!(format!("{error:#}").contains("timed out"), "{error:#}");
}
