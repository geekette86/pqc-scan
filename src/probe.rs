//! Connects to TLS endpoints and records which key exchange they negotiate.
//!
//! Each endpoint gets up to two handshakes:
//! 1. offering only post-quantum groups: success means the server supports them;
//! 2. otherwise offering only classical groups, to report what it does use.
//!
//! The certificate is not verified: we measure the key exchange, not trust, and internal endpoints
//! often use private CAs. Handshake signatures are still checked, and no application data is sent.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ProtocolVersion, SignatureScheme};

use crate::certs::{self, CertInfo};
use crate::k8s::Endpoint;

/// Hybrid groups first: they are what browsers and servers deploy today.
pub const POST_QUANTUM_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
];
pub const CLASSICAL_GROUPS: &[&dyn SupportedKxGroup] =
    &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];

#[derive(Debug, Clone)]
pub struct ProbeResult {
    /// The address that accepted the connection.
    pub address: SocketAddr,
    /// `TLS 1.3` or `TLS 1.2`.
    pub tls_version: String,
    /// Negotiated group, e.g. `X25519MLKEM768` or `X25519`.
    pub key_exchange: String,
    pub pqc_ready: bool,
    /// The leaf certificate the server presented, when it could be parsed.
    pub certificate: Option<CertInfo>,
}

/// Probes one endpoint. Blocking: run it on a worker thread.
pub fn probe(endpoint: &Endpoint, timeout: Duration) -> Result<ProbeResult> {
    if endpoint.host.starts_with("*.") {
        bail!("wildcard host: no single name to connect to");
    }
    let server_name = ServerName::try_from(endpoint.host.clone()).context("invalid host name")?;
    let address = first_reachable(endpoint, timeout)?;

    match handshake(address, &server_name, POST_QUANTUM_GROUPS, timeout) {
        Ok(result) => Ok(result),
        Err(_) => handshake(address, &server_name, CLASSICAL_GROUPS, timeout),
    }
}

/// Probes endpoints in parallel, keeping their order in the result.
pub fn probe_all(endpoints: &[Endpoint], timeout: Duration, parallelism: usize) -> Vec<Result<ProbeResult>> {
    let next = Mutex::new(endpoints.iter().enumerate());
    let results = Mutex::new((0..endpoints.len()).map(|_| None).collect::<Vec<_>>());
    std::thread::scope(|scope| {
        for _ in 0..parallelism.clamp(1, endpoints.len().max(1)) {
            scope.spawn(|| {
                while let Some((i, endpoint)) = next.lock().unwrap().next() {
                    let result = probe(endpoint, timeout);
                    results.lock().unwrap()[i] = Some(result);
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|r| r.expect("every endpoint is probed"))
        .collect()
}

/// Load-balancer addresses first, then the host name itself.
fn first_reachable(endpoint: &Endpoint, timeout: Duration) -> Result<SocketAddr> {
    let mut last_error = anyhow!("no address to connect to");
    for candidate in endpoint.addresses.iter().chain(std::iter::once(&endpoint.host)) {
        let resolved = match (candidate.as_str(), endpoint.port).to_socket_addrs() {
            Ok(addrs) => addrs,
            Err(e) => {
                last_error = anyhow!("resolving {candidate}: {e}");
                continue;
            }
        };
        for addr in resolved {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(_) => return Ok(addr),
                Err(e) => last_error = anyhow!("connecting to {addr}: {e}"),
            }
        }
    }
    Err(last_error)
}

fn handshake(
    address: SocketAddr,
    server_name: &ServerName<'static>,
    groups: &[&'static dyn SupportedKxGroup],
    timeout: Duration,
) -> Result<ProbeResult> {
    let provider = Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    });
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
        .with_no_client_auth();

    let mut conn = ClientConnection::new(Arc::new(config), server_name.clone())?;
    let socket = TcpStream::connect_timeout(&address, timeout)?;
    let mut socket = DeadlineStream {
        inner: socket,
        deadline: Instant::now() + timeout,
    };
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).context("TLS handshake")?;
    }

    let group = conn
        .negotiated_key_exchange_group()
        .context("no key exchange negotiated")?
        .name();
    let tls_version = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        other => format!("{other:?}"),
    };
    let certificate = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|der| certs::parse_der(der).ok());

    conn.send_close_notify();
    let _ = conn.complete_io(&mut socket);

    Ok(ProbeResult {
        address,
        tls_version,
        key_exchange: format!("{group:?}"),
        pqc_ready: POST_QUANTUM_GROUPS.iter().any(|g| g.name() == group),
        certificate,
    })
}

/// A socket whose reads and writes fail once `deadline` passes, so a server that trickles bytes
/// cannot keep a handshake (and the scan) alive forever.
struct DeadlineStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.set_read_timeout(Some(self.remaining()?))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Accepts any certificate, but still verifies the handshake signatures made with it.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
