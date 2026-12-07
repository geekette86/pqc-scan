//! `kubectl pqc-scan`: find quantum-vulnerable cryptography in a live Kubernetes cluster.
//!
//! The library holds all the logic so it can be unit-tested without a cluster;
//! `main.rs` only wires the command line to it.

pub mod certs;
pub mod k8s;
pub mod probe;
pub mod risk;
