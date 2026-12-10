//! `kubectl pqc-scan`: command-line entry point.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use clap::Parser;
use time::{Duration, OffsetDateTime};

use pqc_scan::k8s::{self, Scope};
use pqc_scan::scan::{EndpointFinding, ScanReport, analyse_secrets};
use pqc_scan::{cbom, probe, report};

/// Find cryptography in a live Kubernetes cluster that quantum computers will break.
#[derive(Debug, Parser)]
#[command(name = "kubectl pqc-scan", version, about)]
struct Args {
    /// Namespace to scan (default: the current context's namespace).
    #[arg(short, long, conflicts_with = "all_namespaces")]
    namespace: Option<String>,

    /// Scan every namespace.
    #[arg(short = 'A', long)]
    all_namespaces: bool,

    /// Kubeconfig context to use.
    #[arg(long)]
    context: Option<String>,

    /// Path to the kubeconfig file (default: $KUBECONFIG or ~/.kube/config).
    #[arg(long)]
    kubeconfig: Option<PathBuf>,

    /// Where to write the CycloneDX CBOM (default: cbom-<namespace>.json).
    #[arg(long, value_name = "FILE")]
    cbom: Option<PathBuf>,

    /// Do not write a CBOM file.
    #[arg(long, conflicts_with = "cbom")]
    no_cbom: bool,

    /// Do not read Secrets (for when you may not, or should not, read private keys).
    #[arg(long)]
    skip_secrets: bool,

    /// Do not connect to Ingress hosts.
    #[arg(long)]
    skip_endpoints: bool,

    /// Connection and handshake timeout per endpoint, in seconds.
    #[arg(long, default_value_t = 5)]
    timeout: u64,

    /// Number of endpoints probed at the same time.
    #[arg(long, default_value_t = 16)]
    parallelism: usize,

    /// Flag certificates expiring within this many days.
    #[arg(long, default_value_t = 30)]
    expiry_warning_days: i64,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let message = format!("{e:#}").replace(|c: char| c.is_control(), "?");
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<()> {
    let (client, default_namespace) = k8s::connect(args.kubeconfig.as_deref(), args.context.clone()).await?;
    let scope = match (args.all_namespaces, args.namespace) {
        (true, _) => Scope::AllNamespaces,
        (false, Some(ns)) => Scope::Namespace(ns),
        (false, None) => Scope::Namespace(default_namespace),
    };
    let scope_name = match &scope {
        Scope::Namespace(ns) => ns.clone(),
        Scope::AllNamespaces => "all namespaces".into(),
    };
    let mut report = ScanReport {
        scope: scope_name.clone(),
        ..Default::default()
    };

    if !args.skip_secrets {
        let secrets = k8s::list_tls_secrets(&client, &scope)
            .await
            .context("hint: use --skip-secrets to scan endpoints only")?;
        report.certificates = analyse_secrets(
            &secrets,
            OffsetDateTime::now_utc(),
            Duration::days(args.expiry_warning_days),
        );
    }

    if !args.skip_endpoints {
        let endpoints = k8s::list_endpoints(&client, &scope).await?;
        let timeout = StdDuration::from_secs(args.timeout);
        let parallelism = args.parallelism;
        report.endpoints = tokio::task::spawn_blocking(move || {
            let results = probe::probe_all(&endpoints, timeout, parallelism);
            endpoints
                .into_iter()
                .zip(results)
                .map(|(endpoint, r)| EndpointFinding {
                    endpoint,
                    outcome: r.map_err(|e| format!("{e:#}")),
                })
                .collect()
        })
        .await?;
    }

    print!("{}", report::render(&report));

    if !args.no_cbom {
        let path = args
            .cbom
            .unwrap_or_else(|| PathBuf::from(format!("cbom-{}.json", scope_name.replace(' ', "-"))));
        let bom = cbom::build(&report, uuid::Uuid::new_v4(), OffsetDateTime::now_utc());
        std::fs::write(&path, serde_json::to_string_pretty(&bom)? + "\n")
            .with_context(|| format!("writing {}", path.display()))?;
        println!("CBOM written to {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Args::command().debug_assert();
    }

    #[test]
    fn namespace_flags_are_exclusive() {
        assert!(Args::try_parse_from(["pqc-scan", "-n", "a", "-A"]).is_err());
        let args = Args::try_parse_from(["pqc-scan", "-n", "payments", "--no-cbom"]).unwrap();
        assert_eq!(args.namespace.as_deref(), Some("payments"));
    }
}
