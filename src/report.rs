//! Renders a scan as the terminal report.

use std::fmt::Write;

use time::macros::format_description;

use crate::scan::{ScanReport, assess_endpoint};

pub fn render(report: &ScanReport) -> String {
    let with_ns = report.is_multi_namespace();
    let mut out = String::new();

    let certificates = report.certificates.iter().map(|c| {
        let cells = match &c.outcome {
            Ok((cert, assessment)) => vec![
                c.name.clone(),
                cert.key.family().to_string(),
                cert.key.size(),
                date(cert.not_after),
                assessment.to_string(),
            ],
            Err(e) => vec![
                c.name.clone(),
                "-".into(),
                "-".into(),
                "-".into(),
                format!("ERROR ({e})"),
            ],
        };
        (c.namespace.clone(), cells)
    });
    let headers = ["NAME", "ALGO", "SIZE", "EXPIRES", "PQC RISK"];
    section(
        &mut out,
        "CERTIFICATES",
        &headers,
        certificates,
        with_ns,
        "No TLS Secrets found.",
    );

    let endpoints = report.endpoints.iter().map(|e| {
        let host = e.endpoint.host.clone();
        let cells = match &e.outcome {
            Ok(probe) => vec![
                host,
                probe.key_exchange.clone(),
                probe
                    .certificate
                    .as_ref()
                    .map_or("-".into(), |c| c.key.display_name()),
                if probe.pqc_ready {
                    "YES".into()
                } else {
                    format!("NO ({})", assess_endpoint(probe).risk)
                },
            ],
            Err(error) => vec![host, "-".into(), "-".into(), format!("ERROR ({error})")],
        };
        (e.endpoint.namespace.clone(), cells)
    });
    let headers = ["HOST", "KEY EXCHANGE", "CERT", "PQC READY"];
    section(
        &mut out,
        "ENDPOINTS",
        &headers,
        endpoints,
        with_ns,
        "No Ingress hosts found.",
    );

    match report.score() {
        Some(score) => {
            let reachable: Vec<_> = report
                .endpoints
                .iter()
                .filter_map(|e| e.outcome.as_ref().ok())
                .collect();
            let ready = reachable.iter().filter(|p| p.pqc_ready).count();
            let _ = writeln!(
                out,
                "SCORE: {score}% PQC-ready ({ready} of {} reachable endpoints)",
                reachable.len()
            );
        }
        None => out.push_str("SCORE: n/a (no endpoint could be probed)\n"),
    }
    out
}

/// Writes a titled table; rows are `(namespace, cells)` and the namespace becomes a column only
/// when the scan spans several namespaces.
fn section(
    out: &mut String,
    title: &str,
    headers: &[&str],
    rows: impl Iterator<Item = (String, Vec<String>)>,
    with_ns: bool,
    empty: &str,
) {
    let header = (
        "NAMESPACE".to_string(),
        headers.iter().map(|h| h.to_string()).collect(),
    );
    let rows: Vec<Vec<String>> = std::iter::once(header)
        .chain(rows)
        .map(|(ns, cells)| {
            if with_ns {
                std::iter::once(ns).chain(cells).collect()
            } else {
                cells
            }
        })
        .collect();

    let _ = writeln!(out, "{title}");
    if rows.len() == 1 {
        let _ = writeln!(out, "{empty}");
    } else {
        out.push_str(&table(rows));
    }
    out.push('\n');
}

/// Left-aligned columns separated by two spaces, like `kubectl get`.
fn table(rows: Vec<Vec<String>>) -> String {
    let rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|row| row.iter().map(|c| printable(c)).collect())
        .collect();
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|i| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| c.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in rows {
        let line: Vec<String> = row
            .iter()
            .zip(&widths)
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// Values come from the cluster: replace control characters so none can drive the terminal
/// (ANSI escape sequences, carriage returns hiding a row...).
fn printable(cell: &str) -> String {
    cell.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn date(t: time::OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::analyse_secrets;
    use crate::scan::tests::{NOW, endpoint, fixture, secret};
    use time::Duration;

    #[test]
    fn renders_the_full_report() {
        let report = ScanReport {
            scope: "payments".into(),
            certificates: analyse_secrets(
                &[
                    secret("api-tls", Some(fixture("rsa2048"))),
                    secret("broken", None),
                ],
                NOW,
                Duration::days(30),
            ),
            endpoints: vec![
                endpoint("api.example.com", Ok(("X25519", false))),
                endpoint("web.example.com", Ok(("X25519MLKEM768", true))),
                endpoint("old.example.com", Err("connection refused")),
            ],
        };
        let expires = date(report.certificates[0].outcome.as_ref().unwrap().0.not_after);
        let expected = format!(
            "\
CERTIFICATES
NAME     ALGO  SIZE  EXPIRES     PQC RISK
api-tls  RSA   2048  {expires}  MEDIUM
broken   -     -     -           ERROR (no tls.crt)

ENDPOINTS
HOST             KEY EXCHANGE    CERT  PQC READY
api.example.com  X25519          -     NO (HIGH)
web.example.com  X25519MLKEM768  -     YES
old.example.com  -               -     ERROR (connection refused)

SCORE: 50% PQC-ready (1 of 2 reachable endpoints)
"
        );
        assert_eq!(render(&report), expected);
    }

    #[test]
    fn control_characters_cannot_reach_the_terminal() {
        let report = ScanReport {
            endpoints: vec![endpoint("evil\x1b[2J\rhost", Err("bad\nline"))],
            ..Default::default()
        };
        let out = render(&report);
        assert!(out.contains("evil?[2J?host"));
        assert!(out.contains("ERROR (bad?line)"));
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn empty_scan_says_so() {
        let out = render(&ScanReport::default());
        assert!(out.contains("No TLS Secrets found."));
        assert!(out.contains("No Ingress hosts found."));
        assert!(out.ends_with("SCORE: n/a (no endpoint could be probed)\n"));
    }

    #[test]
    fn namespace_column_appears_across_namespaces() {
        let mut other = endpoint("b.example.com", Ok(("X25519", false)));
        other.endpoint.namespace = "shop".into();
        let report = ScanReport {
            endpoints: vec![endpoint("a.example.com", Err("x")), other],
            ..Default::default()
        };
        let out = render(&report);
        assert!(out.contains("NAMESPACE  HOST"));
        assert!(out.contains("shop       b.example.com"));
    }
}
