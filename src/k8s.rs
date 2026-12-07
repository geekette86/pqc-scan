//! Read-only discovery of TLS material in the cluster.
//!
//! Conversions from Kubernetes objects are plain functions so they can be tested without a cluster;
//! only the `list_*` functions talk to the API server.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ListParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Client, Config};
use serde::de::DeserializeOwned;

/// Annotation cert-manager puts on every Secret it manages. Reading it avoids depending on
/// cert-manager's CRDs (and needing RBAC for them).
pub const CERT_MANAGER_ANNOTATION: &str = "cert-manager.io/certificate-name";

/// Which namespaces to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Namespace(String),
    AllNamespaces,
}

/// A `kubernetes.io/tls` Secret. Only `tls.crt` is kept: the private key is never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSecret {
    pub namespace: String,
    pub name: String,
    pub cert_manager_certificate: Option<String>,
    pub tls_crt: Option<Vec<u8>>,
}

/// A TLS host to probe, from an Ingress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub namespace: String,
    pub ingress: String,
    /// Sent as SNI, and used as the address of last resort.
    pub host: String,
    pub port: u16,
    /// Load-balancer IPs or hostnames from the Ingress status, tried before `host`: the host name
    /// often does not resolve from the machine running the scan.
    pub addresses: Vec<String>,
}

pub fn tls_secret_from(secret: &Secret) -> TlsSecret {
    let meta = &secret.metadata;
    TlsSecret {
        namespace: meta.namespace.clone().unwrap_or_default(),
        name: meta.name.clone().unwrap_or_default(),
        cert_manager_certificate: meta
            .annotations
            .as_ref()
            .and_then(|a| a.get(CERT_MANAGER_ANNOTATION))
            .cloned(),
        tls_crt: secret
            .data
            .as_ref()
            .and_then(|d| d.get("tls.crt"))
            .map(|b| b.0.clone()),
    }
}

/// One endpoint per distinct host named in the Ingress (TLS section first, then rules).
pub fn endpoints_from(ingress: &Ingress) -> Vec<Endpoint> {
    let spec = ingress.spec.as_ref();
    let tls_hosts = spec
        .and_then(|s| s.tls.as_ref())
        .into_iter()
        .flatten()
        .flat_map(|t| t.hosts.iter().flatten());
    let rule_hosts = spec
        .and_then(|s| s.rules.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|r| r.host.as_ref());

    let addresses: Vec<String> = ingress
        .status
        .as_ref()
        .and_then(|s| s.load_balancer.as_ref())
        .and_then(|lb| lb.ingress.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|lb| lb.ip.clone().or_else(|| lb.hostname.clone()))
        .collect();

    let mut seen = HashSet::new();
    tls_hosts
        .chain(rule_hosts)
        .filter(|host| seen.insert(host.as_str()))
        .map(|host| Endpoint {
            namespace: ingress.metadata.namespace.clone().unwrap_or_default(),
            ingress: ingress.metadata.name.clone().unwrap_or_default(),
            host: host.clone(),
            port: 443,
            addresses: addresses.clone(),
        })
        .collect()
}

/// Keeps the first endpoint for each host: several Ingresses often share one host.
pub fn dedupe_by_host(endpoints: Vec<Endpoint>) -> Vec<Endpoint> {
    let mut seen = HashSet::new();
    endpoints
        .into_iter()
        .filter(|e| seen.insert((e.host.clone(), e.port)))
        .collect()
}

/// Builds a client the way kubectl does: `--kubeconfig`, then `$KUBECONFIG` / `~/.kube/config`,
/// then the in-cluster service account. Returns the client and the context's default namespace.
pub async fn connect(kubeconfig: Option<&Path>, context: Option<String>) -> Result<(Client, String)> {
    let options = KubeConfigOptions {
        context,
        ..Default::default()
    };
    let config = match kubeconfig {
        Some(path) => {
            let file = Kubeconfig::read_from(path).with_context(|| format!("reading {}", path.display()))?;
            Config::from_custom_kubeconfig(file, &options).await?
        }
        None if options.context.is_some() => Config::from_kubeconfig(&options).await?,
        None => Config::infer().await?,
    };
    let namespace = config.default_namespace.clone();
    Ok((Client::try_from(config)?, namespace))
}

pub async fn list_tls_secrets(client: &Client, scope: &Scope) -> Result<Vec<TlsSecret>> {
    let params = ListParams::default().fields("type=kubernetes.io/tls");
    let secrets: Vec<Secret> = list_all(api(client, scope), params)
        .await
        .context("listing TLS Secrets")?;
    Ok(secrets.iter().map(tls_secret_from).collect())
}

pub async fn list_endpoints(client: &Client, scope: &Scope) -> Result<Vec<Endpoint>> {
    let ingresses: Vec<Ingress> = list_all(api(client, scope), ListParams::default())
        .await
        .context("listing Ingresses")?;
    Ok(dedupe_by_host(
        ingresses.iter().flat_map(endpoints_from).collect(),
    ))
}

fn api<K>(client: &Client, scope: &Scope) -> Api<K>
where
    K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
    K::DynamicType: Default,
{
    match scope {
        Scope::Namespace(ns) => Api::namespaced(client.clone(), ns),
        Scope::AllNamespaces => Api::all(client.clone()),
    }
}

/// Lists every object, 500 per page, so large clusters don't time out.
async fn list_all<K>(api: Api<K>, params: ListParams) -> Result<Vec<K>>
where
    K: kube::Resource + Clone + DeserializeOwned + std::fmt::Debug,
{
    let mut params = params.limit(500);
    let mut items = Vec::new();
    loop {
        let page = api.list(&params).await?;
        items.extend(page.items);
        match page.metadata.continue_.filter(|c| !c.is_empty()) {
            Some(token) => params = params.continue_token(&token),
            None => return Ok(items),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::ByteString;
    use k8s_openapi::api::networking::v1::{
        IngressLoadBalancerIngress, IngressLoadBalancerStatus, IngressRule, IngressSpec, IngressStatus,
        IngressTLS,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn meta(name: &str) -> ObjectMeta {
        ObjectMeta {
            name: Some(name.into()),
            namespace: Some("payments".into()),
            ..Default::default()
        }
    }

    #[test]
    fn secret_keeps_certificate_and_cert_manager_owner_but_not_key() {
        let mut m = meta("api-tls");
        m.annotations = Some([(CERT_MANAGER_ANNOTATION.to_string(), "api".to_string())].into());
        let secret = Secret {
            metadata: m,
            type_: Some("kubernetes.io/tls".into()),
            data: Some(
                [
                    ("tls.crt".to_string(), ByteString(b"CERT".to_vec())),
                    ("tls.key".into(), ByteString(b"KEY".to_vec())),
                ]
                .into(),
            ),
            ..Default::default()
        };
        assert_eq!(
            tls_secret_from(&secret),
            TlsSecret {
                namespace: "payments".into(),
                name: "api-tls".into(),
                cert_manager_certificate: Some("api".into()),
                tls_crt: Some(b"CERT".to_vec()),
            }
        );
    }

    #[test]
    fn secret_without_data_has_no_certificate() {
        let secret = Secret {
            metadata: meta("empty"),
            ..Default::default()
        };
        assert_eq!(tls_secret_from(&secret).tls_crt, None);
    }

    fn ingress(tls: &[&str], rules: &[&str], lb: Vec<IngressLoadBalancerIngress>) -> Ingress {
        Ingress {
            metadata: meta("web"),
            spec: Some(IngressSpec {
                tls: Some(vec![IngressTLS {
                    hosts: Some(tls.iter().map(|h| h.to_string()).collect()),
                    secret_name: None,
                }]),
                rules: Some(
                    rules
                        .iter()
                        .map(|h| IngressRule {
                            host: Some(h.to_string()),
                            http: None,
                        })
                        .collect(),
                ),
                ..Default::default()
            }),
            status: Some(IngressStatus {
                load_balancer: Some(IngressLoadBalancerStatus { ingress: Some(lb) }),
            }),
        }
    }

    #[test]
    fn ingress_hosts_are_deduplicated_and_use_load_balancer_addresses() {
        let lb = vec![
            IngressLoadBalancerIngress {
                ip: Some("10.0.0.1".into()),
                ..Default::default()
            },
            IngressLoadBalancerIngress {
                hostname: Some("lb.aws.example".into()),
                ..Default::default()
            },
        ];
        let endpoints = endpoints_from(&ingress(
            &["api.example.com"],
            &["api.example.com", "web.example.com"],
            lb,
        ));
        let hosts: Vec<_> = endpoints.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(hosts, ["api.example.com", "web.example.com"]);
        assert_eq!(endpoints[0].addresses, ["10.0.0.1", "lb.aws.example"]);
        assert_eq!((endpoints[0].port, endpoints[0].ingress.as_str()), (443, "web"));
    }

    #[test]
    fn ingress_without_hosts_has_no_endpoints() {
        assert!(endpoints_from(&Ingress::default()).is_empty());
    }

    #[test]
    fn duplicate_hosts_across_ingresses_are_dropped() {
        let a = endpoints_from(&ingress(&["a.example.com"], &[], vec![]));
        let b = endpoints_from(&ingress(&["a.example.com", "b.example.com"], &[], vec![]));
        let hosts: Vec<_> = dedupe_by_host([a, b].concat())
            .into_iter()
            .map(|e| e.host)
            .collect();
        assert_eq!(hosts, ["a.example.com", "b.example.com"]);
    }
}
