use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::Mutex;

use crate::utils::domain::{is_forbidden_hostname, is_forbidden_ip};

/// A reqwest DNS resolver that refuses non-public destinations by default.
///
/// The resolver re-validates every connection, including redirect destinations
/// and connections made after DNS rebinding.
#[derive(Debug, Clone)]
pub struct SafeResolver {
    allow_private: bool,
}

impl SafeResolver {
    pub fn new(allow_private: bool) -> Self {
        Self { allow_private }
    }
}

impl Resolve for SafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        Box::pin(async move {
            let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !allow_private && is_forbidden_ip(ip) {
                    return Err(resolver_error(format!(
                        "refusing to contact non-public address {ip}"
                    )));
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            if !allow_private && is_forbidden_hostname(&host) {
                return Err(resolver_error(format!(
                    "refusing to resolve local or special-use hostname {host}"
                )));
            }
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|error| {
                    resolver_error(format!("DNS lookup failed for {host}: {error}"))
                })?;
            let addresses: Vec<SocketAddr> = resolved.collect();
            if addresses.is_empty() {
                return Err(resolver_error(format!(
                    "DNS lookup returned no addresses for {host}"
                )));
            }
            if !allow_private {
                if let Some(ip) = addresses
                    .iter()
                    .map(SocketAddr::ip)
                    .find(|ip| is_forbidden_ip(*ip))
                {
                    return Err(resolver_error(format!(
                        "refusing to contact {host}: DNS resolved to non-public address {ip}"
                    )));
                }
            }
            let addrs: Addrs = Box::new(addresses.into_iter());
            Ok(addrs)
        })
    }
}

fn resolver_error(message: String) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::other(message))
}

/// Per-origin request pacing. The map is bounded by the number of origins that
/// were actually fetched.
#[derive(Debug, Default)]
pub struct HostGate {
    hosts: DashMap<String, Arc<Mutex<Instant>>>,
}

impl HostGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn acquire(&self, origin: &str, interval: Duration) {
        if interval.is_zero() {
            return;
        }
        let gate = self
            .hosts
            .entry(origin.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(Instant::now())))
            .clone();
        let mut next_allowed = gate.lock().await;
        let now = Instant::now();
        if *next_allowed > now {
            tokio::time::sleep(*next_allowed - now).await;
        }
        *next_allowed = Instant::now() + interval;
    }
}
