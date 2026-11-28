//! Protection réseau locale : filtre DNS/IOC et proxy HTTP CONNECT bloquant.
//!
//! Le proxy écoute uniquement sur 127.0.0.1. Il n'inspecte pas le contenu
//! TLS (pas de MITM) : il filtre les noms de domaine et relaye le flux.

pub mod contract_impl;
pub mod dns_server;

pub use contract_impl::ProxyConnectionSource;
pub use dns_server::{DnsBlockMode, DnsForwarder};

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::broadcast;
use uuid::Uuid;

use aegis_common::{AegisError, Direction, NetworkEvent, PolicyAction};

/// Filtre de domaines, format hosts ou une entrée par ligne.
#[derive(Debug, Default, Clone)]
pub struct DnsFilter {
    domains: Vec<String>,
    /// Domaines ajoutés à chaud via le contrat (`DnsFilterTrait::load`).
    dynamic: Arc<Mutex<Vec<String>>>,
}

impl DnsFilter {
    pub fn load(path: &Path) -> Result<Self, AegisError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path).map_err(AegisError::io)?;
        let mut domains = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let domain = if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") {
                line.split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_ascii_lowercase()
            } else {
                line.to_ascii_lowercase()
            };
            let domain = domain
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !valid_domain(&domain) {
                return Err(AegisError::config(format!("domaine invalide : {}", domain)));
            }
            domains.push(domain);
        }
        Ok(Self {
            domains,
            dynamic: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn len(&self) -> usize {
        self.domains.len() + self.dynamic_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Nombre de domaines ajoutés à chaud (contrat).
    fn dynamic_count(&self) -> usize {
        self.dynamic.lock().map(|list| list.len()).unwrap_or(0)
    }

    /// Correspondance exacte ou par suffixe (`ads.example.com` → `example.com`).
    pub fn is_blocked(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let statics = self.domains.iter();
        let dynamics = self
            .dynamic
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        statics
            .chain(dynamics.iter())
            .any(|blocked| matches_domain_entry(blocked, &domain))
    }
}

/// Une liste de blocage correspond si exacte, suffixe pointé, ou motif `*.`.
fn matches_domain_entry(blocked: &str, domain: &str) -> bool {
    domain == blocked
        || domain.ends_with(&format!(".{}", blocked))
        || (blocked.starts_with('*') && domain.ends_with(&blocked[1..]))
}

/// Indicateurs de compromission chargés depuis un fichier texte.
///
/// Format : `domain:exemple.com`, `ip:1.2.3.4`, `hash:<sha256>`.
#[derive(Debug, Default, Clone)]
pub struct IocMatcher {
    domains: Vec<String>,
    ips: Vec<String>,
    hashes: Vec<String>,
    /// IOC ajoutés à chaud via le contrat (`IocMatcherTrait::load`).
    extra_domains: Arc<Mutex<Vec<String>>>,
    extra_ips: Arc<Mutex<Vec<String>>>,
    extra_hashes: Arc<Mutex<Vec<String>>>,
}

impl IocMatcher {
    pub fn load(path: &Path) -> Result<Self, AegisError> {
        let mut matcher = Self::default();
        if !path.exists() {
            return Ok(matcher);
        }
        let content = fs::read_to_string(path).map_err(AegisError::io)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(value) = line.strip_prefix("domain:") {
                let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
                if !valid_domain(&domain) {
                    return Err(AegisError::config(format!(
                        "domaine IOC invalide : {}",
                        domain
                    )));
                }
                matcher.domains.push(domain);
            } else if let Some(value) = line.strip_prefix("ip:") {
                let ip = value.trim();
                if ip.parse::<IpAddr>().is_err() {
                    return Err(AegisError::config(format!(
                        "adresse IP IOC invalide : {}",
                        ip
                    )));
                }
                matcher.ips.push(ip.to_string());
            } else if let Some(value) = line.strip_prefix("hash:") {
                let hash = value.trim().to_ascii_lowercase();
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(AegisError::config("hash SHA-256 IOC invalide".to_string()));
                }
                matcher.hashes.push(hash);
            }
        }
        Ok(matcher)
    }

    pub fn len(&self) -> usize {
        self.domains.len()
            + self.ips.len()
            + self.hashes.len()
            + self.extra_domains.lock().map(|v| v.len()).unwrap_or(0)
            + self.extra_ips.lock().map(|v| v.len()).unwrap_or(0)
            + self.extra_hashes.lock().map(|v| v.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn matches_domain(&self, domain: &str) -> Option<String> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let extras = self
            .extra_domains
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        self.domains
            .iter()
            .chain(extras.iter())
            .find(|value| matches_domain_entry(value, &domain))
            .map(|value| format!("IOC.domain:{}", value))
    }

    pub fn matches_ip(&self, ip: &str) -> Option<String> {
        let extras = self
            .extra_ips
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        self.ips
            .iter()
            .chain(extras.iter())
            .find(|value| **value == ip)
            .map(|value| format!("IOC.ip:{}", value))
    }

    pub fn matches_hash(&self, hash: &str) -> Option<String> {
        let hash = hash.to_ascii_lowercase();
        let extras = self
            .extra_hashes
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        self.hashes
            .iter()
            .chain(extras.iter())
            .find(|value| **value == hash)
            .map(|value| format!("IOC.hash:{}", value))
    }
}

/// Décision du garde réseau.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDecision {
    pub action: PolicyAction,
    pub reason: String,
}

/// Proxy local et moteur d'évaluation.
const MAX_CONNECTIONS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;

pub struct NetworkGuard {
    dns: Arc<DnsFilter>,
    ioc: Arc<IocMatcher>,
    observe_only: Arc<Mutex<bool>>,
    running: Arc<Mutex<bool>>,
    address: Arc<Mutex<String>>,
    worker: Arc<Mutex<Option<JoinHandle<()>>>>,
    connections: Arc<AtomicUsize>,
    /// Bus d'événements au format contrat, alimenté par le proxy.
    bus: Arc<broadcast::Sender<aegis_common::contract::common_types::NetworkEvent>>,
    /// Domaines/IPs bloqués à chaud via `NetworkGuardTrait::block`.
    dynamic_blocks: Arc<Mutex<HashSet<String>>>,
    /// Fenêtre glissante du beaconing : clé domaine|processus → horodatages.
    beacons: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    /// Seuil de connexions/minute avant suspicion de beacon C2.
    beacon_threshold: Arc<Mutex<u32>>,
    /// Derniers événements émis (id → domaine) pour `block(event_id)`.
    recent_events: Arc<Mutex<VecDeque<(String, String)>>>,
}

impl Clone for NetworkGuard {
    fn clone(&self) -> Self {
        Self {
            dns: Arc::clone(&self.dns),
            ioc: Arc::clone(&self.ioc),
            observe_only: Arc::clone(&self.observe_only),
            running: Arc::clone(&self.running),
            address: Arc::clone(&self.address),
            worker: Arc::clone(&self.worker),
            connections: Arc::clone(&self.connections),
            bus: Arc::clone(&self.bus),
            dynamic_blocks: Arc::clone(&self.dynamic_blocks),
            beacons: Arc::clone(&self.beacons),
            beacon_threshold: Arc::clone(&self.beacon_threshold),
            recent_events: Arc::clone(&self.recent_events),
        }
    }
}

impl NetworkGuard {
    pub fn new(dns: DnsFilter, ioc: IocMatcher, observe_only: bool) -> Self {
        let (bus, _) = broadcast::channel(4096);
        Self {
            dns: Arc::new(dns),
            ioc: Arc::new(ioc),
            observe_only: Arc::new(Mutex::new(observe_only)),
            running: Arc::new(Mutex::new(false)),
            address: Arc::new(Mutex::new(String::new())),
            worker: Arc::new(Mutex::new(None)),
            connections: Arc::new(AtomicUsize::new(0)),
            bus: Arc::new(bus),
            dynamic_blocks: Arc::new(Mutex::new(HashSet::new())),
            beacons: Arc::new(Mutex::new(HashMap::new())),
            beacon_threshold: Arc::new(Mutex::new(20)),
            recent_events: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().map(|value| *value).unwrap_or(false)
    }

    pub fn proxy_address(&self) -> String {
        self.address
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default()
    }

    pub fn set_observe_only(&self, value: bool) -> Result<(), AegisError> {
        *self
            .observe_only
            .lock()
            .map_err(|_| AegisError::internal("verrou mode"))? = value;
        Ok(())
    }

    /// Évalue un domaine ou une adresse IP : renvoie bloquer + raison si une règle correspond.
    pub fn evaluate(&self, domain: &str) -> NetworkDecision {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        // Blocage à chaud posé par le contrat (`block(event_id)`) : prioritaire.
        if self
            .dynamic_blocks
            .lock()
            .map(|list| list.contains(&domain))
            .unwrap_or(false)
        {
            return NetworkDecision {
                action: PolicyAction::Block,
                reason: format!("blocage à chaud décrété par la garde réseau : {}", domain),
            };
        }
        let reason = if let Ok(ip) = domain.parse::<IpAddr>() {
            self.ioc
                .matches_ip(&ip.to_string())
                .map(|rule| format!("indicateur de compromission : {}", rule))
        } else if self.dns.is_blocked(&domain) {
            Some(format!(
                "domaine présent dans la liste de blocage DNS : {}",
                domain
            ))
        } else {
            self.ioc
                .matches_domain(&domain)
                .map(|rule| format!("indicateur de compromission : {}", rule))
        };

        match reason {
            Some(reason) => {
                if self.observe_only.lock().map(|v| *v).unwrap_or(false) {
                    NetworkDecision {
                        action: PolicyAction::Observe,
                        reason,
                    }
                } else {
                    NetworkDecision {
                        action: PolicyAction::Block,
                        reason,
                    }
                }
            }
            None => NetworkDecision {
                action: PolicyAction::Allow,
                reason: "aucune règle correspondante".to_string(),
            },
        }
    }

    /// Démarre le proxy local. Les événements sont poussés dans `sender`.
    pub fn start(&self, bind: &str, sender: Sender<NetworkEvent>) -> Result<(), AegisError> {
        if self.is_running() {
            return Ok(());
        }
        let listener = TcpListener::bind(bind).map_err(AegisError::io)?;
        listener.set_nonblocking(true).map_err(AegisError::io)?;
        let address = listener.local_addr().map_err(AegisError::io)?.to_string();
        *self
            .address
            .lock()
            .map_err(|_| AegisError::internal("verrou address"))? = address.clone();
        *self
            .running
            .lock()
            .map_err(|_| AegisError::internal("verrou running"))? = true;

        let guard = self.clone();
        let connections = Arc::clone(&self.connections);
        let worker = thread::spawn(move || {
            loop {
                if !guard.is_running() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        if connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                            connections.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                        let guard = guard.clone();
                        let sender = sender.clone();
                        let connections = Arc::clone(&connections);
                        thread::spawn(move || {
                            guard.handle(stream, &sender);
                            connections.fetch_sub(1, Ordering::AcqRel);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => {
                        eprintln!("[network] connexion refusée : {}", error);
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            if let Ok(mut address) = guard.address.lock() {
                address.clear();
            }
        });
        *self
            .worker
            .lock()
            .map_err(|_| AegisError::internal("verrou worker"))? = Some(worker);
        Ok(())
    }

    pub fn stop(&self) -> Result<(), AegisError> {
        *self
            .running
            .lock()
            .map_err(|_| AegisError::internal("verrou running"))? = false;
        let worker = self
            .worker
            .lock()
            .map_err(|_| AegisError::internal("verrou worker"))?
            .take();
        if let Some(worker) = worker {
            worker
                .join()
                .map_err(|_| AegisError::internal("thread proxy interrompu"))?;
        }
        Ok(())
    }

    fn handle(&self, mut client: TcpStream, sender: &Sender<NetworkEvent>) {
        let (header, leftover) = match read_request(&mut client) {
            Ok(parts) => parts,
            Err(_) => return,
        };
        let request = String::from_utf8_lossy(&header);
        let first_line = request.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        let (domain, port) = if method == "CONNECT" {
            match parse_authority(target, 443) {
                Some(authority) => authority,
                None => return,
            }
        } else {
            match extract_host(&request)
                .as_deref()
                .and_then(|host| parse_authority(host, 80))
            {
                Some(authority) => authority,
                None => return,
            }
        };
        if !is_supported_proxy_port(port) {
            return;
        }

        let decision = self.evaluate(&domain);
        let event = NetworkEvent {
            id: Uuid::new_v4().to_string(),
            domain: domain.clone(),
            direction: Direction::Outbound,
            action: decision.action.clone(),
            reason: decision.reason.clone(),
            timestamp: Utc::now(),
        };
        // Diffusion contrat : journal des derniers ids (pour `block(event_id)`)
        // puis émission broadcast, avant le relais legacy mpsc.
        {
            let contract_event = contract_event_from(&event, &decision.reason, method == "CONNECT");
            let mut recent = self
                .recent_events
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if recent.len() >= 256 {
                recent.pop_front();
            }
            recent.push_back((event.id.clone(), domain.clone()));
            drop(recent);
            let _ = self.bus.send(contract_event);
        }
        let _ = sender.send(event);

        if decision.action == PolicyAction::Block {
            let body = format!("Bloqué par Aegis : {}", decision.reason);
            let response = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(response.as_bytes());
            return;
        }

        if method == "CONNECT" {
            let address = match socket_address(&domain, port).to_socket_addrs() {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => address,
                    None => return,
                },
                Err(_) => return,
            };
            let mut upstream = match TcpStream::connect(address) {
                Ok(stream) => stream,
                Err(_) => return,
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .and_then(|_| client.write_all(&leftover))
                .is_err()
            {
                return;
            }
            let _ = client.set_read_timeout(None);
            let _ = client.set_write_timeout(None);
            relay(&mut client, &mut upstream);
        } else if method == "GET" || method == "POST" || method == "HEAD" {
            let address = match socket_address(&domain, port).to_socket_addrs() {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => address,
                    None => return,
                },
                Err(_) => return,
            };
            let mut upstream = match TcpStream::connect(address) {
                Ok(stream) => stream,
                Err(_) => return,
            };
            if upstream
                .write_all(&header)
                .and_then(|_| upstream.write_all(&leftover))
                .is_ok()
            {
                let _ = client.set_read_timeout(None);
                let _ = client.set_write_timeout(None);
                relay(&mut client, &mut upstream);
            }
        }
    }
}

/// Convertit un événement legacy du proxy en événement au format contrat.
fn contract_event_from(
    event: &NetworkEvent,
    _reason: &str,
    connect: bool,
) -> aegis_common::contract::common_types::NetworkEvent {
    use aegis_common::contract::common_types as cc;
    cc::NetworkEvent {
        id: event.id.clone(),
        kind: if connect {
            cc::NetworkEventKind::ConnectionOpened
        } else {
            cc::NetworkEventKind::HttpRequest
        },
        direction: match event.direction {
            Direction::Inbound => cc::Direction::Inbound,
            Direction::Outbound => cc::Direction::Outbound,
        },
        protocol: if connect { "tls" } else { "http" }.to_string(),
        local_addr: String::new(),
        remote_addr: String::new(),
        domain: Some(event.domain.clone()),
        // Le proxy user-mode ne connaît pas le processus émetteur : None.
        process: None,
        verdict: match event.action {
            PolicyAction::Block => cc::Verdict::Malicious,
            PolicyAction::Observe | PolicyAction::Warn => cc::Verdict::Suspicious,
            _ => cc::Verdict::Clean,
        },
        action: match event.action {
            PolicyAction::Allow => cc::PolicyAction::Allow,
            PolicyAction::Warn => cc::PolicyAction::Warn,
            PolicyAction::Block => cc::PolicyAction::Block,
            PolicyAction::Quarantine => cc::PolicyAction::Quarantine,
            PolicyAction::Observe => cc::PolicyAction::Observe,
        },
        timestamp: event.timestamp,
    }
}

fn read_request(client: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut request = Vec::with_capacity(8192);
    let mut buffer = [0u8; 4096];
    loop {
        if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            let body_start = position + 4;
            return Ok((
                request[..body_start].to_vec(),
                request[body_start..].to_vec(),
            ));
        }
        if request.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "en-tête HTTP trop volumineux",
            ));
        }
        let count = client.read(&mut buffer)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "en-tête HTTP incomplet",
            ));
        }
        request.extend_from_slice(&buffer[..count]);
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix.strip_prefix(':')?.parse().ok()?
        };
        return Some((host.to_string(), port));
    }
    if authority.parse::<IpAddr>().is_ok() {
        return Some((authority.to_string(), default_port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        return Some((host.to_string(), port.parse().ok()?));
    }
    Some((authority.to_string(), default_port))
}

fn is_supported_proxy_port(port: u16) -> bool {
    matches!(port, 80 | 443)
}

fn socket_address(host: &str, port: u16) -> String {
    if host
        .parse::<IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false)
    {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn extract_host(request: &str) -> Option<String> {
    for line in request.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                return Some(value.trim().to_string());
            }
        }
        if line.trim().is_empty() {
            break;
        }
    }
    None
}

fn relay(client: &mut TcpStream, upstream: &mut TcpStream) {
    // Un thread relaie client → serveur, le thread courant relaie serveur → client.
    let mut client_read = match client.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let mut upstream_write = match upstream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let worker = thread::spawn(move || {
        let mut buffer = [0u8; 16384];
        loop {
            match client_read.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if upstream_write.write_all(&buffer[..count]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut buffer = [0u8; 16384];
    loop {
        match upstream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                if client.write_all(&buffer[..count]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = worker.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_filter_matches_exact_domains_and_subdomains() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("blocklist.txt");
        fs::write(&path, b"0.0.0.0 ads.example\n*.tracker.test\n").expect("write");
        let filter = DnsFilter::load(&path).expect("load");
        assert!(filter.is_blocked("ADS.EXAMPLE"));
        assert!(filter.is_blocked("sub.ads.example."));
        assert!(filter.is_blocked("tracker.test"));
        assert!(!filter.is_blocked("safe.example"));
    }

    #[test]
    fn invalid_network_rules_are_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("ioc.txt");
        fs::write(&path, b"hash:not-a-hash\n").expect("write");
        assert!(IocMatcher::load(&path).is_err());
    }

    #[test]
    fn ioc_matcher_normalizes_and_matches() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("ioc.txt");
        fs::write(&path, b"domain:bad.example\nip:192.0.2.1\nhash:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
            .expect("write");
        let matcher = IocMatcher::load(&path).expect("load");
        assert_eq!(matcher.len(), 3);
        assert!(matcher.matches_domain("sub.bad.example.").is_some());
        assert!(matcher.matches_ip("192.0.2.1").is_some());
        assert!(matcher.matches_hash(&"A".repeat(64)).is_some());
    }

    #[test]
    fn network_guard_matches_ip_iocs() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("ioc.txt");
        fs::write(&path, b"ip:192.0.2.10\nip:2001:db8::1\n").expect("write");
        let ioc = IocMatcher::load(&path).expect("load");
        let guard = NetworkGuard::new(DnsFilter::default(), ioc.clone(), false);

        assert_eq!(guard.evaluate("192.0.2.10").action, PolicyAction::Block);
        assert_eq!(guard.evaluate("2001:db8::1").action, PolicyAction::Block);
        assert_eq!(guard.evaluate("192.0.2.11").action, PolicyAction::Allow);

        let observer = NetworkGuard::new(DnsFilter::default(), ioc, true);
        assert_eq!(
            observer.evaluate("192.0.2.10").action,
            PolicyAction::Observe
        );
    }

    #[test]
    fn authority_parser_handles_ipv6() {
        assert_eq!(
            parse_authority("[::1]:8443", 443),
            Some(("::1".to_string(), 8443))
        );
        assert_eq!(
            parse_authority("example.test", 80),
            Some(("example.test".to_string(), 80))
        );
        assert_eq!(socket_address("::1", 443), "[::1]:443");
        assert!(is_supported_proxy_port(80));
        assert!(is_supported_proxy_port(443));
        assert!(!is_supported_proxy_port(8080));
    }

    #[test]
    fn request_reader_waits_for_complete_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let writer = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect");
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\n")
                .expect("write");
            thread::sleep(Duration::from_millis(25));
            stream.write_all(b"\r\nbody").expect("write");
        });
        let (mut stream, _) = listener.accept().expect("accept");
        let (header, leftover) = read_request(&mut stream).expect("read");
        assert!(header.ends_with(b"\r\n\r\n"));
        assert_eq!(leftover, b"body");
        writer.join().expect("writer");
    }

    #[test]
    fn stop_joins_worker_and_releases_port() {
        let probe = TcpListener::bind("127.0.0.1:0").expect("probe");
        let port = probe.local_addr().expect("address").port();
        drop(probe);
        let bind = format!("127.0.0.1:{}", port);
        let guard = NetworkGuard::new(DnsFilter::default(), IocMatcher::default(), false);
        let (sender, _receiver) = std::sync::mpsc::channel();
        guard.start(&bind, sender).expect("start");
        assert!(guard.is_running());
        guard.stop().expect("stop");
        assert!(!guard.is_running());
        let rebound = TcpListener::bind(&bind).expect("rebind");
        drop(rebound);
    }
}
