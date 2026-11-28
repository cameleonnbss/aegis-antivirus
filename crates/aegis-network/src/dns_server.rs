//! Forwarder DNS UDP asynchrone : bloque les noms listés, relaie les autres.
//!
//! Analyse manuelle des octets (pas de dépendance lourde) : en-tête 12 octets,
//! section question en labels DNS. Réponse limitée à 512 octets (UDP classique,
//! EDNS0 ignoré). Les messages non-QUERY (QR=1, opcode ≠ 0, QDCOUNT ≠ 1)
//! sont refusés silencieusement.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex};

use aegis_common::AegisError;

use crate::DnsFilter;

/// Mode de réponse pour un nom bloqué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBlockMode {
    /// Rcode 3 (NXDOMAIN) : le nom n'existe pas.
    Nxdomain,
    /// Rcode 0 avec enregistrement A/AAAA null (0.0.0.0 / ::).
    ZeroIp,
}

/// En-tête DNS minimal lu dans un tampon.
#[derive(Debug, Clone, Copy)]
struct DnsHeader {
    id: u16,
    flags: u16,
    qdcount: u16,
}

/// Question analysée : nom en clair, fin des octets bruts, type et classe.
#[derive(Debug, Clone)]
struct DnsQuestion {
    name: String,
    /// Offset de fin de la section question dans le datagramme.
    end: usize,
    qtype: u16,
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
/// Taille maximale d'un datagramme DNS sans EDNS0.
const MAX_UDP: usize = 512;

/// Forwarder DNS avec cycle de vie explicite (start/stop libère le port).
pub struct DnsForwarder {
    filter: Arc<DnsFilter>,
    shutdown: Mutex<Option<watch::Sender<bool>>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    address: Mutex<Option<SocketAddr>>,
}

impl Default for DnsForwarder {
    fn default() -> Self {
        Self::new(Arc::new(DnsFilter::default()))
    }
}

impl DnsForwarder {
    /// Crée un forwarder adossé à la liste de blocage partagée.
    pub fn new(filter: Arc<DnsFilter>) -> Self {
        Self {
            filter,
            shutdown: Mutex::new(None),
            task: Mutex::new(None),
            address: Mutex::new(None),
        }
    }

    /// Adresse UDP réellement écoutée (`Some` tant que le service tourne).
    pub async fn address(&self) -> Option<SocketAddr> {
        *self.address.lock().await
    }

    /// Démarre le service sur `bind` (ex. `127.0.0.1:0`) avec le mode donné.
    ///
    /// Retourne l'adresse réellement liée. Un second appel remplace le
    /// service précédent (arrêté proprement d'abord).
    pub async fn start(&self, bind: &str, mode: DnsBlockMode) -> Result<SocketAddr, AegisError> {
        self.stop().await?;
        let socket = Arc::new(UdpSocket::bind(bind).await.map_err(AegisError::io)?);
        let address = socket.local_addr().map_err(AegisError::io)?;
        let (tx, mut rx) = watch::channel(false);
        let filter = Arc::clone(&self.filter);

        let task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_UDP];
            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow_and_update() {
                            break;
                        }
                    }
                    received = socket.recv_from(&mut buf) => {
                        match received {
                            Ok((count, peer)) => {
                                if let Err(error) = handle_packet(Arc::clone(&filter), &socket, &buf[..count], peer, mode).await {
                                    eprintln!("[dns] requête ignorée : {}", error);
                                }
                            }
                            Err(error) => eprintln!("[dns] recv : {}", error),
                        }
                    }
                }
            }
            // Le socket est fermé ici : le port est libéré.
        });

        *self.shutdown.lock().await = Some(tx);
        *self.task.lock().await = Some(task);
        *self.address.lock().await = Some(address);
        Ok(address)
    }

    /// Arrête le service : signale la boucle, attend sa fin, ferme le socket.
    pub async fn stop(&self) -> Result<(), AegisError> {
        if let Some(sender) = self.shutdown.lock().await.take() {
            let _ = sender.send(true);
        }
        if let Some(task) = self.task.lock().await.take() {
            // Timeout de courtoisie : la boucle sort au prochain select.
            if tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .is_err()
            {
                eprintln!("[dns] boucle trop lente à rendre le socket");
            }
        }
        *self.address.lock().await = None;
        Ok(())
    }

    /// Vrai si le service écoute actuellement.
    pub async fn is_running(&self) -> bool {
        self.task.lock().await.is_some()
    }
}

/// Traite un datagramme entrant et envoie la réponse à `peer`.
async fn handle_packet(
    filter: Arc<DnsFilter>,
    socket: &UdpSocket,
    packet: &[u8],
    peer: SocketAddr,
    mode: DnsBlockMode,
) -> Result<(), AegisError> {
    let (header, question) = match parse_query(packet) {
        Some(parts) => parts,
        None => return Ok(()), // message non-QUERY : refus silencieux
    };

    if filter.is_blocked(&question.name) {
        let response = build_blocked_response(packet, &header, &question, mode);
        let _ = socket.send_to(&response, peer).await;
        return Ok(());
    }

    // Relais : résolution via le résolveur du système, réponse recompaktée.
    let lookup = format!("{}:0", question.name);
    let mut answers: Vec<IpAddr> = Vec::new();
    match tokio::net::lookup_host(&lookup).await {
        Ok(addresses) => {
            for address in addresses {
                let ip = address.ip();
                if (question.qtype == TYPE_A && ip.is_ipv4())
                    || (question.qtype == TYPE_AAAA && ip.is_ipv6())
                {
                    answers.push(ip);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let response = build_response(&header, packet, &question, mode_rcode(&mode), &[]);
            let _ = socket.send_to(&response, peer).await;
            return Ok(());
        }
        Err(error) => {
            return Err(AegisError::Network {
                message: error.to_string(),
            })
        }
    }
    let response = build_response(&header, packet, &question, 0, &answers);
    let _ = socket.send_to(&response, peer).await;
    Ok(())
}

fn mode_rcode(mode: &DnsBlockMode) -> u16 {
    match mode {
        DnsBlockMode::Nxdomain => 3,
        DnsBlockMode::ZeroIp => 0,
    }
}

/// Analyse l'en-tête et la question ; `None` si ce n'est pas une QUERY valide.
fn parse_query(packet: &[u8]) -> Option<(DnsHeader, DnsQuestion)> {
    if packet.len() < 12 {
        return None;
    }
    let header = DnsHeader {
        id: u16::from_be_bytes([packet[0], packet[1]]),
        flags: u16::from_be_bytes([packet[2], packet[3]]),
        qdcount: u16::from_be_bytes([packet[4], packet[5]]),
    };
    let is_query = header.flags & 0x8000 == 0;
    let standard_query = (header.flags >> 11) & 0x0F == 0;
    if !is_query || !standard_query || header.qdcount != 1 {
        return None;
    }

    // Nom encodé en labels : suite de [longueur | octets], terminée par 0.
    let mut offset = 12usize;
    let mut name = String::new();
    loop {
        let label_len = *packet.get(offset)? as usize;
        offset += 1;
        if label_len == 0 {
            break;
        }
        if label_len >= 64 || label_len & 0xC0 != 0 || offset + label_len > packet.len() {
            return None; // compression ou label invalide dans une question
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(
            &packet[offset..offset + label_len],
        ));
        offset += label_len;
    }
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    // qclass ignoré (IN supposé), mais présent : +4 au total.
    Some((
        header,
        DnsQuestion {
            name: name.to_ascii_lowercase(),
            end: offset + 4,
            qtype,
        },
    ))
}

/// Réponse pour un nom bloqué (NXDOMAIN ou IP nulle), bornée à 512 octets.
fn build_blocked_response(
    packet: &[u8],
    header: &DnsHeader,
    question: &DnsQuestion,
    mode: DnsBlockMode,
) -> Vec<u8> {
    match mode {
        DnsBlockMode::Nxdomain => build_response(header, packet, question, 3, &[]),
        DnsBlockMode::ZeroIp => {
            let null_ip = match question.qtype {
                TYPE_AAAA => IpAddr::from([0u8; 16]),
                _ => IpAddr::from([0u8; 4]),
            };
            build_response(header, packet, question, 0, &[null_ip])
        }
    }
}

/// Construit un datagramme réponse : en-tête + question recopiée + réponses.
///
/// `rcode` : 0 = OK, 3 = NXDOMAIN. Les réponses excédant 512 octets sont
/// tronquées (bit TC posé, réponses supprimées).
fn build_response(
    header: &DnsHeader,
    packet: &[u8],
    question: &DnsQuestion,
    rcode: u16,
    answers: &[IpAddr],
) -> Vec<u8> {
    // 1) Construire les enregistrements un à un en respectant le plafond UDP.
    let header_len = 12usize;
    let question_bytes = packet.get(12..question.end).unwrap_or(&[]);
    let mut records: Vec<u8> = Vec::new();
    let mut count = 0usize;
    for answer in answers {
        let (rtype, rdata): (u16, Vec<u8>) = match answer {
            IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
        };
        let mut record = Vec::with_capacity(10 + rdata.len());
        record.extend_from_slice(&rtype.to_be_bytes());
        record.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        record.extend_from_slice(&60u32.to_be_bytes()); // TTL
        record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        record.extend_from_slice(&rdata);
        if header_len + question_bytes.len() + records.len() + record.len() > MAX_UDP {
            break; // plafond UDP atteint : les réponses restantes sont coupées
        }
        records.extend_from_slice(&record);
        count += 1;
    }

    // 2) Assembler l'en-tête réponse : QR posé, rcode demandé, TC si dépassement.
    let total = header_len + question_bytes.len() + records.len();
    let truncated = total > MAX_UDP;
    let mut flags = 0x8000 | (header.flags & 0x0100) | (rcode & 0x000F);
    if truncated {
        flags |= 0x0200; // bit TC : les réponses sont abandonnées
        count = 0;
    }
    let mut out = Vec::with_capacity(total.min(MAX_UDP));
    out.extend_from_slice(&header.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(count as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                                                // La question est toujours recopiée (tronquée au plafond UDP si aberrante).
    let room = MAX_UDP.saturating_sub(header_len);
    out.extend_from_slice(&question_bytes[..question_bytes.len().min(room)]);
    if !truncated {
        out.extend_from_slice(&records);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// Construit une QUERY DNS minimale pour `nom` (type A).
    fn build_query(id: u16, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD, opcode QUERY
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.write_all(label.as_bytes()).expect("test : label");
        }
        out.push(0);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out
    }

    #[test]
    fn parse_query_round_trip_and_rejects() {
        let packet = build_query(42, "Ads.Example");
        let (header, question) = parse_query(&packet).expect("test : query valide");
        assert_eq!(header.id, 42);
        assert_eq!(question.name, "ads.example");
        assert_eq!(question.qtype, TYPE_A);

        // Réponse (QR=1) refusée.
        let mut reply = packet.clone();
        reply[2] |= 0x80;
        assert!(parse_query(&reply).is_none());
        // Datagramme trop court refusé.
        assert!(parse_query(&packet[..8]).is_none());
    }

    #[test]
    fn blocked_response_carries_rcode() {
        let packet = build_query(7, "bad.example");
        let (header, question) = parse_query(&packet).expect("test : query");
        let nx = build_blocked_response(&packet, &header, &question, DnsBlockMode::Nxdomain);
        assert_eq!(nx[2] & 0x80, 0x80, "bit QR doit être posé");
        assert_eq!(nx[3] & 0x0F, 3, "rcode NXDOMAIN attendu");
        let zero = build_blocked_response(&packet, &header, &question, DnsBlockMode::ZeroIp);
        assert_eq!(zero[3] & 0x0F, 0);
        assert_eq!(&zero[6..8], &[0, 1], "un enregistrement réponse attendu");
        // L'adresse null pour un type A fait 4 octets.
        assert!(zero.len() >= 12 + 4 && zero[zero.len() - 4..] == [0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn forwarder_blocks_and_stops() {
        let directory = tempfile::tempdir().expect("test : tempdir");
        let list = directory.path().join("blocklist.txt");
        std::fs::write(&list, b"0.0.0.0 bad.example\n").expect("test : écriture liste");
        let filter = Arc::new(DnsFilter::load(&list).expect("test : chargement filtre"));
        let forwarder = DnsForwarder::new(filter);
        let address = forwarder
            .start("127.0.0.1:0", DnsBlockMode::Nxdomain)
            .await
            .expect("test : démarrage forwarder");
        assert!(forwarder.is_running().await);

        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("test : socket client");
        socket
            .send_to(&build_query(99, "bad.example"), address)
            .await
            .expect("test : envoi query");
        let mut buf = [0u8; MAX_UDP];
        let count = tokio::time::timeout(std::time::Duration::from_secs(3), socket.recv(&mut buf))
            .await
            .expect("test : réponse attendue")
            .expect("test : recv");
        assert!(
            count >= 12,
            "la réponse doit contenir un en-tête DNS complet"
        );
        assert_eq!(buf[2] & 0x80, 0x80, "la réponse doit avoir QR posé");
        assert_eq!(buf[3] & 0x0F, 3, "NXDOMAIN attendu pour un nom bloqué");
        assert_eq!(
            &buf[0..2],
            &[0, 99],
            "l'identifiant de la requête doit être renvoyé"
        );

        forwarder.stop().await.expect("test : arrêt");
        assert!(!forwarder.is_running().await);
        assert!(forwarder.address().await.is_none());
    }
}
