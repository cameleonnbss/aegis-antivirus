//! HMAC-SHA256 construit sur `sha2`.
//!
//! Pourquoi ne pas utiliser la crate `hmac` de RustCrypto ? Deux raisons, dans
//! l'ordre :
//!
//! 1. le graphe de dépendances du projet est volontairement minimal — chaque
//!    dépendance externe doit être justifiée dans `docs/OPEN-SOURCE.md` et
//!    acceptée par `cargo-deny` (voir `deny.toml`) ;
//! 2. HMAC-SHA256 est court et auditable : environ soixante lignes, sans
//!    `unsafe`, testées contre les vecteurs RFC 4231.
//!
//! L'algorithme est celui de la RFC 2104 : la clé est d'abord réduite à la
//! taille de bloc (64 octets pour SHA-256) par hachage si elle est plus
//! longue, puis XORée avec `ipad` et `opad`.

use sha2::{Digest, Sha256};

/// Taille du bloc de SHA-256, en octets.
pub const BLOCK_SIZE: usize = 64;

/// Taille de la sortie de SHA-256, en octets.
pub const OUTPUT_SIZE: usize = 32;

/// Taille de clé attendue par [`hmac_sha256`] lorsque la clé est générée par
/// l'application. Les clés plus courtes restent acceptées (elles sont paddées
/// avec des zéros), les clés plus longues sont hachées.
pub const RECOMMENDED_KEY_SIZE: usize = 32;

/// Calcule `HMAC-SHA256(key, message)`.
///
/// Le résultat ne dépend d'aucun état global : la fonction est pure et peut
/// être utilisée sans risque depuis plusieurs threads.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; OUTPUT_SIZE] {
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        normalized[..OUTPUT_SIZE].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; BLOCK_SIZE];
    for index in 0..BLOCK_SIZE {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();

    let mut output = [0u8; OUTPUT_SIZE];
    output.copy_from_slice(&digest);
    output
}

/// Calcule le HMAC d'un message encodé en UTF-8.
pub fn hmac_sha256_str(key: &[u8], message: &str) -> [u8; OUTPUT_SIZE] {
    hmac_sha256(key, message.as_bytes())
}

/// Convertit un MAC en chaîne hexadécimale minuscule.
pub fn mac_to_hex(mac: &[u8; OUTPUT_SIZE]) -> String {
    hex::encode(mac)
}

/// Analyse une chaîne hexadécimale en MAC de taille fixe.
pub fn mac_from_hex(text: &str) -> Option<[u8; OUTPUT_SIZE]> {
    let bytes = hex::decode(text.trim()).ok()?;
    if bytes.len() != OUTPUT_SIZE {
        return None;
    }
    let mut mac = [0u8; OUTPUT_SIZE];
    mac.copy_from_slice(&bytes);
    Some(mac)
}

/// Empreinte SHA-256 brute d'un contenu en mémoire.
pub fn sha256(data: &[u8]) -> [u8; OUTPUT_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut output = [0u8; OUTPUT_SIZE];
    output.copy_from_slice(&digest);
    output
}

/// Compare deux MAC à temps constant.
///
/// La comparison ne doit jamais sortir plus tôt à la première différence :
/// le temps de réponse doit être indépendant du nombre d'octets corrects.
pub fn mac_eq(left: &[u8; OUTPUT_SIZE], right: &[u8; OUTPUT_SIZE]) -> bool {
    use subtle::ConstantTimeEq;
    left.ct_eq(right).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vecteurs de test de la RFC 4231 (HMAC-SHA-256).
    #[test]
    fn rfc4231_test_case_1() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            mac_to_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn rfc4231_test_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac_to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rfc4231_test_case_3() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        let mac = hmac_sha256(&key, &data);
        assert_eq!(
            mac_to_hex(&mac),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn rfc4231_test_case_6_keys_longer_than_block() {
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            mac_to_hex(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn bloc_vide_et_texte_vide() {
        let mac = hmac_sha256(&[], b"");
        assert_eq!(
            mac_to_hex(&mac),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn hex_roundtrip() {
        let mac = hmac_sha256(b"cle", b"message");
        let parsed = mac_from_hex(&mac_to_hex(&mac)).expect("analyse");
        assert!(mac_eq(&mac, &parsed));
        assert!(mac_from_hex("zz").is_none());
        assert!(mac_from_hex("00").is_none());
    }

    #[test]
    fn sha256_connu() {
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
