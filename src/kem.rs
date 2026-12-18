use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ml_kem::MlKem768;
use ml_kem::kem::Encapsulate;
use ml_kem::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use std::error::Error;
use wireguard_control::Key;

type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

const TRANSCRIPT_LABEL: &[u8] = b"wgsrv-kem-v1";
const PSK_LABEL: &[u8] = b"wgsrv-psk-v1";

pub struct ClientKemKey {
    der: Vec<u8>,
    key: EncapsulationKey,
}

impl ClientKemKey {
    pub fn from_base64(value: &str) -> Result<Self, Box<dyn Error>> {
        let der = BASE64.decode(value.trim())?;
        let key = EncapsulationKey::from_public_key_der(&der)
            .map_err(|e| format!("Invalid ML-KEM-768 key: {}", e))?;
        Ok(Self { der, key })
    }

    #[cfg(test)]
    fn from_key(key: &EncapsulationKey) -> Self {
        use ml_kem::pkcs8::EncodePublicKey;
        let der = key.to_public_key_der().unwrap().as_bytes().to_vec();
        Self {
            der,
            key: key.clone(),
        }
    }
}

pub struct KemExchange {
    pub ciphertext: Vec<u8>,
    pub preshared_key: Option<Key>,
    pub verification_code: String,
}

pub fn server_exchange(
    client_public_key: &Key,
    client_kem_key: &ClientKemKey,
    server_public_key: &Key,
    derive_preshared_key: bool,
) -> KemExchange {
    let (ciphertext, shared_secret) = if derive_preshared_key {
        let (ciphertext, shared_secret) = client_kem_key.key.encapsulate();
        (ciphertext.to_vec(), Some(shared_secret))
    } else {
        (Vec::new(), None)
    };

    let transcript = transcript_hash(
        client_public_key,
        &client_kem_key.der,
        server_public_key,
        &ciphertext,
    );
    let preshared_key =
        shared_secret.map(|secret| derive_preshared_key_from(secret.as_slice(), &transcript));

    KemExchange {
        ciphertext,
        preshared_key,
        verification_code: verification_code(&transcript),
    }
}

pub fn encode_ciphertext(ciphertext: &[u8]) -> String {
    BASE64.encode(ciphertext)
}

fn transcript_hash(
    client_public_key: &Key,
    client_kem_key_der: &[u8],
    server_public_key: &Key,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(TRANSCRIPT_LABEL);
    hash.update(client_public_key.as_bytes());
    hash.update(client_kem_key_der);
    hash.update(server_public_key.as_bytes());
    hash.update(ciphertext);
    hash.finalize().into()
}

fn derive_preshared_key_from(shared_secret: &[u8], transcript: &[u8; 32]) -> Key {
    let mut hash = Sha256::new();
    hash.update(PSK_LABEL);
    hash.update(shared_secret);
    hash.update(transcript);
    Key(hash.finalize().into())
}

fn verification_code(transcript: &[u8; 32]) -> String {
    transcript[..6]
        .chunks(2)
        .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::kem::{Decapsulate, Kem, KeyExport};

    #[test]
    fn client_and_server_derive_same_preshared_key() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let client_kem_key = ClientKemKey::from_key(&encapsulation_key);
        let client_public_key = Key::generate_private().get_public();
        let server_public_key = Key::generate_private().get_public();

        let exchange = server_exchange(
            &client_public_key,
            &client_kem_key,
            &server_public_key,
            true,
        );

        let shared_secret = decapsulation_key
            .decapsulate_slice(&exchange.ciphertext)
            .unwrap();
        let transcript = transcript_hash(
            &client_public_key,
            &client_kem_key.der,
            &server_public_key,
            &exchange.ciphertext,
        );
        let client_preshared_key = derive_preshared_key_from(shared_secret.as_slice(), &transcript);

        assert_eq!(
            exchange.preshared_key.unwrap().to_base64(),
            client_preshared_key.to_base64()
        );
        assert_eq!(exchange.ciphertext.len(), 1088);
    }

    #[test]
    fn skips_encapsulation_without_preshared_key() {
        let (_, encapsulation_key) = MlKem768::generate_keypair();
        let client_kem_key = ClientKemKey::from_key(&encapsulation_key);

        let exchange = server_exchange(&Key::zero(), &client_kem_key, &Key::zero(), false);

        assert!(exchange.ciphertext.is_empty());
        assert!(exchange.preshared_key.is_none());
    }

    #[test]
    fn parses_base64_encoded_der_key() {
        let (_, encapsulation_key) = MlKem768::generate_keypair();
        let der = ClientKemKey::from_key(&encapsulation_key).der;

        let parsed = ClientKemKey::from_base64(&BASE64.encode(&der)).unwrap();

        assert_eq!(parsed.key.to_bytes(), encapsulation_key.to_bytes());
    }

    #[test]
    fn rejects_garbage_kem_key() {
        assert!(ClientKemKey::from_base64("AAAA").is_err());
    }

    #[test]
    fn formats_verification_code() {
        let mut transcript = [0u8; 32];
        transcript[..6].copy_from_slice(&[0x4f, 0x2a, 0x91, 0xc3, 0x0b, 0x7e]);

        assert_eq!(verification_code(&transcript), "4F2A-91C3-0B7E");
    }
}
