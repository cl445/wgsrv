use crate::Result;
use crate::protocol::Message;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use wireguard_control::Key;

const TRANSCRIPT_LABEL: &[u8] = b"wgsrv-pq-2 transcript";
const PRESHARED_KEY_LABEL: &[u8] = b"wgsrv-pq-2 preshared key";

pub struct ClientKem {
    decapsulation_key: DecapsulationKey<MlKem768>,
    encapsulation_key: Vec<u8>,
}

impl ClientKem {
    pub fn generate() -> Self {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        Self {
            decapsulation_key,
            encapsulation_key: encapsulation_key.to_bytes().to_vec(),
        }
    }

    pub fn encapsulation_key(&self) -> &[u8] {
        &self.encapsulation_key
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        let shared_secret = self
            .decapsulation_key
            .decapsulate_slice(ciphertext)
            .map_err(|_| "Invalid KEM ciphertext")?;
        Ok(to_array(shared_secret.as_slice()))
    }
}

pub fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let key = EncapsulationKey::<MlKem768>::new_from_slice(encapsulation_key)
        .map_err(|_| "Invalid ML-KEM-768 key")?;
    let (ciphertext, shared_secret) = key.encapsulate();
    Ok((ciphertext.to_vec(), to_array(shared_secret.as_slice())))
}

pub fn transcript(request: &Message, response: &Message) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(TRANSCRIPT_LABEL);
    for message in [request, response] {
        let encoded = message.encode();
        hash.update((encoded.len() as u64).to_be_bytes());
        hash.update(encoded.as_bytes());
    }
    hash.finalize().into()
}

pub fn derive_preshared_key(shared_secret: &[u8; 32], transcript: &[u8; 32]) -> Key {
    let mut hash = Sha256::new();
    hash.update(PRESHARED_KEY_LABEL);
    hash.update(shared_secret);
    hash.update(transcript);
    Key(hash.finalize().into())
}

pub fn verification_code(transcript: &[u8; 32]) -> String {
    transcript[..6]
        .chunks(2)
        .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join("-")
}

fn to_array(bytes: &[u8]) -> [u8; 32] {
    let mut array = [0u8; 32];
    array.copy_from_slice(bytes);
    array
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_same_preshared_key() {
        let client = ClientKem::generate();
        let (ciphertext, server_secret) = encapsulate(client.encapsulation_key()).unwrap();
        let client_secret = client.decapsulate(&ciphertext).unwrap();
        let transcript = transcript(&Message::default(), &Message::default());

        assert_eq!(client_secret, server_secret);
        assert_eq!(
            derive_preshared_key(&client_secret, &transcript).to_base64(),
            derive_preshared_key(&server_secret, &transcript).to_base64()
        );
        assert_eq!(ciphertext.len(), 1088);
    }

    #[test]
    fn transcript_covers_both_messages() {
        let request = Message::default().with("Name", "laptop");
        let response = Message::default().with("Port", 51820);

        assert_ne!(
            transcript(&request, &response),
            transcript(&request, &Message::default().with("Port", 51821))
        );
        assert_ne!(
            transcript(&request, &response),
            transcript(&response, &request)
        );
    }

    #[test]
    fn rejects_invalid_kem_input() {
        assert!(encapsulate(&[0; 10]).is_err());
        assert!(ClientKem::generate().decapsulate(&[0; 10]).is_err());
    }

    #[test]
    fn formats_verification_code() {
        let mut transcript = [0u8; 32];
        transcript[..6].copy_from_slice(&[0x4f, 0x2a, 0x91, 0xc3, 0x0b, 0x7e]);

        assert_eq!(verification_code(&transcript), "4F2A-91C3-0B7E");
    }
}
