use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

const PASSPHRASE: &str = "torvpn.startup.code.v1.keep-it-out-of-source";

fn main() {
    let plaintext = std::env::args()
        .nth(1)
        .expect("usage: generate-code <plaintext>");

    let key = Sha256::digest(PASSPHRASE.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key).expect("AES-256 key");
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .expect("encrypt");

    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    println!(
        "ENCRYPTED_CODE_B64 = \"{}\"",
        base64::engine::general_purpose::STANDARD.encode(blob)
    );
}
