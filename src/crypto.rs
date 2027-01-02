//! Bitwarden EncString interoperability using RustCrypto primitives.
//! Only authenticated type-2 encryption is accepted. Never downgrade to unauthenticated CBC.
use crate::security::*;
use aes::Aes256;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
pub type Key = Zeroizing<Vec<u8>>;
pub fn decode(s: &str) -> Result<Key> {
    B64.decode(s)
        .map(Zeroizing::new)
        .map_err(|_| "Invalid encrypted vault data.")
}
pub fn master(password: &str, email: &str, kdf: &Value) -> Result<Key> {
    let n = kdf["kdfIterations"]
        .as_u64()
        .ok_or("Missing KDF parameters.")?;
    let salt = match kdf.get("salt") {
        None | Some(Value::Null) => email.trim().to_lowercase(),
        Some(Value::String(s))
            if !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control) =>
        {
            s.trim().to_lowercase()
        }
        _ => return Err("Invalid password salt in prelogin response."),
    };
    let mut key = Zeroizing::new(vec![0; 32]);
    match kdf["kdf"].as_u64() {
        Some(0) if (5_000..=2_000_000).contains(&n) => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), n as u32, &mut key)
        }
        Some(1) => {
            let m = kdf["kdfMemory"].as_u64().ok_or("Missing Argon2 memory.")?;
            let p = kdf["kdfParallelism"]
                .as_u64()
                .ok_or("Missing Argon2 parallelism.")?;
            if !(2..=10).contains(&n) || !(16..=256).contains(&m) || !(1..=16).contains(&p) {
                return Err(
                    "KDF settings exceed this client's supported resource limits. Use the official client.",
                );
            }
            let params = argon2::Params::new(m as u32 * 1024, n as u32, p as u32, Some(32))
                .map_err(|_| "Invalid KDF parameters.")?;
            let mut memory = Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into_with_memory(
                    password.as_bytes(),
                    &Sha256::digest(salt.as_bytes()),
                    &mut key,
                    &mut memory,
                )
                .map_err(|_| "Unable to derive the vault key.")?;
        }
        _ => return Err("Unsupported KDF or unsafe resource parameters. Use the official client."),
    }
    Ok(key)
}
pub fn password_hash(master: &[u8], password: &str) -> Zeroizing<String> {
    let mut hash = Zeroizing::new([0; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master, password.as_bytes(), 1, hash.as_mut());
    Zeroizing::new(B64.encode(hash.as_slice()))
}
pub fn stretch(master: &[u8]) -> Result<Key> {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(master).map_err(|_| "Invalid master key.")?;
    let mut key = Zeroizing::new(vec![0; 64]);
    hk.expand(b"enc", &mut key[..32])
        .map_err(|_| "Invalid master key.")?;
    hk.expand(b"mac", &mut key[32..])
        .map_err(|_| "Invalid master key.")?;
    Ok(key)
}
pub fn decrypt(s: &str, key: &[u8]) -> Result<Key> {
    if key.len() != 64 || s.len() > MAX_STATE {
        return Err("Invalid encrypted vault data.");
    }
    let parts: Vec<_> = s
        .strip_prefix("2.")
        .ok_or("Unsupported vault encryption format. Use the official client.")?
        .split('|')
        .collect();
    if parts.len() != 3 {
        return Err("Invalid encrypted vault data.");
    }
    let iv = decode(parts[0])?;
    let data = decode(parts[1])?;
    let tag = decode(parts[2])?;
    if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 || tag.len() != 32 {
        return Err("Invalid encrypted vault data.");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).map_err(|_| "Invalid vault key.")?;
    mac.update(&iv);
    mac.update(&data);
    mac.verify_slice(&tag)
        .map_err(|_| "Encrypted vault authentication failed. Vault locked.")?;
    let mut out = data;
    let len = cbc::Decryptor::<Aes256>::new_from_slices(&key[..32], &iv)
        .map_err(|_| "Invalid vault key.")?
        .decrypt_padded_mut::<Pkcs7>(&mut out)
        .map_err(|_| "Unable to decrypt vault data.")?
        .len();
    out.truncate(len);
    Ok(out)
}
pub fn encrypt(data: &[u8], key: &[u8]) -> Result<String> {
    if key.len() != 64 {
        return Err("Invalid vault key.");
    }
    let mut iv = [0; 16];
    getrandom::getrandom(&mut iv).map_err(|_| "Secure random source unavailable.")?;
    let mut buffer = Zeroizing::new(vec![0; data.len() + 16]);
    buffer[..data.len()].copy_from_slice(data);
    let encrypted = cbc::Encryptor::<Aes256>::new_from_slices(&key[..32], &iv)
        .map_err(|_| "Invalid vault key.")?
        .encrypt_padded_mut::<Pkcs7>(&mut buffer, data.len())
        .map_err(|_| "Unable to encrypt vault data.")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).map_err(|_| "Invalid vault key.")?;
    mac.update(&iv);
    mac.update(encrypted);
    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(encrypted),
        B64.encode(mac.finalize().into_bytes())
    ))
}
pub fn string(s: &str, key: &[u8]) -> Result<Zeroizing<String>> {
    let bytes = decrypt(s, key)?;
    std::str::from_utf8(&bytes)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| "Invalid encrypted text.")
}
