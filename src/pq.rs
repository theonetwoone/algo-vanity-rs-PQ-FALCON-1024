//! Algorand Falcon-1024 (scheme `f1`) account derivation.
//!
//! Matches go-algorand:
//! - key seed = SHA-512/256("PQK" || "f1" || entropy)
//! - Falcon-1024 keypair from that seed via SHAKE256
//! - address = SHA-512/256("PQA" || "f1" || salt || public_key)
//! - canonical salt = lowest byte whose address is not an Ed25519 point
//!
//! Wallets import the 25-word mnemonic of `entropy`, not the derived Falcon seed.

use algorand_falcon::det1024;
use curve25519_dalek::edwards::CompressedEdwardsY;
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha512_256};

pub const SCHEME_FALCON1024: &str = "f1";
const DOMAIN_KEY: &[u8] = b"PQK";
const DOMAIN_ADDRESS: &[u8] = b"PQA";
pub const FALCON1024_PK_LEN: usize = det1024::PUBLIC_KEY_SIZE;

#[derive(Debug)]
pub enum PqError {
    Keygen,
    /// No salt in 0..=255 produced an off-curve address. Effectively unreachable.
    NoCanonicalSalt,
}

impl std::fmt::Display for PqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PqError::Keygen => write!(f, "Falcon-1024 key generation failed"),
            PqError::NoCanonicalSalt => write!(f, "no off-curve address salt for this public key"),
        }
    }
}

pub struct FalconAccount {
    pub salt: u8,
    pub public_key: [u8; FALCON1024_PK_LEN],
    pub address: String,
}

impl FalconAccount {
    pub fn public_key_base64(&self) -> String {
        BASE64.encode(&self.public_key)
    }
}

/// Derive the canonical Falcon-1024 account for 32 bytes of mnemonic entropy.
pub fn falcon1024_account(entropy: &[u8; 32]) -> Result<FalconAccount, PqError> {
    let seed = sha512_256(&[DOMAIN_KEY, SCHEME_FALCON1024.as_bytes(), entropy]);
    // Same call as go-algorand crypto.GenerateFalconSigner: SHAKE256(seed) then det1024 keygen.
    let (pk, sk) = det1024::generate_key(&seed).map_err(|_| PqError::Keygen)?;
    // The expanded private key is recoverable from `entropy`. Drop it now.
    drop(sk);
    let public_key = pk.0;

    let (salt, raw) = canonical_address(&public_key)?;
    Ok(FalconAccount {
        salt,
        public_key,
        address: encode_address(&raw),
    })
}

fn canonical_address(public_key: &[u8]) -> Result<(u8, [u8; 32]), PqError> {
    for salt in 0..=u8::MAX {
        let raw = address_hash(public_key, salt);
        // Same predicate as basics.Address.IsPQCompliant: not an Ed25519 point.
        if CompressedEdwardsY(raw).decompress().is_none() {
            return Ok((salt, raw));
        }
    }
    Err(PqError::NoCanonicalSalt)
}

fn address_hash(public_key: &[u8], salt: u8) -> [u8; 32] {
    sha512_256(&[DOMAIN_ADDRESS, SCHEME_FALCON1024.as_bytes(), &[salt], public_key])
}

fn sha512_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha512_256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 32-byte address plus the last 4 bytes of SHA-512/256, base32 without padding.
pub fn encode_address(address: &[u8; 32]) -> String {
    let checksum = sha512_256(&[address]);
    let mut with_checksum = [0u8; 36];
    with_checksum[..32].copy_from_slice(address);
    with_checksum[32..].copy_from_slice(&checksum[28..32]);
    BASE32_NOPAD.encode(&with_checksum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha512_256_empty() {
        // NIST SHA-512/256("")
        let digest = sha512_256(&[&[]]);
        assert_eq!(
            hex_encode(&digest),
            "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"
        );
    }

    #[test]
    fn identity_is_an_ed25519_point() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(CompressedEdwardsY(identity).decompress().is_some());
    }

    #[test]
    fn algokey_falcon1024_vector() {
        // cmd/algokey/pq_test.go TestPQGenerateUsesMnemonicSizedEntropy
        let entropy: [u8; 32] = core::array::from_fn(|i| (i as u8) + 1);
        let account = falcon1024_account(&entropy).expect("keygen");
        assert_eq!(
            account.address,
            "ZEJ4BLG3XWAUUZQGCEDJLYIC6D2NCWHRSX5DJMDPE54PXXR7G3PCQTARXU"
        );
        assert_eq!(account.address.len(), 58);
        assert_eq!(account.public_key.len(), 1793);
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0xf) as usize] as char);
        }
        out
    }
}
