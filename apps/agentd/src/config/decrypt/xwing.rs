// SPDX-License-Identifier: AGPL-3.0-only
//! **MLKEM768-X25519** (X-Wing) under **HPKE base mode** — the post-quantum
//! hybrid that age's `mlkem768x25519` recipient stanza is built on
//! (C2SP age §"The MLKEM768-X25519 (i.e. X-Wing) hybrid post-quantum
//! recipient type"; draft-ietf-hpke-pq-03; RFC 9180).
//!
//! The key is a 32-byte seed. SHAKE256 expands it to the ML-KEM-768 seed
//! (d ‖ z) and an X25519 scalar; a shared secret is SHA3-256 over both KEMs'
//! secrets, the X25519 ciphertext and public key, and the X-Wing label. It
//! stays secret while EITHER half holds: ML-KEM against a quantum computer,
//! X25519 against a flaw in ML-KEM.
//!
//! ML-KEM itself, SHA3-256 and the HPKE primitives are aws-lc-rs's safe API.
//! Two calls aws-lc-rs does not expose go to aws-lc directly: SHAKE256, and
//! ML-KEM key generation from a seed (`EVP_PKEY_keygen_deterministic`).
//! X25519 is the sibling RFC 7748 ladder.

use super::x25519;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};

/// The KEM's identifier in HPKE (draft-ietf-hpke-pq-03).
const KEM_ID: u16 = 0x647a;
/// HKDF-SHA256 and ChaCha20Poly1305, as age fixes them.
const KDF_ID: u16 = 0x0001;
const AEAD_ID: u16 = 0x0003;
/// `\.//^\`
const LABEL: &[u8; 6] = b"\\.//^\\";

const MLKEM_PK: usize = 1184;
const MLKEM_SK: usize = 2400;
const MLKEM_CT: usize = 1088;
/// The encapsulated key: the ML-KEM ciphertext, then the X25519 share.
pub const ENC_LEN: usize = MLKEM_CT + 32;
/// The recipient: the ML-KEM encapsulation key, then the X25519 public key.
pub const PUBLIC_LEN: usize = MLKEM_PK + 32;

/// A decapsulation key, expanded once from its 32-byte seed.
pub struct Identity {
    mlkem: DecapsulationKey,
    mlkem_public: Vec<u8>,
    x25519: [u8; 32],
    x25519_public: [u8; 32],
}

impl Identity {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Identity, String> {
        let expanded = shake256::<96>(seed)?;
        let (sk, pk) = mlkem768_from_seed(expanded[..64].try_into().expect("64 bytes"))?;
        let mlkem = DecapsulationKey::new(&ML_KEM_768, &sk)
            .map_err(|_| "x-wing: ML-KEM rejected its own key".to_string())?;
        let x25519: [u8; 32] = expanded[64..].try_into().expect("32 bytes");
        Ok(Identity {
            mlkem,
            mlkem_public: pk,
            x25519,
            x25519_public: x25519::public_key(&x25519),
        })
    }

    /// The recipient (public key) this identity opens.
    pub fn public(&self) -> Vec<u8> {
        let mut out = self.mlkem_public.clone();
        out.extend_from_slice(&self.x25519_public);
        out
    }

    /// X-Wing Decapsulate. An all-zero X25519 secret (a low-order share)
    /// is refused, as age requires.
    fn decapsulate(&self, enc: &[u8]) -> Result<[u8; 32], String> {
        if enc.len() != ENC_LEN {
            return Err(format!("x-wing: enc is {} bytes, not {ENC_LEN}", enc.len()));
        }
        let (ct_m, ct_x) = enc.split_at(MLKEM_CT);
        let ct_x: &[u8; 32] = ct_x.try_into().expect("32 bytes");
        let ss_m = self
            .mlkem
            .decapsulate(Ciphertext::from(ct_m))
            .map_err(|_| "x-wing: ML-KEM decapsulation failed".to_string())?;
        let ss_x = x25519::agree(&self.x25519, ct_x)?;
        Ok(combine(ss_m.as_ref(), &ss_x, ct_x, &self.x25519_public))
    }
}

/// X-Wing Encapsulate to `public` — the half tests and tooling use.
fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), String> {
    if public.len() != PUBLIC_LEN {
        return Err(format!(
            "x-wing: recipient is {} bytes, not {PUBLIC_LEN}",
            public.len()
        ));
    }
    let (pk_m, pk_x) = public.split_at(MLKEM_PK);
    let pk_x: &[u8; 32] = pk_x.try_into().expect("32 bytes");
    let ek = EncapsulationKey::new(&ML_KEM_768, pk_m)
        .map_err(|_| "x-wing: bad ML-KEM encapsulation key".to_string())?;
    let (ct_m, ss_m) = ek
        .encapsulate()
        .map_err(|_| "x-wing: ML-KEM encapsulation failed".to_string())?;
    let mut eph = [0u8; 32];
    aws_lc_rs::rand::fill(&mut eph).map_err(|_| "rng")?;
    let ct_x = x25519::public_key(&eph);
    let ss_x = x25519::agree(&eph, pk_x)?;
    let mut enc = ct_m.as_ref().to_vec();
    enc.extend_from_slice(&ct_x);
    Ok((enc, combine(ss_m.as_ref(), &ss_x, &ct_x, pk_x)))
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> [u8; 32] {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA3_256);
    c.update(ss_m);
    c.update(ss_x);
    c.update(ct_x);
    c.update(pk_x);
    c.update(LABEL);
    c.finish().as_ref().try_into().expect("32 bytes")
}

// ── HPKE base mode (RFC 9180 §5.1, §6.1), single-shot ──────────────────────

fn suite_id() -> [u8; 10] {
    let mut s = [0u8; 10];
    s[..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    s[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    s[8..].copy_from_slice(&AEAD_ID.to_be_bytes());
    s
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for p in parts {
        c.update(p);
    }
    c.sign().as_ref().try_into().expect("32 bytes")
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac(salt, &[b"HPKE-v1", &suite_id(), label, ikm])
}

/// HKDF-Expand for L ≤ 32: one block.
fn labeled_expand(prk: &[u8; 32], label: &[u8], info: &[u8], len: u16) -> Vec<u8> {
    debug_assert!(len <= 32);
    let t = hmac(
        prk,
        &[
            &len.to_be_bytes(),
            b"HPKE-v1",
            &suite_id(),
            label,
            info,
            &[1],
        ],
    );
    t[..usize::from(len)].to_vec()
}

/// The AEAD key and the first nonce, from the KEM's shared secret.
fn key_schedule(shared: &[u8; 32], info: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let mut ctx = vec![0u8]; // mode_base
    ctx.extend_from_slice(&labeled_extract(&[], b"psk_id_hash", &[]));
    ctx.extend_from_slice(&labeled_extract(&[], b"info_hash", info));
    let secret = labeled_extract(shared, b"secret", &[]);
    let key = labeled_expand(&secret, b"key", &ctx, 32);
    let nonce = labeled_expand(&secret, b"base_nonce", &ctx, 12);
    (key, nonce.try_into().expect("12 bytes"))
}

/// Why [`open`] produced nothing.
#[derive(Debug)]
pub enum Unopened {
    /// The input is malformed or hostile (a wrong length, a low-order X25519
    /// share): an error whatever key is tried.
    Refused(String),
    /// Sealed to another key (or tampered with): try the next one.
    NotForThisKey,
}

/// HPKE OpenBase with the empty aad.
pub fn open(id: &Identity, enc: &[u8], info: &[u8], ct: &[u8]) -> Result<Vec<u8>, Unopened> {
    let shared = id.decapsulate(enc).map_err(Unopened::Refused)?;
    let (key, nonce) = key_schedule(&shared, info);
    let mut buf = ct.to_vec();
    super::agefile::aead_open(&key, &nonce, &mut buf)
        .map(<[u8]>::to_vec)
        .map_err(|_| Unopened::NotForThisKey)
}

/// HPKE SealBase with the empty aad: `(enc, ciphertext)`.
pub fn seal(public: &[u8], info: &[u8], pt: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (enc, shared) = encapsulate(public)?;
    let (key, nonce) = key_schedule(&shared, info);
    Ok((enc, super::agefile::aead_seal(&key, &nonce, pt)?))
}

// ── the two calls aws-lc-rs does not expose ────────────────────────────────

/// SHAKE256(input) truncated to N bytes.
fn shake256<const N: usize>(input: &[u8]) -> Result<[u8; N], String> {
    use aws_lc_sys as sys;
    let mut out = [0u8; N];
    // SAFETY: a fresh context is checked for null, used only here and freed
    // on every path; every pointer passed is to a live buffer of the length
    // passed with it.
    let ok = unsafe {
        let ctx = sys::EVP_MD_CTX_new();
        if ctx.is_null() {
            return Err("shake256: no context".into());
        }
        let ok = sys::EVP_DigestInit_ex(ctx, sys::EVP_shake256(), std::ptr::null_mut()) == 1
            && sys::EVP_DigestUpdate(ctx, input.as_ptr().cast(), input.len()) == 1
            && sys::EVP_DigestFinalXOF(ctx, out.as_mut_ptr(), N) == 1;
        sys::EVP_MD_CTX_free(ctx);
        ok
    };
    if ok {
        Ok(out)
    } else {
        Err("shake256 failed".into())
    }
}

/// ML-KEM-768 KeyGen_internal(d, z) from the 64-byte seed d ‖ z (FIPS 203
/// §6.1): `(decapsulation key, encapsulation key)`, raw.
fn mlkem768_from_seed(seed: &[u8; 64]) -> Result<(Vec<u8>, Vec<u8>), String> {
    use aws_lc_sys as sys;
    let mut sk = vec![0u8; MLKEM_SK];
    let mut pk = vec![0u8; MLKEM_PK];
    // SAFETY: the context and the key are checked for null and freed on every
    // path; `seed_len` and the out-lengths are in/out sizes of the live
    // buffers passed with them.
    let ok = unsafe {
        let ctx = sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_KEM, std::ptr::null_mut());
        if ctx.is_null() {
            return Err("ml-kem: no context".into());
        }
        let mut key: *mut sys::EVP_PKEY = std::ptr::null_mut();
        let mut seed_len = seed.len();
        let mut sk_len = sk.len();
        let mut pk_len = pk.len();
        let ok = sys::EVP_PKEY_CTX_kem_set_params(ctx, sys::NID_MLKEM768) == 1
            && sys::EVP_PKEY_keygen_init(ctx) == 1
            && sys::EVP_PKEY_keygen_deterministic(ctx, &mut key, seed.as_ptr(), &mut seed_len) == 1
            && !key.is_null()
            && sys::EVP_PKEY_get_raw_private_key(key, sk.as_mut_ptr(), &mut sk_len) == 1
            && sys::EVP_PKEY_get_raw_public_key(key, pk.as_mut_ptr(), &mut pk_len) == 1
            && sk_len == MLKEM_SK
            && pk_len == MLKEM_PK;
        if !key.is_null() {
            sys::EVP_PKEY_free(key);
        }
        sys::EVP_PKEY_CTX_free(ctx);
        ok
    };
    if ok {
        Ok((sk, pk))
    } else {
        Err("ml-kem: key generation from the seed failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_open_round_trips_and_a_stranger_cannot_open() {
        let id = Identity::from_seed(&[7u8; 32]).unwrap();
        assert_eq!(id.public().len(), PUBLIC_LEN);
        let (enc, ct) = seal(&id.public(), b"info", b"sixteen byte key").unwrap();
        assert_eq!(enc.len(), ENC_LEN);
        assert_eq!(open(&id, &enc, b"info", &ct).unwrap(), b"sixteen byte key");
        assert!(matches!(
            open(&id, &enc, b"other info", &ct),
            Err(Unopened::NotForThisKey)
        ));
        let stranger = Identity::from_seed(&[8u8; 32]).unwrap();
        assert!(matches!(
            open(&stranger, &enc, b"info", &ct),
            Err(Unopened::NotForThisKey)
        ));
    }

    #[test]
    fn the_seed_decides_the_key() {
        let a = Identity::from_seed(&[1u8; 32]).unwrap().public();
        assert_eq!(a, Identity::from_seed(&[1u8; 32]).unwrap().public());
        assert_ne!(a, Identity::from_seed(&[2u8; 32]).unwrap().public());
    }
}
