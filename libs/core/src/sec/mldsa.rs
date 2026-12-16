// SPDX-License-Identifier: AGPL-3.0-only
//! **ML-DSA** (FIPS 204) signatures in JOSE — RFC 9964: the algorithms
//! `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, and the `AKP` (Algorithm Key
//! Pair) JWK that carries their public key in `pub`. Pure ML-DSA with the
//! empty context, as the RFC requires. The one place agentd verifies a
//! post-quantum signature, so every JWS verifier (inbound tokens, WIMSE,
//! ID tokens) accepts the same algorithms the same way.
//!
//! The cryptography is aws-lc-rs, the library rustls's provider already
//! builds.

use crate::b64;
use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87, UnparsedPublicKey};
use serde_json::Value;

/// The JWS `alg` values, weakest first.
pub const ALGS: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// The verification algorithm and public-key length for `alg`.
fn param(
    alg: &str,
) -> Option<(
    &'static aws_lc_rs::signature::PqdsaVerificationAlgorithm,
    usize,
)> {
    match alg {
        "ML-DSA-44" => Some((&ML_DSA_44, 1312)),
        "ML-DSA-65" => Some((&ML_DSA_65, 1952)),
        "ML-DSA-87" => Some((&ML_DSA_87, 2592)),
        _ => None,
    }
}

/// Whether `alg` is one of [`ALGS`].
pub fn is_ml_dsa(alg: &str) -> bool {
    param(alg).is_some()
}

/// Whether `jwk` is an AKP key for `alg`. RFC 9964 §3 makes the key's own
/// `alg` REQUIRED, so a key is used with exactly the algorithm it names.
pub fn fits(alg: &str, jwk: &Value) -> bool {
    is_ml_dsa(alg) && jwk["kty"] == "AKP" && jwk["alg"] == alg
}

/// The raw public key of an AKP `jwk` for `alg`, length-checked.
pub fn public_of(alg: &str, jwk: &Value) -> Option<Vec<u8>> {
    let (_, len) = param(alg)?;
    if !fits(alg, jwk) || jwk.get("priv").is_some() {
        return None;
    }
    b64::url_decode(jwk["pub"].as_str()?)
        .ok()
        .filter(|p| p.len() == len)
}

/// Whether `sig` is an `alg` signature over `input` by the raw public key
/// `public`.
pub fn verify_raw(alg: &str, public: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let Some((v, len)) = param(alg) else {
        return false;
    };
    public.len() == len && UnparsedPublicKey::new(v, public).verify(input, sig).is_ok()
}

/// Whether `sig` is an `alg` signature over `input` by the AKP key `jwk`.
pub fn verify(alg: &str, jwk: &Value, input: &[u8], sig: &[u8]) -> bool {
    public_of(alg, jwk).is_some_and(|p| verify_raw(alg, &p, input, sig))
}

/// Sign with the key a 32-byte seed derives (RFC 9964 §4: the seed IS the
/// private key): `(AKP public JWK, signing function)`. For tests and the
/// mock issuers.
#[cfg(any(test, feature = "mock-models"))]
pub fn key_from_seed(alg: &str, seed: &[u8; 32]) -> (Value, impl Fn(&[u8]) -> Vec<u8>) {
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    let signing = match alg {
        "ML-DSA-44" => &ML_DSA_44_SIGNING,
        "ML-DSA-65" => &ML_DSA_65_SIGNING,
        "ML-DSA-87" => &ML_DSA_87_SIGNING,
        a => panic!("not an ML-DSA alg: {a}"),
    };
    let kp = PqdsaKeyPair::from_seed(signing, seed).expect("a 32-byte seed");
    let jwk = serde_json::json!({
        "kty": "AKP",
        "alg": alg,
        "pub": b64::url_nopad(kp.public_key().as_ref()),
    });
    let sign = move |msg: &[u8]| {
        let mut sig = vec![0u8; signing.signature_len()];
        let n = kp.sign(msg, &mut sig).expect("sign");
        sig.truncate(n);
        sig
    };
    (jwk, sign)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(alg: &str) -> Value {
        let text = match alg {
            "ML-DSA-44" => include_str!("testdata/rfc9964-ML-DSA-44.json"),
            "ML-DSA-65" => include_str!("testdata/rfc9964-ML-DSA-65.json"),
            _ => include_str!("testdata/rfc9964-ML-DSA-87.json"),
        };
        serde_json::from_str(text).unwrap()
    }

    /// RFC 9964 Appendix A.1: each JOSE example verifies with its key, and
    /// does not once a byte of the payload changes.
    #[test]
    fn the_rfc_examples_verify() {
        for alg in ALGS {
            let ex = example(alg);
            let jws = ex["jws"].as_str().unwrap();
            let (input, sig) = jws.rsplit_once('.').unwrap();
            let sig = b64::url_decode(sig).unwrap();
            assert!(verify(alg, &ex["jwk"], input.as_bytes(), &sig), "{alg}");
            let mut tampered = input.as_bytes().to_vec();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(!verify(alg, &ex["jwk"], &tampered, &sig), "{alg}");
            // The key names its algorithm: another one is refused.
            let other = ALGS.iter().find(|a| **a != alg).unwrap();
            assert!(!verify(other, &ex["jwk"], input.as_bytes(), &sig));
        }
    }

    /// RFC 9964 §4: the all-zero seed of the examples derives their key.
    #[test]
    fn the_zero_seed_derives_the_rfc_key() {
        for alg in ALGS {
            let (jwk, _) = key_from_seed(alg, &[0u8; 32]);
            assert_eq!(jwk["pub"], example(alg)["jwk"]["pub"], "{alg}");
        }
    }

    #[test]
    fn a_wrong_shape_is_refused() {
        let (jwk, sign) = key_from_seed("ML-DSA-44", &[9u8; 32]);
        let sig = sign(b"msg");
        assert!(verify("ML-DSA-44", &jwk, b"msg", &sig));
        let mut k = jwk.clone();
        k["kty"] = "OKP".into();
        assert!(!verify("ML-DSA-44", &k, b"msg", &sig));
        let mut k = jwk.clone();
        k["priv"] = "AAAA".into();
        assert!(
            !verify("ML-DSA-44", &k, b"msg", &sig),
            "a private JWK is not a public key"
        );
        let mut k = jwk;
        k["pub"] = "AAAA".into();
        assert!(!verify("ML-DSA-44", &k, b"msg", &sig));
        assert!(!is_ml_dsa("ML-DSA-99"));
    }
}
