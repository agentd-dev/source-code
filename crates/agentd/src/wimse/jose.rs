// SPDX-License-Identifier: AGPL-3.0-only
//! **Keys and algorithms** for WIMSE (RFC 0060 §7a): JWKs to verifiers and
//! signers, and compact JWS, all on `ring`.
//!
//! The algorithms, for an issuer's signature over a WIT and for the `cnf`
//! key a proof is made with alike:
//!
//! | `alg` | key | signature bytes |
//! |---|---|---|
//! | `ES256` | EC P-256 | raw `r‖s`, 64 bytes |
//! | `ES384` | EC P-384 | raw `r‖s`, 96 bytes |
//! | `RS256` | RSA ≥ 2048 bits | PKCS #1 v1.5, SHA-256 |
//! | `PS256` | RSA ≥ 2048 bits | RSASSA-PSS, SHA-256, MGF1 SHA-256, salt 32 |
//! | `Ed25519`, `EdDSA` | OKP Ed25519 | 64 bytes |
//! | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | AKP (RFC 9964), post-quantum | 2420, 3309, 4627 bytes |
//!
//! The same bytes serve JWS (RFC 7518 §3) and RFC 9421 (§3.3), so one
//! signer and one verifier do both. `none`, every HMAC algorithm (a public
//! key must never verify as a shared secret) and every encryption algorithm
//! are refused, each with its reason; so is anything else. ML-DSA is
//! aws-lc's ([`crate::sec::mldsa`]); the rest are `ring`.
//!
//! Private keys come as a JWK (`d`, and for RSA the CRT members) or as a
//! PKCS #8 PEM `PRIVATE KEY`. A private key is checked against the public
//! JWK it must belong to ([`SigningKey::matches`]): a WIT's `cnf.jwk`.

use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair};
use serde_json::{Value, json};

use crate::b64;
use crate::sec::mldsa;

/// The algorithms agentd verifies and signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    Es256,
    Es384,
    Rs256,
    Ps256,
    /// The fully-specified Ed25519 identifier (RFC 9864).
    Ed25519,
    /// The polymorphic EdDSA identifier, Ed25519 curve only.
    EdDsa,
    /// ML-DSA (FIPS 204), post-quantum, RFC 9964.
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Alg {
    /// Every algorithm, for tests and listings.
    pub const ALL: [Alg; 9] = [
        Alg::Es256,
        Alg::Es384,
        Alg::Rs256,
        Alg::Ps256,
        Alg::Ed25519,
        Alg::EdDsa,
        Alg::MlDsa44,
        Alg::MlDsa65,
        Alg::MlDsa87,
    ];

    /// The JOSE name.
    pub fn as_str(self) -> &'static str {
        match self {
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
            Alg::Rs256 => "RS256",
            Alg::Ps256 => "PS256",
            Alg::Ed25519 => "Ed25519",
            Alg::EdDsa => "EdDSA",
            Alg::MlDsa44 => "ML-DSA-44",
            Alg::MlDsa65 => "ML-DSA-65",
            Alg::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Parse a JOSE `alg`, refusing everything outside the table with the
    /// reason it is refused.
    pub fn parse(s: &str) -> Result<Alg, String> {
        Ok(match s {
            "ES256" => Alg::Es256,
            "ES384" => Alg::Es384,
            "RS256" => Alg::Rs256,
            "PS256" => Alg::Ps256,
            "Ed25519" => Alg::Ed25519,
            "EdDSA" => Alg::EdDsa,
            "ML-DSA-44" => Alg::MlDsa44,
            "ML-DSA-65" => Alg::MlDsa65,
            "ML-DSA-87" => Alg::MlDsa87,
            "none" | "None" | "NONE" => {
                return Err("alg none: an unsigned token proves nothing".into());
            }
            a if a.starts_with("HS") => {
                return Err(format!(
                    "alg {a}: a symmetric (HMAC) algorithm — a public key must never verify as a shared secret"
                ));
            }
            a if a.starts_with("RSA")
                || a.starts_with("A1")
                || a.starts_with("A2")
                || a.starts_with("ECDH")
                || a == "dir" =>
            {
                return Err(format!("alg {a}: an encryption algorithm, not a signature"));
            }
            a => {
                return Err(format!(
                    "alg {a:?} is not one agentd accepts (ES256, ES384, RS256, PS256, Ed25519, EdDSA, ML-DSA-44, ML-DSA-65, ML-DSA-87)"
                ));
            }
        })
    }

    /// The key a JWK must be for this algorithm.
    fn fits(self, jwk: &Value) -> bool {
        match self {
            Alg::Es256 => jwk["kty"] == "EC" && jwk["crv"] == "P-256",
            Alg::Es384 => jwk["kty"] == "EC" && jwk["crv"] == "P-384",
            Alg::Rs256 | Alg::Ps256 => jwk["kty"] == "RSA",
            Alg::Ed25519 | Alg::EdDsa => jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519",
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => mldsa::fits(self.as_str(), jwk),
        }
    }

    fn is_ml_dsa(self) -> bool {
        matches!(self, Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87)
    }

    /// The algorithms a JWK with no `alg` member may be used with.
    fn candidates(jwk: &Value) -> Vec<Alg> {
        Alg::ALL.into_iter().filter(|a| a.fits(jwk)).collect()
    }
}

impl std::fmt::Display for Alg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A JWK member, base64url-decoded.
fn member(jwk: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = jwk[name]
        .as_str()
        .ok_or_else(|| format!("the JWK has no {name}"))?;
    b64::url_decode(s).map_err(|e| format!("the JWK's {name} is not base64url: {e}"))
}

/// Strip leading zero bytes (RSA integers compare without them).
fn unpad(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

/// The public material of a key, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Material {
    /// Uncompressed SEC1 point `04‖x‖y`.
    Ec {
        point: Vec<u8>,
    },
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ed25519 {
        x: Vec<u8>,
    },
    /// An ML-DSA public key, raw (`pub`).
    Akp {
        public: Vec<u8>,
    },
}

/// A public key bound to one algorithm: a verifier.
#[derive(Debug, Clone)]
pub struct PublicKey {
    alg: Alg,
    material: Material,
    kid: Option<String>,
    jwk: Value,
}

impl PublicKey {
    /// A verifier for JWK `jwk` under `alg`. A JWK naming another `alg` is
    /// refused; one whose `use` is not `sig` too.
    pub fn from_jwk(jwk: &Value, alg: Alg) -> Result<PublicKey, String> {
        if !jwk.is_object() {
            return Err("a JWK is a JSON object".into());
        }
        if let Some(a) = jwk.get("alg").filter(|v| !v.is_null())
            && a.as_str() != Some(alg.as_str())
        {
            return Err(format!("the JWK is for alg {a}, and {alg} was asked for"));
        }
        if let Some(u) = jwk.get("use").filter(|v| !v.is_null())
            && u != "sig"
        {
            return Err(format!("the JWK's use is {u}, not sig"));
        }
        // EC and OKP keep the private key in `d`; RSA also in its CRT
        // members (RFC 7518 §6.3.2); AKP in `priv` (RFC 9964). A public
        // JWK carries none of them.
        if let Some(m) = ["d", "p", "q", "dp", "dq", "qi", "oth", "priv"]
            .into_iter()
            .find(|m| jwk.get(m).is_some())
        {
            return Err(format!("a public JWK carries no private member {m}"));
        }
        if !alg.fits(jwk) {
            return Err(format!(
                "the JWK (kty {}, crv {}) is not a key for {alg}",
                jwk["kty"], jwk["crv"]
            ));
        }
        let material = match alg {
            Alg::Es256 | Alg::Es384 => {
                let len = if alg == Alg::Es256 { 32 } else { 48 };
                let (x, y) = (member(jwk, "x")?, member(jwk, "y")?);
                if x.len() != len || y.len() != len {
                    return Err(format!("the JWK's x and y are not {len} bytes each"));
                }
                let mut point = Vec::with_capacity(1 + 2 * len);
                point.push(0x04);
                point.extend(x);
                point.extend(y);
                Material::Ec { point }
            }
            Alg::Rs256 | Alg::Ps256 => {
                let (n, e) = (member(jwk, "n")?, member(jwk, "e")?);
                let (n, e) = (unpad(&n).to_vec(), unpad(&e).to_vec());
                if n.len() < 256 {
                    return Err("the RSA key is shorter than 2048 bits".into());
                }
                if e.is_empty() {
                    return Err("the RSA key's exponent is zero".into());
                }
                Material::Rsa { n, e }
            }
            Alg::Ed25519 | Alg::EdDsa => {
                let x = member(jwk, "x")?;
                if x.len() != 32 {
                    return Err("the JWK's x is not 32 bytes".into());
                }
                Material::Ed25519 { x }
            }
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => Material::Akp {
                public: mldsa::public_of(alg.as_str(), jwk)
                    .ok_or_else(|| format!("the JWK's pub is not an {alg} public key"))?,
            },
        };
        Ok(PublicKey {
            alg,
            material,
            kid: jwk["kid"].as_str().map(str::to_string),
            jwk: jwk.clone(),
        })
    }

    /// A verifier for a JWK that must carry its own `alg` (a WIT's
    /// `cnf.jwk`: "an alg field MUST be present", creds §5.1).
    pub fn from_jwk_with_alg(jwk: &Value) -> Result<PublicKey, String> {
        let a = jwk["alg"]
            .as_str()
            .ok_or("the JWK has no alg member, and one is required")?;
        PublicKey::from_jwk(jwk, Alg::parse(a)?)
    }

    /// The algorithm this key verifies.
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// The JWK's `kid`, if it has one.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The JWK as given.
    pub fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// Whether `sig` is a valid signature over `msg` by this key under its
    /// algorithm.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        use signature::{
            ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
            RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
        };
        match (&self.material, self.alg) {
            (Material::Ec { point }, Alg::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(msg, sig)
                    .is_ok()
            }
            (Material::Ec { point }, Alg::Es384) => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                    .verify(msg, sig)
                    .is_ok()
            }
            (Material::Rsa { n, e }, Alg::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok(),
            (Material::Rsa { n, e }, Alg::Ps256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA256, msg, sig)
                .is_ok(),
            (Material::Ed25519 { x }, Alg::Ed25519 | Alg::EdDsa) => {
                UnparsedPublicKey::new(&ED25519, x).verify(msg, sig).is_ok()
            }
            (Material::Akp { public }, a) if a.is_ml_dsa() => {
                mldsa::verify_raw(a.as_str(), public, msg, sig)
            }
            _ => false,
        }
    }

    /// Whether `other` is the same key (the same public material; `kid`,
    /// `alg` and other members aside).
    pub fn same_key(&self, other: &PublicKey) -> bool {
        self.material == other.material
    }
}

/// A key set (RFC 7517 §5) read for its signature keys: each usable key,
/// with every algorithm it may verify. A key naming an `alg` is that one;
/// one without is tried under each algorithm its type fits. Keys that are
/// for encryption, or unusable, are skipped rather than refusing the set.
pub fn keys_of_set(jwks: &Value) -> Vec<PublicKey> {
    let keys = jwks["keys"].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for k in &keys {
        let algs = match k["alg"].as_str() {
            Some(a) => match Alg::parse(a) {
                Ok(a) => vec![a],
                Err(_) => continue,
            },
            None => Alg::candidates(k),
        };
        for a in algs {
            if let Ok(pk) = PublicKey::from_jwk(k, a) {
                out.push(pk);
            }
        }
    }
    out
}

enum Pair {
    Ec(signature::EcdsaKeyPair),
    Rsa(ring::rsa::KeyPair),
    Ed(signature::Ed25519KeyPair),
    MlDsa(aws_lc_rs::signature::PqdsaKeyPair),
}

/// A private key bound to one algorithm: a signer.
pub struct SigningKey {
    pair: Pair,
    public: PublicKey,
    rng: SystemRandom,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the private material.
        write!(f, "SigningKey({}, {:?})", self.public.alg, self.public.kid)
    }
}

impl SigningKey {
    /// A key from its text: a private JWK (JSON) or a PKCS #8 PEM.
    pub fn parse(text: &str, alg: Alg) -> Result<SigningKey, String> {
        let t = text.trim();
        if t.starts_with('{') {
            let jwk: Value =
                serde_json::from_str(t).map_err(|e| format!("the key is not a JWK: {e}"))?;
            SigningKey::from_jwk(&jwk, alg)
        } else if t.starts_with("-----BEGIN") {
            SigningKey::from_pem(t, alg)
        } else {
            Err("the key is neither a private JWK nor a PKCS #8 PEM".into())
        }
    }

    /// A key from a private JWK (`d`; for RSA also `p`, `q`, `dp`, `dq`,
    /// `qi`).
    pub fn from_jwk(jwk: &Value, alg: Alg) -> Result<SigningKey, String> {
        if !alg.fits(jwk) {
            return Err(format!(
                "the private JWK (kty {}, crv {}) is not a key for {alg}",
                jwk["kty"], jwk["crv"]
            ));
        }
        if let Some(a) = jwk["alg"].as_str()
            && a != alg.as_str()
        {
            return Err(format!("the private JWK is for alg {a}, not {alg}"));
        }
        let rng = SystemRandom::new();
        let bad = |what: &str| format!("the private JWK is not a valid {alg} key ({what})");
        let pair = match alg {
            Alg::Es256 | Alg::Es384 => {
                let ring_alg = if alg == Alg::Es256 {
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING
                } else {
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING
                };
                let (x, y, d) = (member(jwk, "x")?, member(jwk, "y")?, member(jwk, "d")?);
                let mut point = vec![0x04];
                point.extend(x);
                point.extend(y);
                Pair::Ec(
                    signature::EcdsaKeyPair::from_private_key_and_public_key(
                        ring_alg, &d, &point, &rng,
                    )
                    .map_err(|e| bad(&e.to_string()))?,
                )
            }
            Alg::Rs256 | Alg::Ps256 => {
                let get = |m: &str| member(jwk, m);
                let comps = ring::rsa::KeyPairComponents {
                    public_key: ring::rsa::PublicKeyComponents {
                        n: get("n")?,
                        e: get("e")?,
                    },
                    d: get("d")?,
                    p: get("p")?,
                    q: get("q")?,
                    dP: get("dp")?,
                    dQ: get("dq")?,
                    qInv: get("qi")?,
                };
                Pair::Rsa(
                    ring::rsa::KeyPair::from_components(&comps).map_err(|e| bad(&e.to_string()))?,
                )
            }
            Alg::Ed25519 | Alg::EdDsa => {
                let (x, d) = (member(jwk, "x")?, member(jwk, "d")?);
                Pair::Ed(
                    signature::Ed25519KeyPair::from_seed_and_public_key(&d, &x)
                        .map_err(|e| bad(&e.to_string()))?,
                )
            }
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => {
                // RFC 9964 §4: `priv` is the 32-byte seed, and nothing else.
                let seed = member(jwk, "priv")?;
                if seed.len() != 32 {
                    return Err(bad("priv is not a 32-byte seed"));
                }
                let pair =
                    aws_lc_rs::signature::PqdsaKeyPair::from_seed(ml_dsa_signing(alg), &seed)
                        .map_err(|e| bad(&e.to_string()))?;
                if b64::url_nopad(aws_lc_rs::signature::KeyPair::public_key(&pair).as_ref())
                    != jwk["pub"].as_str().unwrap_or_default()
                {
                    return Err(bad("pub is not the key priv derives"));
                }
                Pair::MlDsa(pair)
            }
        };
        SigningKey::finish(pair, alg, jwk["kid"].as_str(), rng)
    }

    /// A key from a PKCS #8 PEM (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &str, alg: Alg) -> Result<SigningKey, String> {
        let der = pem_der(pem, "PRIVATE KEY")?;
        SigningKey::from_pkcs8(&der, alg)
    }

    /// A key from PKCS #8 DER.
    pub fn from_pkcs8(der: &[u8], alg: Alg) -> Result<SigningKey, String> {
        let rng = SystemRandom::new();
        let bad =
            |e: ring::error::KeyRejected| format!("the PKCS #8 key is not a valid {alg} key ({e})");
        let pair = match alg {
            Alg::Es256 => Pair::Ec(
                signature::EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &rng,
                )
                .map_err(bad)?,
            ),
            Alg::Es384 => Pair::Ec(
                signature::EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &rng,
                )
                .map_err(bad)?,
            ),
            Alg::Rs256 | Alg::Ps256 => Pair::Rsa(ring::rsa::KeyPair::from_pkcs8(der).map_err(bad)?),
            Alg::Ed25519 | Alg::EdDsa => {
                Pair::Ed(signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(bad)?)
            }
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => Pair::MlDsa(
                aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(ml_dsa_signing(alg), der)
                    .map_err(|e| format!("the PKCS #8 key is not a valid {alg} key ({e})"))?,
            ),
        };
        SigningKey::finish(pair, alg, None, rng)
    }

    /// Derive the public half and bind it.
    fn finish(
        pair: Pair,
        alg: Alg,
        kid: Option<&str>,
        rng: SystemRandom,
    ) -> Result<SigningKey, String> {
        let mut jwk = match &pair {
            Pair::Ec(p) => {
                let pt = p.public_key().as_ref();
                let half = (pt.len() - 1) / 2;
                json!({
                    "kty": "EC",
                    "crv": if alg == Alg::Es256 { "P-256" } else { "P-384" },
                    "x": b64::url_nopad(&pt[1..1 + half]),
                    "y": b64::url_nopad(&pt[1 + half..]),
                })
            }
            Pair::Rsa(p) => {
                let c: ring::rsa::PublicKeyComponents<Vec<u8>> = p.public().into();
                if c.n.len() < 256 {
                    return Err("the RSA key is shorter than 2048 bits".into());
                }
                json!({
                    "kty": "RSA",
                    "n": b64::url_nopad(&c.n),
                    "e": b64::url_nopad(&c.e),
                })
            }
            Pair::Ed(p) => json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": b64::url_nopad(p.public_key().as_ref()),
            }),
            Pair::MlDsa(p) => json!({
                "kty": "AKP",
                "pub": b64::url_nopad(aws_lc_rs::signature::KeyPair::public_key(p).as_ref()),
            }),
        };
        jwk["alg"] = json!(alg.as_str());
        if let Some(k) = kid {
            jwk["kid"] = json!(k);
        }
        let public = PublicKey::from_jwk(&jwk, alg)?;
        Ok(SigningKey { pair, public, rng })
    }

    /// The public half, as a verifier (its JWK carries `alg`).
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The algorithm this key signs with.
    pub fn alg(&self) -> Alg {
        self.public.alg
    }

    /// Whether this key is the private half of public JWK `jwk`, and may
    /// sign under the `alg` it names (a WIT's `cnf.jwk`).
    pub fn matches(&self, jwk: &Value) -> bool {
        PublicKey::from_jwk(jwk, self.alg()).is_ok_and(|pk| pk.same_key(&self.public))
    }

    /// Sign `msg`: raw `r‖s` for ECDSA, the RSA signature, or 64 Ed25519
    /// bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        match &self.pair {
            Pair::Ec(p) => p
                .sign(&self.rng, msg)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| "ECDSA signing failed".to_string()),
            Pair::Rsa(p) => {
                let enc: &dyn signature::RsaEncoding = if self.alg() == Alg::Ps256 {
                    &signature::RSA_PSS_SHA256
                } else {
                    &signature::RSA_PKCS1_SHA256
                };
                let mut out = vec![0u8; p.public().modulus_len()];
                p.sign(enc, &self.rng, msg, &mut out)
                    .map_err(|_| "RSA signing failed".to_string())?;
                Ok(out)
            }
            Pair::Ed(p) => Ok(p.sign(msg).as_ref().to_vec()),
            Pair::MlDsa(p) => {
                let mut out = vec![0u8; ml_dsa_signing(self.alg()).signature_len()];
                let n = p
                    .sign(msg, &mut out)
                    .map_err(|_| "ML-DSA signing failed".to_string())?;
                out.truncate(n);
                Ok(out)
            }
        }
    }
}

/// The aws-lc signing algorithm for an ML-DSA `alg`.
fn ml_dsa_signing(alg: Alg) -> &'static aws_lc_rs::signature::PqdsaSigningAlgorithm {
    use aws_lc_rs::signature::{ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};
    match alg {
        Alg::MlDsa44 => &ML_DSA_44_SIGNING,
        Alg::MlDsa65 => &ML_DSA_65_SIGNING,
        _ => &ML_DSA_87_SIGNING,
    }
}

/// The DER inside a PEM block labelled `label`.
fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin).ok_or_else(|| {
        format!("not a PKCS #8 PEM: no {begin} line (an `EC PRIVATE KEY` or `RSA PRIVATE KEY` is converted with `openssl pkcs8 -topk8 -nocrypt`)")
    })? + begin.len();
    let stop = pem[start..]
        .find(&end)
        .ok_or_else(|| format!("not a PEM: no {end} line"))?
        + start;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    b64::std_decode(&body).map_err(|e| format!("the PEM body is not base64: {e}"))
}

/// The longest compact JWS read: a WIT, WPT or bundle-borne token is a few
/// kilobytes; this bounds the work an oversized header can cause.
pub const MAX_COMPACT: usize = 16 * 1024;

/// A compact JWS, split and decoded, signature unchecked.
#[derive(Debug, Clone)]
pub struct Compact<'a> {
    pub header: Value,
    pub claims: Value,
    /// `header.claims`, the bytes the signature is over.
    pub signing_input: &'a str,
    pub signature: Vec<u8>,
}

/// Whether `s` is a JWS segment: base64url, no padding, not empty.
fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Split one compact JWS whose header and payload are JSON objects.
pub fn split_compact(token: &str) -> Result<Compact<'_>, String> {
    if token.len() > MAX_COMPACT {
        return Err("the token is too long".into());
    }
    let mut it = token.split('.');
    let (Some(h), Some(c), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err("not a compact JWS (three dot-separated parts)".into());
    };
    if !segment_ok(h) || !segment_ok(c) || !segment_ok(s) {
        return Err("not a compact JWS (each part non-empty base64url)".into());
    }
    let json = |seg: &str| -> Result<Value, String> {
        let bytes = b64::url_decode(seg).map_err(|e| format!("not base64url: {e}"))?;
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| "a JWS part is not a JSON object".to_string())
    };
    Ok(Compact {
        header: json(h)?,
        claims: json(c)?,
        signing_input: &token[..h.len() + 1 + c.len()],
        signature: b64::url_decode(s).map_err(|e| format!("not base64url: {e}"))?,
    })
}

/// Sign `claims` under `header` (whose `alg` is set to the key's) as a
/// compact JWS.
pub fn sign_compact(header: &Value, claims: &Value, key: &SigningKey) -> Result<String, String> {
    let mut header = header.clone();
    header["alg"] = json!(key.alg().as_str());
    let input = format!(
        "{}.{}",
        b64::url_nopad(header.to_string().as_bytes()),
        b64::url_nopad(claims.to_string().as_bytes())
    );
    let sig = key.sign(input.as_bytes())?;
    Ok(format!("{input}.{}", b64::url_nopad(&sig)))
}

/// Whether a JWS `typ` header conveys media type `want` (`wit+jwt`):
/// compared case-insensitively, with or without the `application/` prefix
/// (RFC 7515 §4.1.9).
pub fn typ_is(header: &Value, want: &str) -> bool {
    header["typ"].as_str().is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        t == want || t.strip_prefix("application/") == Some(want)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A 2048-bit RSA key, test only (generated for these tests with
    /// `openssl genpkey -algorithm RSA`), as PKCS #8 PEM.
    pub(crate) const RSA_PEM: &str = include_str!("testdata/rsa2048.pem");
    /// The same key as a private JWK.
    pub(crate) const RSA_JWK: &str = include_str!("testdata/rsa2048.jwk.json");

    /// A fresh signer for `alg`.
    pub(crate) fn key(alg: Alg) -> SigningKey {
        let rng = SystemRandom::new();
        match alg {
            Alg::Es256 | Alg::Es384 => {
                let ra = if alg == Alg::Es256 {
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING
                } else {
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING
                };
                let doc = signature::EcdsaKeyPair::generate_pkcs8(ra, &rng).unwrap();
                SigningKey::from_pkcs8(doc.as_ref(), alg).unwrap()
            }
            Alg::Rs256 | Alg::Ps256 => SigningKey::from_pem(RSA_PEM, alg).unwrap(),
            Alg::Ed25519 | Alg::EdDsa => {
                let doc = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
                SigningKey::from_pkcs8(doc.as_ref(), alg).unwrap()
            }
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => {
                let kp = aws_lc_rs::signature::PqdsaKeyPair::generate(ml_dsa_signing(alg)).unwrap();
                SigningKey::from_pkcs8(kp.to_pkcs8v1().unwrap().as_ref(), alg).unwrap()
            }
        }
    }

    /// RFC 9964 Appendix A.1: the all-zero seed as a private AKP JWK signs,
    /// and its signatures verify with the RFC's own public key.
    #[test]
    fn ml_dsa_keys_load_from_the_rfc_seed_jwk() {
        for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
            let (public, _) = mldsa::key_from_seed(alg.as_str(), &[0u8; 32]);
            let mut private = public.clone();
            private["priv"] = json!(b64::url_nopad(&[0u8; 32]));
            let k = SigningKey::from_jwk(&private, alg).unwrap();
            assert!(
                k.public()
                    .same_key(&PublicKey::from_jwk(&public, alg).unwrap())
            );
            let sig = k.sign(b"m").unwrap();
            assert!(
                PublicKey::from_jwk(&public, alg)
                    .unwrap()
                    .verify(b"m", &sig),
                "{alg}"
            );
            // A private JWK is never read as a public key.
            assert!(PublicKey::from_jwk(&private, alg).is_err());
            // A seed that does not derive `pub` is refused.
            private["priv"] = json!(b64::url_nopad(&[1u8; 32]));
            assert!(SigningKey::from_jwk(&private, alg).is_err());
        }
    }

    #[test]
    fn every_algorithm_signs_and_verifies() {
        for alg in Alg::ALL {
            let k = key(alg);
            let msg = b"the signature base";
            let sig = k.sign(msg).unwrap();
            let pk = PublicKey::from_jwk(k.public().jwk(), alg).unwrap();
            assert!(pk.verify(msg, &sig), "{alg}");
            assert!(!pk.verify(b"another base", &sig), "{alg}");
            let expected = match alg {
                Alg::Es256 | Alg::Ed25519 | Alg::EdDsa => Some(64),
                Alg::Es384 => Some(96),
                Alg::MlDsa44 => Some(2420),
                Alg::MlDsa65 => Some(3309),
                Alg::MlDsa87 => Some(4627),
                _ => Some(256),
            };
            assert_eq!(Some(sig.len()), expected, "{alg}");
            // The JWK it publishes carries its alg, as a cnf.jwk must.
            assert_eq!(k.public().jwk()["alg"], alg.as_str());
            assert!(k.matches(k.public().jwk()));
        }
    }

    #[test]
    fn a_signature_under_one_algorithm_never_verifies_under_another() {
        let rsa = key(Alg::Rs256);
        let sig = rsa.sign(b"m").unwrap();
        let mut jwk = rsa.public().jwk().clone();
        jwk["alg"] = json!("PS256");
        let ps = PublicKey::from_jwk(&jwk, Alg::Ps256).unwrap();
        assert!(!ps.verify(b"m", &sig));
        // A JWK naming one alg is not used for another.
        assert!(PublicKey::from_jwk(rsa.public().jwk(), Alg::Ps256).is_err());
        // An EC key is not an Ed25519 key.
        let ec = key(Alg::Es256);
        assert!(PublicKey::from_jwk(ec.public().jwk(), Alg::EdDsa).is_err());
    }

    #[test]
    fn refused_algorithms_say_why() {
        for (a, why) in [
            ("none", "unsigned"),
            ("HS256", "symmetric"),
            ("RSA-OAEP", "encryption"),
            ("ES512", "not one agentd accepts"),
        ] {
            let e = Alg::parse(a).unwrap_err();
            assert!(e.contains(why), "{a}: {e}");
        }
        for a in Alg::ALL {
            assert_eq!(Alg::parse(a.as_str()).unwrap(), a);
        }
    }

    #[test]
    fn rsa_private_keys_load_from_jwk_components_and_pem_alike() {
        let jwk: Value = serde_json::from_str(RSA_JWK).unwrap();
        let from_jwk = SigningKey::from_jwk(&jwk, Alg::Ps256).unwrap();
        let from_pem = SigningKey::from_pem(RSA_PEM, Alg::Ps256).unwrap();
        assert!(from_jwk.public().same_key(from_pem.public()));
        let sig = from_jwk.sign(b"m").unwrap();
        assert!(from_pem.public().verify(b"m", &sig));
        // `parse` picks the form by its text.
        assert!(SigningKey::parse(RSA_JWK, Alg::Rs256).is_ok());
        assert!(SigningKey::parse(RSA_PEM, Alg::Rs256).is_ok());
        assert!(SigningKey::parse("garbage", Alg::Rs256).is_err());
    }

    /// Finding 6h: an RSA JWK's private key also lives in its CRT
    /// members; a "public" RSA JWK carrying any of them was taken.
    #[test]
    fn a_public_rsa_jwk_with_a_private_member_is_refused() {
        let private: Value = serde_json::from_str(RSA_JWK).unwrap();
        let mut public = json!({"kty": "RSA", "n": private["n"], "e": private["e"]});
        assert!(PublicKey::from_jwk(&public, Alg::Ps256).is_ok());
        for m in ["p", "q", "dp", "dq", "qi"] {
            public[m] = private[m].clone();
            let e = PublicKey::from_jwk(&public, Alg::Ps256).unwrap_err();
            assert!(e.contains(m), "{m}: {e}");
            public.as_object_mut().unwrap().remove(m);
        }
        public["oth"] = json!([]);
        assert!(PublicKey::from_jwk(&public, Alg::Ps256).is_err());
    }

    #[test]
    fn private_jwks_load_for_ec_and_ed25519() {
        // The vectors draft's svcA key (Ed25519) and svcC key (P-256).
        let a = json!({"kty":"OKP","crv":"Ed25519","alg":"Ed25519","kid":"vec-a-key",
            "x":"O3OfVmPJ3peYhdDrMweNIiBOQU6JZCNcYMK2kjV0i3Y",
            "d":"F8BhX5poMswcVwTgEMGETOhdN72PaxIiwuGYWrzSUvk"});
        let k = SigningKey::from_jwk(&a, Alg::Ed25519).unwrap();
        assert_eq!(k.public().kid(), Some("vec-a-key"));
        let mut public = a.clone();
        public.as_object_mut().unwrap().remove("d");
        assert!(k.matches(&public));
        let c = json!({"kty":"EC","crv":"P-256","alg":"ES256","kid":"vec-c-key",
            "x":"jZjfUBQgD1l9R_lm4nzo1rP82pGVDBxHD6YmOo_xoCo",
            "y":"CBGv9b8hB-l0mov9rlu223g-vNE_SquCC2IhPi2IweE",
            "d":"X94ti7AkOiC4JcxdbSmLkwWEzyEU4wMqBX_9LHfXQaU"});
        let k = SigningKey::from_jwk(&c, Alg::Es256).unwrap();
        let mut public = c.clone();
        public.as_object_mut().unwrap().remove("d");
        assert!(k.matches(&public));
        // A key is not the half of another key's JWK.
        assert!(!k.matches(&key(Alg::Es256).public().jwk().clone()));
        // A private member in a "public" JWK is refused.
        assert!(PublicKey::from_jwk(&c, Alg::Es256).is_err());
        // A private JWK that does not hang together is refused.
        let mut wrong = c.clone();
        wrong["d"] = json!("F8BhX5poMswcVwTgEMGETOhdN72PaxIiwuGYWrzSUvk");
        assert!(SigningKey::from_jwk(&wrong, Alg::Es256).is_err());
    }

    #[test]
    fn a_key_matches_only_the_alg_it_was_loaded_for() {
        let k = key(Alg::Ed25519);
        let mut j = k.public().jwk().clone();
        j["alg"] = json!("EdDSA");
        // Same key bytes, another alg: the cnf says the proof is made with
        // EdDSA, and this signer was loaded as Ed25519.
        assert!(!k.matches(&j));
    }

    #[test]
    fn key_sets_yield_their_signature_keys() {
        let ec = key(Alg::Es256);
        let mut no_alg = key(Alg::Ed25519).public().jwk().clone();
        no_alg.as_object_mut().unwrap().remove("alg");
        let set = json!({"keys": [
            ec.public().jwk(),
            no_alg,
            {"kty": "EC", "crv": "P-256", "use": "enc", "x": "AA", "y": "AA"},
            {"kty": "oct", "k": "c2VjcmV0"},
            {"kty": "EC", "alg": "HS256"},
        ]});
        let keys = keys_of_set(&set);
        let algs: Vec<Alg> = keys.iter().map(PublicKey::alg).collect();
        assert_eq!(algs, vec![Alg::Es256, Alg::Ed25519, Alg::EdDsa]);
    }

    #[test]
    fn compact_jws_round_trips_and_malformed_ones_are_refused() {
        let k = key(Alg::Es256);
        let t = sign_compact(&json!({"typ": "wit+jwt"}), &json!({"sub": "x"}), &k).unwrap();
        let c = split_compact(&t).unwrap();
        assert_eq!(c.header["alg"], "ES256");
        assert!(k.public().verify(c.signing_input.as_bytes(), &c.signature));
        for bad in [
            "a.b",
            "a.b.c.d",
            "a..c",
            "e30.e30.",
            "e30.W10.AA",
            "!.e30.AA",
        ] {
            assert!(split_compact(bad).is_err(), "{bad}");
        }
        assert!(split_compact(&"a".repeat(MAX_COMPACT + 1)).is_err());
    }

    #[test]
    fn typ_compares_media_types_case_insensitively() {
        assert!(typ_is(&json!({"typ": "wit+jwt"}), "wit+jwt"));
        assert!(typ_is(&json!({"typ": "WIT+JWT"}), "wit+jwt"));
        assert!(typ_is(&json!({"typ": "application/wit+jwt"}), "wit+jwt"));
        assert!(!typ_is(&json!({"typ": "jwt"}), "wit+jwt"));
        assert!(!typ_is(&json!({}), "wit+jwt"));
        assert!(!typ_is(&json!({"typ": "text/wit+jwt"}), "wit+jwt"));
    }
}
