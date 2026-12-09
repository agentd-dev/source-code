// SPDX-License-Identifier: AGPL-3.0-only
//! **The WIMSE profile of HTTP Message Signatures**
//! (draft-ietf-wimse-http-signature-09 over RFC 9421): signing and
//! verifying a request, and a response to it, with a Workload Identity
//! Token's `cnf` key.
//!
//! Pure functions over an abstract message ([`Target`], [`Request`],
//! [`Response`]), so the outbound clients and the listener wrap their own
//! HTTP types around them.
//!
//! **A request** covers `@method`, `@path` and `@query` (`?` when there is
//! no query; a `CONNECT` covers `@method` and `@authority` instead, and
//! never `@path` or `@query`), and every one of `content-type`,
//! `content-digest`, `authorization`, `txn-token` and
//! `workload-identity-token` the message carries. Its parameters are
//! `created`, `expires`, `nonce`, `tag="wimse-workload-to-workload"`,
//! `wimse-aud` and, when a signed answer is required,
//! `wimse-sign-response`; never `keyid` or `alg` — the key and its
//! algorithm are the WIT's `cnf.jwk`. A body travels with a
//! `Content-Digest` (RFC 9530, `sha-256`).
//!
//! **A response** covers `@status`, `workload-identity-token`,
//! `content-type` and `content-digest` when present, and the request's
//! `@method;req`, `@path;req`, `@query;req` (`CONNECT`: `@method;req`,
//! `@authority;req`), with `wimse-req-nonce` echoing the request's nonce.
//!
//! **Verification** selects THE signature by its `tag` among every
//! `Signature-Input` member — none is "no WIMSE signature", two refuse the
//! message, and the label is never what chooses (§3) — then holds it to
//! every rule above, the validity window, the audience, the algorithm the
//! WIT's `cnf.jwk` names, the signature and the body's digest. A failure
//! comes back as a [`Reason`] for the log; the caller answers every one of
//! them alike (§3.6).

use super::jose::{Alg, SigningKey};
use super::sf::{self, Bare, Member, Params};
use super::wit::{self, Anchors, Wit, WitError};
use crate::b64;

/// The request a message is, or answers: the parts its derived components
/// come from.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The method, as sent (`GET`, `POST`, `CONNECT`).
    pub method: &'a str,
    /// `https` or `http`: decides the default port `@authority` omits.
    pub scheme: &'a str,
    /// The authority (`host[:port]`), as the request carries it.
    pub authority: &'a str,
    /// The absolute path; empty is `/`.
    pub path: &'a str,
    /// The query without its `?`; `None` when there is none.
    pub query: Option<&'a str>,
}

impl Target<'_> {
    fn is_connect(&self) -> bool {
        self.method.eq_ignore_ascii_case("CONNECT")
    }
}

/// A request: its target, its header fields (names in any case, repeated
/// names allowed), and its body (empty for none).
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub target: Target<'a>,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

/// A response: its status, header fields and body.
#[derive(Debug, Clone, Copy)]
pub struct Response<'a> {
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

/// The label agentd's signatures carry when no other member has it.
/// Recipients select by `tag`, so the label is any.
pub const LABEL: &str = "wimse";

/// The header fields a signature adds to a message: append each as a field
/// line (a `Signature-Input` or `Signature` already there from another
/// layer is a Dictionary, so a second field line combines with it).
#[derive(Debug, Clone)]
pub struct Signed {
    pub headers: Vec<(String, String)>,
    /// The nonce: a response to this request must echo it.
    pub nonce: String,
    pub label: String,
    pub created: u64,
    pub expires: u64,
}

/// What a request signature says, beyond the covered components.
#[derive(Debug, Clone, Copy)]
pub struct RequestSigning<'a> {
    /// `wimse-aud`: the recipient as it knows itself — by default the
    /// target URI without query or fragment (§3.2).
    pub audience: &'a str,
    /// `wimse-sign-response`: require a signed answer.
    pub sign_response: bool,
    /// `created`, unix seconds.
    pub created: u64,
    /// `expires − created`, seconds.
    pub ttl: u64,
}

/// The `Content-Digest` value for a body (RFC 9530): `sha-256=:<b64>:`.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", b64::std_pad(&crate::sha::sha256(body)))
}

/// The value of header field `name` (case-insensitive): its field lines'
/// values, each trimmed, joined with `, ` (RFC 9421 §2.1). `None` when
/// absent.
pub fn field(headers: &[(String, String)], name: &str) -> Option<String> {
    let vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect();
    (!vals.is_empty()).then(|| vals.join(", "))
}

/// How many field lines `name` has.
fn lines(headers: &[(String, String)], name: &str) -> usize {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .count()
}

/// `@authority` (RFC 9421 §2.2.3): lowercase, the scheme's default port
/// omitted.
fn authority(t: &Target<'_>) -> String {
    let a = t.authority.trim().to_ascii_lowercase();
    let default = match t.scheme.to_ascii_lowercase().as_str() {
        "https" => Some(":443"),
        "http" => Some(":80"),
        _ => None,
    };
    match default {
        Some(d) if a.ends_with(d) => a[..a.len() - d.len()].to_string(),
        _ => a,
    }
}

/// A derived component's value for target `t`.
fn derived(t: &Target<'_>, name: &str) -> Option<String> {
    Some(match name {
        "@method" => t.method.to_string(),
        "@authority" => authority(t),
        "@path" => {
            if t.path.is_empty() {
                "/".to_string()
            } else {
                t.path.to_string()
            }
        }
        "@query" => format!("?{}", t.query.unwrap_or("")),
        _ => return None,
    })
}

/// The headers the profile covers whenever a request carries them.
const REQUEST_HEADERS: [&str; 5] = [
    "content-type",
    "content-digest",
    "authorization",
    "txn-token",
    "workload-identity-token",
];

/// The same for a response; `workload-identity-token` is required there.
const RESPONSE_HEADERS: [&str; 2] = ["content-type", "content-digest"];

/// A covered component: its name and whether it is the request's (`;req`).
type Component = (String, bool);

fn component_item((name, req): &Component) -> (Bare, Params) {
    let p = if *req {
        vec![("req".to_string(), Bare::Boolean(true))]
    } else {
        Vec::new()
    };
    (Bare::String(name.clone()), p)
}

/// The signature base (RFC 9421 §2.5): one line per covered component, in
/// order, then `"@signature-params"`; LF between lines, none after the
/// last. `value` answers each component; a component it cannot answer, or
/// whose value holds a line break, refuses the base.
fn signature_base(
    items: &[(Bare, Params)],
    params: &Params,
    value: &dyn Fn(&str, bool) -> Option<String>,
) -> Result<String, Reason> {
    let mut out = String::new();
    for (b, p) in items {
        let Bare::String(name) = b else {
            return Err(Reason::Malformed("a covered component is not a string"));
        };
        let req = sf::param(p, "req").is_some();
        let v = value(name, req).ok_or_else(|| Reason::CoveredAbsent(name.clone()))?;
        if v.contains(['\n', '\r']) {
            return Err(Reason::Malformed("a component value holds a line break"));
        }
        out.push_str(&sf::ser_bare(b));
        out.push_str(&sf::ser_params(p));
        out.push_str(": ");
        out.push_str(&v);
        out.push('\n');
    }
    out.push_str("\"@signature-params\": ");
    out.push_str(&sf::ser_inner_list(items, params));
    Ok(out)
}

/// A fresh 128-bit nonce from the system CSPRNG, as 32 lowercase hex
/// characters (http-signature §3: at least 64 bits; 96 recommended).
pub fn nonce() -> Result<String, String> {
    Ok(crate::sha::to_hex(&super::random_bytes::<16>()?))
}

/// A label no member of the message's `Signature-Input` already has.
fn free_label(headers: &[(String, String)]) -> String {
    let taken: Vec<String> = field(headers, "signature-input")
        .and_then(|v| sf::parse_dictionary(&v).ok())
        .map(|d| d.into_iter().map(|(k, _)| k).collect())
        .unwrap_or_default();
    let mut label = LABEL.to_string();
    let mut n = 1;
    while taken.contains(&label) {
        label = format!("{LABEL}-{n}");
        n += 1;
    }
    label
}

/// The headers of `headers` plus `added`, for computing coverage.
fn with_added(headers: &[(String, String)], added: &[(String, String)]) -> Vec<(String, String)> {
    let mut all = headers.to_vec();
    all.extend(added.iter().cloned());
    all
}

/// Make sure a body travels with a digest that matches it: add one when
/// absent, refuse one that does not match.
fn digest_for(
    headers: &[(String, String)],
    body: &[u8],
    added: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match field(headers, "content-digest") {
        Some(d) => {
            check_digest(&d, body).map_err(|r| format!("the message's own Content-Digest: {r}"))
        }
        None if !body.is_empty() => {
            added.push(("Content-Digest".into(), content_digest(body)));
            Ok(())
        }
        None => Ok(()),
    }
}

/// Add `Workload-Identity-Token: wit`, unless the message already carries
/// exactly that token.
fn wit_for(
    headers: &[(String, String)],
    wit: &str,
    added: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match field(headers, "workload-identity-token") {
        Some(w) if w == wit => Ok(()),
        Some(_) => Err("the message already carries another Workload-Identity-Token".into()),
        None => {
            added.push(("Workload-Identity-Token".into(), wit.to_string()));
            Ok(())
        }
    }
}

/// Sign the finished components and return the headers.
#[allow(clippy::too_many_arguments)]
fn finish(
    key: &SigningKey,
    covered: &[Component],
    params: Params,
    lookup: &dyn Fn(&str, bool) -> Option<String>,
    mut added: Vec<(String, String)>,
    label: String,
    nonce: String,
    created: u64,
    expires: u64,
) -> Result<Signed, String> {
    let items: Vec<(Bare, Params)> = covered.iter().map(component_item).collect();
    let base = signature_base(&items, &params, lookup).map_err(|r| r.to_string())?;
    let sig = key.sign(base.as_bytes())?;
    added.push((
        "Signature-Input".into(),
        format!("{label}={}", sf::ser_inner_list(&items, &params)),
    ));
    added.push((
        "Signature".into(),
        format!("{label}={}", sf::ser_bare(&Bare::Bytes(sig))),
    ));
    Ok(Signed {
        headers: added,
        nonce,
        label,
        created,
        expires,
    })
}

/// Sign `req` with `key`, the private half of WIT `wit`'s `cnf.jwk`.
/// Returns the header fields to add: `Workload-Identity-Token` and
/// `Content-Digest` when the message lacks them, then `Signature-Input` and
/// `Signature`.
pub fn sign_request(
    req: &Request<'_>,
    wit: &str,
    key: &SigningKey,
    opts: &RequestSigning<'_>,
) -> Result<Signed, String> {
    if !sf::is_sf_string(opts.audience) || opts.audience.is_empty() {
        return Err("wimse-aud must be printable ASCII and not empty".into());
    }
    let mut added = Vec::new();
    wit_for(req.headers, wit, &mut added)?;
    digest_for(req.headers, req.body, &mut added)?;
    let all = with_added(req.headers, &added);
    let t = req.target;
    let mut covered: Vec<Component> = if t.is_connect() {
        vec![("@method".into(), false), ("@authority".into(), false)]
    } else {
        vec![
            ("@method".into(), false),
            ("@path".into(), false),
            ("@query".into(), false),
        ]
    };
    for h in REQUEST_HEADERS {
        if field(&all, h).is_some() {
            covered.push((h.to_string(), false));
        }
    }
    let nonce = nonce()?;
    let expires = opts.created.saturating_add(opts.ttl);
    let mut params: Params = vec![
        ("created".into(), Bare::Integer(opts.created as i64)),
        ("expires".into(), Bare::Integer(expires as i64)),
        ("nonce".into(), Bare::String(nonce.clone())),
        ("tag".into(), Bare::String(super::TAG.into())),
        ("wimse-aud".into(), Bare::String(opts.audience.into())),
    ];
    if opts.sign_response {
        params.push(("wimse-sign-response".into(), Bare::Boolean(true)));
    }
    let lookup = |name: &str, _req: bool| derived(&t, name).or_else(|| field(&all, name));
    finish(
        key,
        &covered,
        params,
        &lookup,
        added,
        free_label(req.headers),
        nonce,
        opts.created,
        expires,
    )
}

/// Sign response `resp` to the request `req` whose signature carried
/// `req_nonce`, with the server's own WIT and key.
pub fn sign_response(
    resp: &Response<'_>,
    req: &Target<'_>,
    req_nonce: &str,
    wit: &str,
    key: &SigningKey,
    created: u64,
    ttl: u64,
) -> Result<Signed, String> {
    if !sf::is_sf_string(req_nonce) || req_nonce.is_empty() {
        return Err("the request's nonce is not a string a response can echo".into());
    }
    let mut added = Vec::new();
    wit_for(resp.headers, wit, &mut added)?;
    digest_for(resp.headers, resp.body, &mut added)?;
    let all = with_added(resp.headers, &added);
    let mut covered: Vec<Component> = vec![
        ("@status".into(), false),
        ("workload-identity-token".into(), false),
    ];
    for h in RESPONSE_HEADERS {
        if field(&all, h).is_some() {
            covered.push((h.to_string(), false));
        }
    }
    covered.push(("@method".into(), true));
    if req.is_connect() {
        covered.push(("@authority".into(), true));
    } else {
        covered.push(("@path".into(), true));
        covered.push(("@query".into(), true));
    }
    let nonce = nonce()?;
    let expires = created.saturating_add(ttl);
    let params: Params = vec![
        ("created".into(), Bare::Integer(created as i64)),
        ("expires".into(), Bare::Integer(expires as i64)),
        ("nonce".into(), Bare::String(nonce.clone())),
        ("tag".into(), Bare::String(super::TAG.into())),
        ("wimse-req-nonce".into(), Bare::String(req_nonce.into())),
    ];
    let status = resp.status;
    let target = *req;
    let lookup = |name: &str, is_req: bool| {
        if is_req {
            derived(&target, name)
        } else if name == "@status" {
            Some(format!("{status:03}"))
        } else {
            field(&all, name)
        }
    };
    finish(
        key,
        &covered,
        params,
        &lookup,
        added,
        free_label(resp.headers),
        nonce,
        created,
        expires,
    )
}

/// Why a message's WIMSE signature was refused. For the log: the caller
/// answers every one the same (http-signature §3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// No `Workload-Identity-Token`.
    NoWit,
    /// More than one `Workload-Identity-Token` field line.
    MultipleWits,
    /// The WIT failed.
    Wit(WitError),
    /// The WIT given is not the one the message carries.
    WitMismatch,
    /// `Signature-Input` or `Signature` does not parse, or a part of the
    /// signature is the wrong type.
    Malformed(&'static str),
    /// No `Signature-Input` member carries the WIMSE tag.
    NoSignature,
    /// More than one carries it.
    MultipleTagged,
    /// The tagged member has no `Signature` value.
    NoSignatureValue,
    /// A required parameter is absent or not of its type.
    MissingParam(&'static str),
    /// `keyid` or `alg` is present.
    ForbiddenParam(&'static str),
    /// A required component is not covered.
    NotCovered(String),
    /// A component the profile forbids here is covered (`@path` on a
    /// CONNECT).
    ForbiddenComponent(String),
    /// A component is covered twice, or with a parameter agentd does not
    /// implement.
    BadComponent(String),
    /// A covered component is absent from the message.
    CoveredAbsent(String),
    /// `created` is in the future.
    NotYetValid,
    /// `expires` has passed.
    Expired,
    /// `expires` is before `created`, or further from it than allowed.
    Lifetime,
    /// `wimse-aud` is not one of the configured audiences.
    Audience,
    /// The WIT's `cnf.jwk.alg` is not allowed here.
    AlgNotAllowed(Alg),
    /// The signature does not verify.
    Signature,
    /// A body without a `Content-Digest`.
    NoContentDigest,
    /// The `Content-Digest` does not match the body.
    ContentDigestMismatch,
    /// The `Content-Digest` names no algorithm agentd computes
    /// (`sha-256`, `sha-512`).
    ContentDigestUnsupported,
    /// A response's `wimse-req-nonce` is not the request's nonce.
    ReqNonce,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reason::NoWit => write!(f, "no Workload-Identity-Token"),
            Reason::MultipleWits => write!(f, "more than one Workload-Identity-Token"),
            Reason::Wit(e) => write!(f, "{e}"),
            Reason::WitMismatch => write!(f, "the WIT is not the message's"),
            Reason::Malformed(w) => write!(f, "malformed signature fields: {w}"),
            Reason::NoSignature => write!(f, "no signature tagged {}", super::TAG),
            Reason::MultipleTagged => write!(f, "more than one signature tagged {}", super::TAG),
            Reason::NoSignatureValue => write!(f, "the tagged signature has no Signature value"),
            Reason::MissingParam(p) => write!(f, "the signature lacks the parameter {p}"),
            Reason::ForbiddenParam(p) => write!(f, "the signature carries the parameter {p}"),
            Reason::NotCovered(c) => write!(f, "the signature does not cover {c}"),
            Reason::ForbiddenComponent(c) => {
                write!(f, "the signature covers {c}, which it must not")
            }
            Reason::BadComponent(c) => {
                write!(f, "the covered component {c} is repeated or unsupported")
            }
            Reason::CoveredAbsent(c) => {
                write!(f, "the covered component {c} is not in the message")
            }
            Reason::NotYetValid => write!(f, "the signature was created in the future"),
            Reason::Expired => write!(f, "the signature has expired"),
            Reason::Lifetime => {
                write!(f, "the signature's validity window is too long or inverted")
            }
            Reason::Audience => write!(f, "wimse-aud is not one of this workload's audiences"),
            Reason::AlgNotAllowed(a) => write!(f, "the algorithm {a} is not allowed here"),
            Reason::Signature => write!(f, "the signature does not verify"),
            Reason::NoContentDigest => write!(f, "a body without a Content-Digest"),
            Reason::ContentDigestMismatch => {
                write!(f, "the Content-Digest does not match the body")
            }
            Reason::ContentDigestUnsupported => {
                write!(f, "the Content-Digest uses no algorithm agentd computes")
            }
            Reason::ReqNonce => write!(f, "wimse-req-nonce is not the request's nonce"),
        }
    }
}

impl std::error::Error for Reason {}

/// What the verifier holds to: the clock, its tolerance, the longest
/// window, the audiences that name it, and optionally the algorithms it
/// accepts (`None`: every one [`Alg`] has).
#[derive(Debug, Clone, Copy)]
pub struct Policy<'a> {
    pub now: u64,
    pub skew: u64,
    pub max_lifetime: u64,
    pub audiences: &'a [String],
    pub algs: Option<&'a [Alg]>,
}

/// The WIMSE-tagged signature of a message: its label, covered components,
/// parameters and signature bytes.
#[derive(Debug, Clone)]
pub struct Selected {
    pub label: String,
    pub items: Vec<(Bare, Params)>,
    pub params: Params,
    pub signature: Vec<u8>,
}

/// THE WIMSE signature of a message with header fields `headers`: `None`
/// when no `Signature-Input` member carries the tag; refused when two do,
/// or when the fields do not parse.
pub fn select(headers: &[(String, String)]) -> Result<Option<Selected>, Reason> {
    let Some(input) = field(headers, "signature-input") else {
        return Ok(None);
    };
    let input = sf::parse_dictionary(&input).map_err(|_| Reason::Malformed("Signature-Input"))?;
    let mut tagged = input.into_iter().filter(|(_, m)| match m {
        Member::InnerList(_, p) => sf::param(p, "tag") == Some(&Bare::String(super::TAG.into())),
        Member::Item(..) => false,
    });
    let Some((label, member)) = tagged.next() else {
        return Ok(None);
    };
    if tagged.next().is_some() {
        return Err(Reason::MultipleTagged);
    }
    let Member::InnerList(items, params) = member else {
        unreachable!("filtered to inner lists")
    };
    let sigs = field(headers, "signature").ok_or(Reason::NoSignatureValue)?;
    let sigs = sf::parse_dictionary(&sigs).map_err(|_| Reason::Malformed("Signature"))?;
    let signature = match sigs.into_iter().find(|(k, _)| *k == label) {
        Some((_, Member::Item(Bare::Bytes(b), _))) => b,
        Some(_) => {
            return Err(Reason::Malformed(
                "the Signature member is not a byte sequence",
            ));
        }
        None => return Err(Reason::NoSignatureValue),
    };
    Ok(Some(Selected {
        label,
        items,
        params,
        signature,
    }))
}

/// The one `Workload-Identity-Token` of a message, if it carries one.
pub fn wit_header(headers: &[(String, String)]) -> Result<Option<String>, Reason> {
    match lines(headers, "workload-identity-token") {
        0 => Ok(None),
        1 => Ok(field(headers, "workload-identity-token")),
        _ => Err(Reason::MultipleWits),
    }
}

/// Check a `Content-Digest` value against `body`: every member agentd
/// computes must match, and there must be at least one.
pub fn check_digest(value: &str, body: &[u8]) -> Result<(), Reason> {
    let d = sf::parse_dictionary(value).map_err(|_| Reason::Malformed("Content-Digest"))?;
    let mut checked = 0;
    for (alg, m) in d {
        let Member::Item(Bare::Bytes(got), _) = m else {
            return Err(Reason::Malformed(
                "a Content-Digest member is not a byte sequence",
            ));
        };
        let want: Vec<u8> = match alg.as_str() {
            "sha-256" => crate::sha::sha256(body).to_vec(),
            "sha-512" => ring::digest::digest(&ring::digest::SHA512, body)
                .as_ref()
                .to_vec(),
            _ => continue,
        };
        if !crate::sha::ct_eq(&want, &got) {
            return Err(Reason::ContentDigestMismatch);
        }
        checked += 1;
    }
    if checked == 0 {
        return Err(Reason::ContentDigestUnsupported);
    }
    Ok(())
}

fn int_param(p: &Params, k: &'static str) -> Result<u64, Reason> {
    match sf::param(p, k) {
        Some(Bare::Integer(i)) if *i >= 0 => Ok(*i as u64),
        _ => Err(Reason::MissingParam(k)),
    }
}

fn str_param(p: &Params, k: &'static str) -> Result<String, Reason> {
    match sf::param(p, k) {
        Some(Bare::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(Reason::MissingParam(k)),
    }
}

/// The parameters every WIMSE signature has, the window, the
/// forbidden ones.
struct Common {
    created: u64,
    expires: u64,
    nonce: String,
}

fn common(sel: &Selected, policy: &Policy<'_>) -> Result<Common, Reason> {
    for k in ["keyid", "alg"] {
        if sf::param(&sel.params, k).is_some() {
            return Err(Reason::ForbiddenParam(k));
        }
    }
    let created = int_param(&sel.params, "created")?;
    let expires = int_param(&sel.params, "expires")?;
    let nonce = str_param(&sel.params, "nonce")?;
    if created > policy.now.saturating_add(policy.skew) {
        return Err(Reason::NotYetValid);
    }
    if expires.saturating_add(policy.skew) < policy.now {
        return Err(Reason::Expired);
    }
    if expires < created || expires - created > policy.max_lifetime {
        return Err(Reason::Lifetime);
    }
    Ok(Common {
        created,
        expires,
        nonce,
    })
}

/// The covered components as (name, req), each a string, none repeated,
/// none with a parameter other than `req` (and that one only where
/// `req_allowed`).
fn components(sel: &Selected, req_allowed: bool) -> Result<Vec<Component>, Reason> {
    let mut out: Vec<Component> = Vec::new();
    for (b, p) in &sel.items {
        let Bare::String(name) = b else {
            return Err(Reason::Malformed("a covered component is not a string"));
        };
        let req = match p.as_slice() {
            [] => false,
            [(k, Bare::Boolean(true))] if k == "req" && req_allowed => true,
            _ => return Err(Reason::BadComponent(name.clone())),
        };
        let known_derived = matches!(
            name.as_str(),
            "@method" | "@path" | "@query" | "@authority" | "@status"
        );
        if name.starts_with('@') && !known_derived
            || !name.starts_with('@') && name.bytes().any(|c| c.is_ascii_uppercase())
            || (req && name == "@status")
        {
            return Err(Reason::BadComponent(name.clone()));
        }
        let c = (name.clone(), req);
        if out.contains(&c) {
            return Err(Reason::BadComponent(name.clone()));
        }
        out.push(c);
    }
    Ok(out)
}

fn require(covered: &[Component], name: &str, req: bool) -> Result<(), Reason> {
    if covered.iter().any(|(n, r)| n == name && *r == req) {
        Ok(())
    } else {
        Err(Reason::NotCovered(if req {
            format!("{name};req")
        } else {
            name.to_string()
        }))
    }
}

fn forbid(covered: &[Component], name: &str, req: bool) -> Result<(), Reason> {
    if covered.iter().any(|(n, r)| n == name && *r == req) {
        Err(Reason::ForbiddenComponent(if req {
            format!("{name};req")
        } else {
            name.to_string()
        }))
    } else {
        Ok(())
    }
}

/// The body rule (§3): a body needs a digest, and a digest is recomputed.
fn body_rule(headers: &[(String, String)], body: &[u8]) -> Result<(), Reason> {
    match field(headers, "content-digest") {
        Some(d) => check_digest(&d, body),
        None if !body.is_empty() => Err(Reason::NoContentDigest),
        None => Ok(()),
    }
}

/// The signature over the message with `wit`'s cnf key, under its alg.
fn signature_ok(
    sel: &Selected,
    wit: &Wit,
    policy: &Policy<'_>,
    lookup: &dyn Fn(&str, bool) -> Option<String>,
) -> Result<(), Reason> {
    let alg = wit.cnf.alg();
    if policy.algs.is_some_and(|a| !a.contains(&alg)) {
        return Err(Reason::AlgNotAllowed(alg));
    }
    let base = signature_base(&sel.items, &sel.params, lookup)?;
    if wit.cnf.verify(base.as_bytes(), &sel.signature) {
        Ok(())
    } else {
        Err(Reason::Signature)
    }
}

/// A verified request signature.
#[derive(Debug, Clone)]
pub struct VerifiedRequest {
    pub label: String,
    /// The nonce: the replay key, and what a signed response echoes.
    pub nonce: String,
    pub created: u64,
    pub expires: u64,
    /// `wimse-sign-response`: the caller requires a signed answer.
    pub sign_response: bool,
    /// The `wimse-aud` it named (one of the policy's).
    pub audience: String,
}

/// Verify `req`'s WIMSE signature, made by the workload of `wit` (already
/// verified: [`wit::verify`]). `Err(Reason::NoSignature)` when the
/// request carries none.
pub fn verify_request(
    req: &Request<'_>,
    wit: &Wit,
    policy: &Policy<'_>,
) -> Result<VerifiedRequest, Reason> {
    let sel = select(req.headers)?.ok_or(Reason::NoSignature)?;
    verify_selected(req, sel, wit, policy)
}

/// [`verify_request`] for the signature [`select`] already found, so the
/// fields are parsed once.
pub fn verify_selected(
    req: &Request<'_>,
    sel: Selected,
    wit: &Wit,
    policy: &Policy<'_>,
) -> Result<VerifiedRequest, Reason> {
    match wit_header(req.headers)? {
        Some(w) if w == wit.raw => {}
        Some(_) => return Err(Reason::WitMismatch),
        None => return Err(Reason::NoWit),
    }
    let c = common(&sel, policy)?;
    let audience = str_param(&sel.params, "wimse-aud")?;
    let sign_response = match sf::param(&sel.params, "wimse-sign-response") {
        None => false,
        Some(Bare::Boolean(b)) => *b,
        Some(_) => return Err(Reason::MissingParam("wimse-sign-response")),
    };
    let covered = components(&sel, false)?;
    let t = req.target;
    require(&covered, "@method", false)?;
    if t.is_connect() {
        require(&covered, "@authority", false)?;
        forbid(&covered, "@path", false)?;
        forbid(&covered, "@query", false)?;
    } else {
        require(&covered, "@path", false)?;
        require(&covered, "@query", false)?;
    }
    for h in REQUEST_HEADERS {
        if field(req.headers, h).is_some() {
            require(&covered, h, false)?;
        }
    }
    forbid(&covered, "@status", false)?;
    body_rule(req.headers, req.body)?;
    if !policy.audiences.contains(&audience) {
        return Err(Reason::Audience);
    }
    let lookup = |name: &str, _: bool| derived(&t, name).or_else(|| field(req.headers, name));
    signature_ok(&sel, wit, policy, &lookup)?;
    Ok(VerifiedRequest {
        label: sel.label,
        nonce: c.nonce,
        created: c.created,
        expires: c.expires,
        sign_response,
        audience,
    })
}

/// A verified response signature.
#[derive(Debug, Clone)]
pub struct VerifiedResponse {
    pub label: String,
    pub nonce: String,
    pub created: u64,
    pub expires: u64,
}

/// Verify `resp`'s WIMSE signature, made by the workload of `wit`, as the
/// answer to request `req` whose signature carried `req_nonce`.
/// `Err(Reason::NoSignature)` when the response carries none.
pub fn verify_response(
    resp: &Response<'_>,
    req: &Target<'_>,
    req_nonce: &str,
    wit: &Wit,
    policy: &Policy<'_>,
) -> Result<VerifiedResponse, Reason> {
    let sel = select(resp.headers)?.ok_or(Reason::NoSignature)?;
    match wit_header(resp.headers)? {
        Some(w) if w == wit.raw => {}
        Some(_) => return Err(Reason::WitMismatch),
        None => return Err(Reason::NoWit),
    }
    let c = common(&sel, policy)?;
    let echoed = str_param(&sel.params, "wimse-req-nonce")?;
    let covered = components(&sel, true)?;
    require(&covered, "@status", false)?;
    require(&covered, "workload-identity-token", false)?;
    require(&covered, "@method", true)?;
    if req.is_connect() {
        require(&covered, "@authority", true)?;
        forbid(&covered, "@path", true)?;
        forbid(&covered, "@query", true)?;
    } else {
        require(&covered, "@path", true)?;
        require(&covered, "@query", true)?;
    }
    for h in RESPONSE_HEADERS {
        if field(resp.headers, h).is_some() {
            require(&covered, h, false)?;
        }
    }
    // A response's own derived components are `@status` alone.
    for d in ["@method", "@path", "@query", "@authority"] {
        forbid(&covered, d, false)?;
    }
    body_rule(resp.headers, resp.body)?;
    if echoed != req_nonce {
        return Err(Reason::ReqNonce);
    }
    let target = *req;
    let status = resp.status;
    let lookup = |name: &str, is_req: bool| {
        if is_req {
            derived(&target, name)
        } else if name == "@status" {
            Some(format!("{status:03}"))
        } else {
            field(resp.headers, name)
        }
    };
    signature_ok(&sel, wit, policy, &lookup)?;
    Ok(VerifiedResponse {
        label: sel.label,
        nonce: c.nonce,
        created: c.created,
        expires: c.expires,
    })
}

/// The whole inbound check of a signed request: the WIT first (creds
/// §5.1.3, http-signature §3: nothing is processed before it), then the
/// signature. Returns the verified WIT (its `id` is the caller) and the
/// signature's facts.
pub fn authenticate_request(
    req: &Request<'_>,
    anchors: &Anchors,
    policy: &Policy<'_>,
) -> Result<(Wit, VerifiedRequest), Reason> {
    let sel = select(req.headers)?.ok_or(Reason::NoSignature)?;
    authenticate_selected(req, sel, anchors, policy)
}

/// [`authenticate_request`] for the signature [`select`] already found.
pub fn authenticate_selected(
    req: &Request<'_>,
    sel: Selected,
    anchors: &Anchors,
    policy: &Policy<'_>,
) -> Result<(Wit, VerifiedRequest), Reason> {
    let raw = wit_header(req.headers)?.ok_or(Reason::NoWit)?;
    let wit = wit::verify(&raw, anchors, policy.now, policy.skew).map_err(Reason::Wit)?;
    let v = verify_selected(req, sel, &wit, policy)?;
    Ok((wit, v))
}

/// The response check for a caller that sent a signed request: the
/// server's WIT against `anchors`, then the signature.
pub fn authenticate_response(
    resp: &Response<'_>,
    req: &Target<'_>,
    req_nonce: &str,
    anchors: &Anchors,
    policy: &Policy<'_>,
) -> Result<(Wit, VerifiedResponse), Reason> {
    let raw = wit_header(resp.headers)?.ok_or(Reason::NoWit)?;
    let wit = wit::verify(&raw, anchors, policy.now, policy.skew).map_err(Reason::Wit)?;
    let v = verify_response(resp, req, req_nonce, &wit, policy)?;
    Ok((wit, v))
}

#[cfg(test)]
mod tests;
