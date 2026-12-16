// SPDX-License-Identifier: AGPL-3.0-only
//! **agentd's own workload identity** (RFC 0060 §3, §4 step 1, §7a): the
//! WIT it presents and the `cnf` private key it proves possession with.
//!
//! agentd does not issue it. It comes from the platform, one of two ways:
//!
//! - **files** ([`FileSource`]): `wit_file` and `key_file` (the key as a
//!   private JWK or a PKCS #8 PEM), written by SPIRE, a mesh or a sidecar,
//!   by atomic rename (practices §3.1). Both are looked at on every use (a
//!   `stat` of each; read again when either's inode, size or modification
//!   time changes), a pair that fails to read or to agree is retried —
//!   at most once a second — while the last good pair is kept;
//! - **the SPIFFE Workload API** ([`super::workload_api::WorkloadApi`]):
//!   streamed WIT-SVIDs, each message replacing the identity.
//!
//! Either way an identity is accepted only when its key is the private
//! half of the WIT's `cnf.jwk` and may sign with the algorithm the
//! `cnf.jwk` names, and it is not used past the WIT's `exp` (creds §9.5,
//! wpt §3.2). The WIT and the key never reach a log line, an event, or a
//! `Debug` print from here: an event names the workload and the expiry.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::identifier::WorkloadId;
use super::jose::SigningKey;
use super::wit;

/// A WIT and the private key it binds.
pub struct Identity {
    /// The WIT, compact: what `Workload-Identity-Token` carries.
    pub wit: String,
    /// Its `sub`.
    pub id: WorkloadId,
    /// Its `exp`, unix seconds.
    pub exp: u64,
    pub jti: Option<String>,
    pub iss: Option<String>,
    /// The `cnf` key, loaded for the `cnf.jwk.alg`.
    pub key: SigningKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the token or the key.
        f.debug_struct("Identity")
            .field("id", &self.id)
            .field("exp", &self.exp)
            .field("alg", &self.key.alg())
            .finish()
    }
}

impl Identity {
    /// An identity from the WIT's text and its key's text (a private JWK
    /// or a PKCS #8 PEM). The WIT is read, not verified — it is agentd's
    /// own, presented rather than trusted — but held to every structural
    /// rule a verifier applies; the key must be the private half of its
    /// `cnf.jwk`.
    pub fn from_parts(wit_text: &str, key_text: &str) -> Result<Identity, String> {
        let raw = wit_text.trim();
        let w = wit::read_unverified(raw).map_err(|e| e.to_string())?;
        let key =
            SigningKey::parse(key_text, w.cnf.alg()).map_err(|e| format!("the WIT's key: {e}"))?;
        if !key.matches(w.cnf.jwk()) {
            return Err("the key is not the private half of the WIT's cnf.jwk".into());
        }
        Ok(Identity {
            wit: raw.to_string(),
            id: w.id,
            exp: w.exp,
            jti: w.jti,
            iss: w.iss,
            key,
        })
    }

    /// Whether the WIT has expired at `now`.
    pub fn expired(&self, now: u64) -> bool {
        self.exp <= now
    }
}

/// Why there is no identity to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// None has loaded yet; the reason the last attempt failed.
    NotLoaded(String),
    /// The last good one has expired; a new one has not arrived.
    Expired { id: String, exp: u64 },
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::NotLoaded(why) => write!(f, "no WIMSE identity: {why}"),
            IdentityError::Expired { id, exp } => {
                write!(f, "the WIMSE identity {id} expired at {exp}")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

/// What an identity source tells its observer (for `wimse.identity.*`
/// events and health). Names the workload and the expiry; never the token
/// or the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A new identity was installed.
    Reloaded {
        id: String,
        exp: u64,
        generation: u64,
    },
    /// A new identity was offered and refused; the last good one is kept.
    Refused(String),
    /// The identity in use has expired.
    Expired { id: String, exp: u64 },
    /// The Workload API does not serve the WIT-SVID profile (reported
    /// once per stream kind).
    Unimplemented(&'static str),
    /// New trust bundles arrived from the Workload API.
    Bundles { domains: Vec<String> },
}

/// Receives a source's [`Event`]s.
pub type Observer = Arc<dyn Fn(&Event) + Send + Sync>;

/// The state of a source, for health.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// The identity in use, if any: its workload and expiry.
    pub id: Option<String>,
    pub exp: Option<u64>,
    /// Bumped each time an identity is installed.
    pub generation: u64,
    /// Why the last attempt to load one failed, if it did.
    pub last_error: Option<String>,
}

/// The current identity of a held one at `now`, telling the observer once
/// when it expires.
pub(crate) fn usable(
    good: Option<&Arc<Identity>>,
    last_error: Option<&String>,
    expired_told: &mut bool,
    observer: Option<&Observer>,
    now: u64,
) -> Result<Arc<Identity>, IdentityError> {
    let Some(id) = good else {
        return Err(IdentityError::NotLoaded(
            last_error
                .cloned()
                .unwrap_or_else(|| "none has arrived yet".into()),
        ));
    };
    if id.expired(now) {
        if !*expired_told {
            *expired_told = true;
            if let Some(o) = observer {
                o(&Event::Expired {
                    id: id.id.to_string(),
                    exp: id.exp,
                });
            }
        }
        return Err(IdentityError::Expired {
            id: id.id.to_string(),
            exp: id.exp,
        });
    }
    Ok(id.clone())
}

/// How often a failed pair is read again when neither file has changed.
const RETRY_EVERY: Duration = Duration::from_secs(1);

/// What identifies a file's content without reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    dev: u64,
}

fn stamp(p: &Path) -> std::io::Result<Stamp> {
    let m = std::fs::metadata(p)?;
    Ok(Stamp {
        len: m.len(),
        modified: m.modified().ok(),
        #[cfg(unix)]
        ino: std::os::unix::fs::MetadataExt::ino(&m),
        #[cfg(unix)]
        dev: std::os::unix::fs::MetadataExt::dev(&m),
    })
}

#[derive(Default)]
struct FileState {
    good: Option<Arc<Identity>>,
    /// The stamps of the pair `good` was read from.
    stamps: Option<(Stamp, Stamp)>,
    last_error: Option<String>,
    /// The stamps of the last pair refused, and when.
    failed: Option<(Option<(Stamp, Stamp)>, Instant)>,
    generation: u64,
    expired_told: bool,
}

/// agentd's identity from `wit_file` and `key_file`, re-read when they
/// change.
pub struct FileSource {
    wit_path: PathBuf,
    key_path: PathBuf,
    state: Mutex<FileState>,
    observer: Option<Observer>,
}

impl std::fmt::Debug for FileSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSource")
            .field("wit_file", &self.wit_path)
            .field("key_file", &self.key_path)
            .finish()
    }
}

impl FileSource {
    /// A source over these two files. Nothing is read until the first
    /// [`refresh`](Self::refresh) or [`current`](Self::current).
    pub fn new(
        wit_file: impl Into<PathBuf>,
        key_file: impl Into<PathBuf>,
        observer: Option<Observer>,
    ) -> FileSource {
        FileSource {
            wit_path: wit_file.into(),
            key_path: key_file.into(),
            state: Mutex::new(FileState::default()),
            observer,
        }
    }

    fn tell(&self, e: Event) {
        if let Some(o) = &self.observer {
            o(&e);
        }
    }

    /// Look at both files, and read them when they changed (or a failed
    /// read is due again). `Ok(true)` when a new identity was installed;
    /// `Err` with the reason a pair was refused (the last good one kept).
    pub fn refresh(&self) -> Result<bool, String> {
        let stamps = match (stamp(&self.wit_path), stamp(&self.key_path)) {
            (Ok(a), Ok(b)) => Some((a, b)),
            _ => None,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if stamps.is_some() && st.good.is_some() && st.stamps == stamps {
            return Ok(false);
        }
        if let Some((failed, at)) = &st.failed
            && *failed == stamps
            && at.elapsed() < RETRY_EVERY
        {
            return Err(st.last_error.clone().unwrap_or_default());
        }
        let read =
            |p: &Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
        let result = read(&self.wit_path)
            .and_then(|w| read(&self.key_path).map(|k| (w, k)))
            .and_then(|(w, k)| Identity::from_parts(&w, &k));
        match result {
            Ok(id) => {
                st.generation += 1;
                let event = Event::Reloaded {
                    id: id.id.to_string(),
                    exp: id.exp,
                    generation: st.generation,
                };
                st.good = Some(Arc::new(id));
                st.stamps = stamps;
                st.last_error = None;
                st.failed = None;
                st.expired_told = false;
                drop(st);
                self.tell(event);
                Ok(true)
            }
            Err(e) => {
                let first = st.last_error.as_deref() != Some(e.as_str());
                st.last_error = Some(e.clone());
                st.failed = Some((stamps, Instant::now()));
                drop(st);
                if first {
                    self.tell(Event::Refused(e.clone()));
                }
                Err(e)
            }
        }
    }

    /// The identity to use at `now`: the files looked at first.
    pub fn current(&self, now: u64) -> Result<Arc<Identity>, IdentityError> {
        let _ = self.refresh();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let FileState {
            good,
            last_error,
            expired_told,
            ..
        } = &mut *st;
        usable(
            good.as_ref(),
            last_error.as_ref(),
            expired_told,
            self.observer.as_ref(),
            now,
        )
    }

    pub fn status(&self) -> Status {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Status {
            id: st.good.as_ref().map(|i| i.id.to_string()),
            exp: st.good.as_ref().map(|i| i.exp),
            generation: st.generation,
            last_error: st.last_error.clone(),
        }
    }
}

/// Where agentd's identity comes from.
pub enum IdentitySource {
    Files(Box<FileSource>),
    WorkloadApi(super::workload_api::WorkloadApi),
}

impl IdentitySource {
    /// The identity to use at `now`.
    pub fn current(&self, now: u64) -> Result<Arc<Identity>, IdentityError> {
        match self {
            IdentitySource::Files(f) => f.current(now),
            IdentitySource::WorkloadApi(w) => w.current(now),
        }
    }

    pub fn status(&self) -> Status {
        match self {
            IdentitySource::Files(f) => f.status(),
            IdentitySource::WorkloadApi(w) => w.status(),
        }
    }

    /// The source a `wimse.identity` (or an endpoint's own
    /// `wit_file`/`key_file`) names. The Workload API's streams are opened
    /// here and run on their own thread; nothing waits for the first
    /// identity (see [`super::workload_api::WorkloadApi::wait_ready`]).
    pub fn from_config(
        cfg: &crate::config::settings::wimse::WimseIdentity,
        want_bundles: bool,
        observer: Option<Observer>,
    ) -> Result<IdentitySource, String> {
        match (&cfg.wit_file, &cfg.key_file, &cfg.workload_api) {
            (Some(w), Some(k), None) => Ok(IdentitySource::Files(Box::new(FileSource::new(
                w.as_str(),
                k.as_str(),
                observer,
            )))),
            (None, None, Some(api)) => {
                let socket = super::workload_api::socket_of(api.socket.as_deref())?;
                let sel = super::workload_api::Selector {
                    spiffe_id: api.spiffe_id.clone(),
                    hint: api.hint.clone(),
                };
                super::workload_api::WorkloadApi::start(socket, sel, want_bundles, observer)
                    .map(IdentitySource::WorkloadApi)
            }
            _ => Err(
                "wimse.identity names wit_file and key_file, or workload_api — one of the two"
                    .into(),
            ),
        }
    }
}

/// The trust anchors `wimse.trust_domains` names: each domain's JWKS file
/// read now, and the domains whose `keys: workload_api` take theirs from
/// `bundles` (the Workload API's, keyed by trust domain). A domain with no
/// bundle yet is trusted with no keys, so it verifies nothing.
pub fn anchors(
    cfg: &crate::config::settings::wimse::Wimse,
    bundles: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
) -> Result<wit::Anchors, String> {
    let mut a = wit::Anchors::new();
    for td in &cfg.trust_domains {
        if td.keys == crate::config::settings::wimse::WORKLOAD_API {
            let name = super::identifier::normalize_trust_domain(&td.name)
                .map_err(|e| format!("wimse.trust_domains {}: {e}", td.name))?;
            let set = bundles.and_then(|b| b.get(&name));
            match set {
                Some(jwks) => a.set(&td.name, jwks).map(|_| ())?,
                None => a.set_keys(&td.name, Vec::new())?,
            }
            continue;
        }
        let text = std::fs::read_to_string(&td.keys)
            .map_err(|e| format!("wimse.trust_domains {}: keys {}: {e}", td.name, td.keys))?;
        let jwks: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
            format!(
                "wimse.trust_domains {}: keys {} is not a JWK set: {e}",
                td.name, td.keys
            )
        })?;
        let n = a.set(&td.name, &jwks)?;
        if n == 0 {
            return Err(format!(
                "wimse.trust_domains {}: keys {} holds no signature key agentd can use",
                td.name, td.keys
            ));
        }
    }
    Ok(a)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wimse::jose::{Alg, tests::key};
    use crate::wimse::wit::tests::{NOW, issuer, mint};

    /// A PKCS #8 PEM of an Ed25519 key, and the key.
    pub(crate) fn ed_pem() -> (String, SigningKey) {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            crate::b64::std_pad(doc.as_ref())
        );
        let k = SigningKey::from_pkcs8(doc.as_ref(), Alg::Ed25519).unwrap();
        (pem, k)
    }

    fn events() -> (Observer, Arc<Mutex<Vec<Event>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (
            Arc::new(move |e: &Event| s.lock().unwrap().push(e.clone())),
            seen,
        )
    }

    #[test]
    fn an_identity_needs_its_own_key() {
        let (iss, _) = issuer("td.example", Alg::Es256);
        let (pem, k) = ed_pem();
        let wit = mint(&iss, "wimse://td.example/me", &k);
        let id = Identity::from_parts(&format!("{wit}\n"), &pem).unwrap();
        assert_eq!(id.id.normalized(), "wimse://td.example/me");
        assert_eq!(id.wit, wit);
        assert!(!format!("{id:?}").contains(&wit));
        // Another key.
        let (other, _) = ed_pem();
        let e = Identity::from_parts(&wit, &other).unwrap_err();
        assert!(e.contains("cnf.jwk"), "{e}");
        // A key of another algorithm than the cnf names.
        let ec = key(Alg::Es256);
        let wit_ec = mint(&iss, "wimse://td.example/me", &ec);
        assert!(Identity::from_parts(&wit_ec, &pem).is_err());
        // Not a WIT.
        assert!(Identity::from_parts("nope", &pem).is_err());
    }

    #[test]
    fn files_are_read_again_when_they_change_and_the_last_good_pair_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (wp, kp) = (dir.path().join("wit.jwt"), dir.path().join("wit.key"));
        let (iss, _) = issuer("td.example", Alg::Es256);
        let (pem1, k1) = ed_pem();
        std::fs::write(&wp, mint(&iss, "wimse://td.example/one", &k1)).unwrap();
        std::fs::write(&kp, &pem1).unwrap();
        let (obs, seen) = events();
        let src = FileSource::new(&wp, &kp, Some(obs));
        let id = src.current(NOW).unwrap();
        assert_eq!(id.id.normalized(), "wimse://td.example/one");
        assert_eq!(src.status().generation, 1);
        // Unchanged files are not read again.
        assert!(!src.refresh().unwrap());

        // Rotation by atomic rename: the WIT first (now mismatched), then
        // the key. While they disagree the old pair is used.
        let (pem2, k2) = ed_pem();
        let tmp = dir.path().join("tmp");
        std::fs::write(&tmp, mint(&iss, "wimse://td.example/two", &k2)).unwrap();
        std::fs::rename(&tmp, &wp).unwrap();
        let e = src.refresh().unwrap_err();
        assert!(e.contains("cnf.jwk"), "{e}");
        assert_eq!(
            src.current(NOW).unwrap().id.normalized(),
            "wimse://td.example/one"
        );
        assert!(src.status().last_error.is_some());
        std::fs::write(&tmp, &pem2).unwrap();
        std::fs::rename(&tmp, &kp).unwrap();
        assert_eq!(
            src.current(NOW).unwrap().id.normalized(),
            "wimse://td.example/two"
        );
        let st = src.status();
        assert_eq!(st.generation, 2);
        assert_eq!(st.last_error, None);

        // A file that disappears keeps the last good pair.
        std::fs::remove_file(&kp).unwrap();
        assert!(src.refresh().is_err());
        assert_eq!(
            src.current(NOW).unwrap().id.normalized(),
            "wimse://td.example/two"
        );

        let seen = seen.lock().unwrap().clone();
        assert!(matches!(&seen[0], Event::Reloaded { generation: 1, .. }));
        assert!(matches!(&seen[1], Event::Refused(_)));
        assert!(matches!(&seen[2], Event::Reloaded { generation: 2, .. }));
        // The token never reaches an event.
        for e in &seen {
            assert!(!format!("{e:?}").contains("eyJ"), "{e:?}");
        }
    }

    #[test]
    fn an_expired_identity_is_not_used_and_says_so_once() {
        let dir = tempfile::tempdir().unwrap();
        let (wp, kp) = (dir.path().join("wit.jwt"), dir.path().join("wit.key"));
        let (iss, _) = issuer("td.example", Alg::Es256);
        let (pem, k) = ed_pem();
        std::fs::write(&wp, mint(&iss, "wimse://td.example/me", &k)).unwrap();
        std::fs::write(&kp, &pem).unwrap();
        let (obs, seen) = events();
        let src = FileSource::new(&wp, &kp, Some(obs));
        let exp = NOW + 3600;
        assert!(src.current(exp - 1).is_ok());
        for _ in 0..2 {
            assert_eq!(
                src.current(exp).unwrap_err(),
                IdentityError::Expired {
                    id: "wimse://td.example/me".into(),
                    exp
                }
            );
        }
        let n = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, Event::Expired { .. }))
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn no_files_is_not_loaded_with_the_reason() {
        let src = FileSource::new("/nonexistent/wit", "/nonexistent/key", None);
        match src.current(NOW).unwrap_err() {
            IdentityError::NotLoaded(why) => assert!(why.contains("/nonexistent/wit"), "{why}"),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn anchors_load_from_jwks_files_and_bundles() {
        use crate::config::settings::wimse::{TrustDomain, WORKLOAD_API, Wimse};
        let dir = tempfile::tempdir().unwrap();
        let k = key(Alg::Es256);
        let path = dir.path().join("prod.jwks.json");
        std::fs::write(
            &path,
            serde_json::json!({"keys": [k.public().jwk()]}).to_string(),
        )
        .unwrap();
        let cfg = Wimse {
            trust_domains: vec![
                TrustDomain {
                    name: "Prod.Example.com".into(),
                    keys: path.to_string_lossy().into_owned(),
                    ca_file: None,
                },
                TrustDomain {
                    name: "mesh.example".into(),
                    keys: WORKLOAD_API.into(),
                    ca_file: None,
                },
            ],
            ..Wimse::default()
        };
        let a = anchors(&cfg, None).unwrap();
        assert_eq!(a.keys("prod.example.com").unwrap().len(), 1);
        assert_eq!(a.keys("mesh.example").unwrap().len(), 0);
        let mut b = std::collections::BTreeMap::new();
        b.insert(
            "mesh.example".to_string(),
            serde_json::json!({"keys": [key(Alg::Ed25519).public().jwk()]}),
        );
        let a = anchors(&cfg, Some(&b)).unwrap();
        assert_eq!(a.keys("mesh.example").unwrap().len(), 1);
        std::fs::write(&path, "{\"keys\": []}").unwrap();
        assert!(
            anchors(&cfg, None)
                .unwrap_err()
                .contains("no signature key")
        );
    }
}
