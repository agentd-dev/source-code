// SPDX-License-Identifier: AGPL-3.0-only
//! **The SPIFFE Workload API, WIT-SVID profile** (RFC 0060 §7a): agentd's
//! own WIT and key, and the trust domains' WIT bundles, streamed from the
//! SPIFFE agent's socket.
//!
//! The messages are written out by hand from the official
//! `spiffe/spiffe` `standards/workloadapi.proto` (Apache-2.0; the WIT
//! profile is "Incubating"), seven fields in all — no build step, no
//! `protoc`. The client is `tonic::client::Grpc` with the prost codec, the
//! `tonic`, `tonic-prost` and `prost` the official A2A SDK already brings,
//! over the unix socket (`unix:///abs/path`) or TCP (`tcp://ip:port`) that
//! `identity.workload_api.socket` or `SPIFFE_ENDPOINT_SOCKET` names. Every
//! call carries the metadata `workload.spiffe.io: true` (the Workload
//! Endpoint's anti-SSRF header).
//!
//! `FetchWITSVID` and `FetchWITBundles` (service `SpiffeWorkloadAPI`, no
//! package) are server-streaming. Both streams are held open on a thread of
//! their own; each message replaces the identity or the bundles. A broken
//! stream is opened again with backoff (100 ms doubling to 30 s, reset by a
//! message), and the last good values are kept meanwhile — an identity
//! until its `exp`. A server that answers `Unimplemented` (no WIT profile:
//! SPIRE before 1.16, or without `enable_wit_svids`) is reported once,
//! plainly, and asked again at the longest backoff.
//!
//! With several WIT-SVIDs and no selector, the first is taken (the Workload
//! API's default SVID); `spiffe_id` then `hint` pick another, and a
//! selector that leaves more than one, or none, is refused.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tonic::codegen::http;

use super::identity::{Event, Identity, IdentityError, Observer, Status, usable};

/// `WITSVIDRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WitSvidRequest {
    /// Optional: the SPIFFE ID wanted; empty asks for all.
    #[prost(string, tag = "1")]
    pub spiffe_id: String,
}

/// `WITSVIDResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WitSvidResponse {
    #[prost(message, repeated, tag = "1")]
    pub svids: Vec<WitSvid>,
}

/// `WITSVID`: one WIT-SVID and its private key.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct WitSvid {
    #[prost(string, tag = "1")]
    pub spiffe_id: String,
    /// The WIT, compact JWS.
    #[prost(string, tag = "2")]
    pub wit_svid: String,
    /// Its private key, a JWK.
    #[prost(string, tag = "3")]
    pub wit_svid_key: String,
    /// Operator guidance for choosing among several (`internal`, …).
    #[prost(string, tag = "4")]
    pub hint: String,
}

impl std::fmt::Debug for WitSvid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the token or the key.
        f.debug_struct("WitSvid")
            .field("spiffe_id", &self.spiffe_id)
            .field("hint", &self.hint)
            .finish_non_exhaustive()
    }
}

/// `WITBundlesRequest`: no parameters.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WitBundlesRequest {}

/// `WITBundlesResponse`: JWK sets keyed by the trust domain's SPIFFE ID
/// (`spiffe://<td>`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WitBundlesResponse {
    #[prost(map = "string, string", tag = "1")]
    pub bundles: HashMap<String, String>,
}

/// The method paths.
pub const FETCH_WIT_SVID: &str = "/SpiffeWorkloadAPI/FetchWITSVID";
pub const FETCH_WIT_BUNDLES: &str = "/SpiffeWorkloadAPI/FetchWITBundles";
/// The metadata every call carries.
pub const SECURITY_HEADER: &str = "workload.spiffe.io";
/// The environment variable that names the socket when the configuration
/// does not.
pub const SOCKET_ENV: &str = "SPIFFE_ENDPOINT_SOCKET";

/// Where the Workload API listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socket {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

/// Parse a Workload Endpoint address: `unix:///abs/path` (or
/// `unix:/abs/path`), or `tcp://ip:port` with an IP address (SPIFFE
/// Workload Endpoint §4: no host names).
pub fn parse_socket(s: &str) -> Result<Socket, String> {
    if let Some(rest) = s.strip_prefix("unix:") {
        let path = rest.strip_prefix("//").unwrap_or(rest);
        if !path.starts_with('/') {
            return Err(format!(
                "Workload API socket {s:?}: a unix socket is unix:///absolute/path"
            ));
        }
        return Ok(Socket::Unix(PathBuf::from(path)));
    }
    if let Some(rest) = s.strip_prefix("tcp://") {
        let addr = rest.trim_end_matches('/');
        return addr.parse::<SocketAddr>().map(Socket::Tcp).map_err(|_| {
            format!("Workload API socket {s:?}: tcp:// takes an IP address and a port")
        });
    }
    Err(format!(
        "Workload API socket {s:?}: unix:///absolute/path or tcp://ip:port"
    ))
}

/// The socket configured, else `SPIFFE_ENDPOINT_SOCKET`.
pub fn socket_of(configured: Option<&str>) -> Result<Socket, String> {
    match configured {
        Some(s) => parse_socket(s),
        None => match std::env::var(SOCKET_ENV) {
            Ok(s) if !s.is_empty() => parse_socket(&s),
            _ => Err(format!(
                "wimse.identity.workload_api names no socket, and {SOCKET_ENV} is not set"
            )),
        },
    }
}

/// Which WIT-SVID is agentd's when the agent offers several.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selector {
    pub spiffe_id: Option<String>,
    pub hint: Option<String>,
}

/// The one WIT-SVID `sel` picks among `svids`.
pub fn pick<'a>(svids: &'a [WitSvid], sel: &Selector) -> Result<&'a WitSvid, String> {
    let left: Vec<&WitSvid> = svids
        .iter()
        .filter(|s| {
            sel.spiffe_id
                .as_deref()
                .is_none_or(|want| super::identifier::same(want, &s.spiffe_id))
        })
        .filter(|s| sel.hint.as_deref().is_none_or(|h| s.hint == h))
        .collect();
    match left.as_slice() {
        [one] => Ok(one),
        // No selector: the first is the default SVID, as the SPIFFE
        // Workload API has it (`wimse.identity.reloaded` names which).
        [first, ..] if sel.spiffe_id.is_none() && sel.hint.is_none() => Ok(first),
        [] => Err(format!(
            "the Workload API offered {} WIT-SVID(s) and none is {}",
            svids.len(),
            describe(sel)
        )),
        many => Err(format!(
            "the Workload API offered {} WIT-SVIDs that are {} — ambiguous: set wimse.identity.workload_api.spiffe_id or hint",
            many.len(),
            describe(sel)
        )),
    }
}

fn describe(sel: &Selector) -> String {
    match (&sel.spiffe_id, &sel.hint) {
        (None, None) => "any".into(),
        (Some(i), None) => format!("spiffe_id {i}"),
        (None, Some(h)) => format!("hint {h:?}"),
        (Some(i), Some(h)) => format!("spiffe_id {i} with hint {h:?}"),
    }
}

/// The bundles of a response, as JWK sets keyed by normalised trust
/// domain. An entry that is not `spiffe://<td>` or not a JSON object is
/// skipped.
pub fn bundles_of(resp: &WitBundlesResponse) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    for (k, v) in &resp.bundles {
        let Some(td) = k.strip_prefix("spiffe://") else {
            continue;
        };
        let Ok(td) = super::identifier::normalize_trust_domain(td.trim_end_matches('/')) else {
            continue;
        };
        if let Ok(set) = serde_json::from_str::<serde_json::Value>(v)
            && set.is_object()
        {
            out.insert(td, set);
        }
    }
    out
}

#[derive(Default)]
struct State {
    identity: Option<Arc<Identity>>,
    bundles: BTreeMap<String, serde_json::Value>,
    last_error: Option<String>,
    generation: u64,
    bundle_generation: u64,
    /// The first message, or the first failure, of the SVID stream has
    /// arrived: [`WorkloadApi::wait_ready`] returns.
    settled: bool,
    expired_told: bool,
    unimplemented_told: [bool; 2],
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
    observer: Option<Observer>,
}

impl Shared {
    fn tell(&self, e: Event) {
        if let Some(o) = &self.observer {
            o(&e);
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// agentd's identity and bundles over the Workload API: the two streams,
/// held open on a thread of their own until this is dropped.
pub struct WorkloadApi {
    shared: Arc<Shared>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadApi")
            .field("status", &self.status())
            .finish()
    }
}

/// The first and the longest wait between attempts.
const BACKOFF_MIN: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

impl WorkloadApi {
    /// Open the streams on `socket`: `FetchWITSVID` always, and
    /// `FetchWITBundles` when `want_bundles` (a trust domain's
    /// `keys: workload_api`).
    pub fn start(
        socket: Socket,
        sel: Selector,
        want_bundles: bool,
        observer: Option<Observer>,
    ) -> Result<WorkloadApi, String> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
            observer,
        });
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("the Workload API client's runtime: {e}"))?;
        let sh = shared.clone();
        let thread = std::thread::Builder::new()
            .name("wimse-workload-api".into())
            .spawn(move || {
                rt.block_on(async move {
                    let svids = svid_loop(socket.clone(), sel, sh.clone());
                    let bundles = async {
                        if want_bundles {
                            bundle_loop(socket, sh.clone()).await
                        } else {
                            std::future::pending::<()>().await
                        }
                    };
                    tokio::select! {
                        _ = stopped => {}
                        _ = svids => {}
                        _ = bundles => {}
                    }
                })
            })
            .map_err(|e| format!("the Workload API client's thread: {e}"))?;
        Ok(WorkloadApi {
            shared,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// Wait until the first identity arrives or the first attempt fails,
    /// at most `timeout`; `Err` with the reason when there is no identity
    /// by then.
    pub fn wait_ready(&self, timeout: Duration) -> Result<(), String> {
        let st = self.shared.lock();
        let (st, _) = self
            .shared
            .cv
            .wait_timeout_while(st, timeout, |s| !s.settled)
            .unwrap_or_else(|e| e.into_inner());
        match (&st.identity, &st.last_error) {
            (Some(_), _) => Ok(()),
            (None, Some(e)) => Err(e.clone()),
            (None, None) => Err(format!(
                "the Workload API sent no WIT-SVID within {}s",
                timeout.as_secs()
            )),
        }
    }

    /// The identity to use at `now`.
    pub fn current(&self, now: u64) -> Result<Arc<Identity>, IdentityError> {
        let mut st = self.shared.lock();
        let State {
            identity,
            last_error,
            expired_told,
            ..
        } = &mut *st;
        usable(
            identity.as_ref(),
            last_error.as_ref(),
            expired_told,
            self.shared.observer.as_ref(),
            now,
        )
    }

    /// The trust bundles, keyed by normalised trust domain, and how many
    /// times they have been replaced.
    pub fn bundles(&self) -> (BTreeMap<String, serde_json::Value>, u64) {
        let st = self.shared.lock();
        (st.bundles.clone(), st.bundle_generation)
    }

    pub fn status(&self) -> Status {
        let st = self.shared.lock();
        Status {
            id: st.identity.as_ref().map(|i| i.id.to_string()),
            exp: st.identity.as_ref().map(|i| i.exp),
            generation: st.generation,
            last_error: st.last_error.clone(),
        }
    }
}

impl Drop for WorkloadApi {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A tower connector for a unix socket path.
#[derive(Clone)]
struct UnixConnector(PathBuf);

impl tower::Service<http::Uri> for UnixConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::UnixStream>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Uri) -> Self::Future {
        let p = self.0.clone();
        Box::pin(async move {
            Ok(hyper_util::rt::TokioIo::new(
                tokio::net::UnixStream::connect(p).await?,
            ))
        })
    }
}

/// A gRPC client on `socket`.
async fn client(socket: &Socket) -> Result<tonic::client::Grpc<tonic::transport::Channel>, String> {
    let channel = match socket {
        Socket::Unix(p) => tonic::transport::Endpoint::from_static("http://localhost")
            .connect_with_connector(UnixConnector(p.clone()))
            .await
            .map_err(|e| format!("the Workload API at unix://{}: {e}", p.display()))?,
        Socket::Tcp(a) => tonic::transport::Endpoint::from_shared(format!("http://{a}"))
            .map_err(|e| e.to_string())?
            .connect()
            .await
            .map_err(|e| format!("the Workload API at tcp://{a}: {e}"))?,
    };
    Ok(tonic::client::Grpc::new(channel))
}

/// A request carrying the Workload API's security header.
fn request<T>(msg: T) -> tonic::Request<T> {
    let mut r = tonic::Request::new(msg);
    r.metadata_mut().insert(
        SECURITY_HEADER,
        tonic::metadata::MetadataValue::from_static("true"),
    );
    r
}

/// What ended one stream.
enum Ended {
    /// The server closed it, or it broke.
    Broke(String),
    /// `Unimplemented`.
    Unimplemented,
}

fn ended(s: tonic::Status) -> Ended {
    if s.code() == tonic::Code::Unimplemented {
        Ended::Unimplemented
    } else {
        Ended::Broke(format!(
            "the Workload API: {} ({:?})",
            s.message(),
            s.code()
        ))
    }
}

/// One `FetchWITSVID` stream, installing each message's identity, until it
/// ends. `got` is set once any message arrived.
async fn svid_stream(socket: &Socket, sel: &Selector, sh: &Shared, got: &mut bool) -> Ended {
    let mut grpc = match client(socket).await {
        Ok(g) => g,
        Err(e) => return Ended::Broke(e),
    };
    if let Err(e) = grpc.ready().await {
        return Ended::Broke(format!("the Workload API: {e}"));
    }
    let codec = tonic_prost::ProstCodec::<WitSvidRequest, WitSvidResponse>::default();
    let req = request(WitSvidRequest {
        spiffe_id: sel.spiffe_id.clone().unwrap_or_default(),
    });
    let path = http::uri::PathAndQuery::from_static(FETCH_WIT_SVID);
    let mut stream = match grpc.server_streaming(req, path, codec).await {
        Ok(r) => r.into_inner(),
        Err(s) => return ended(s),
    };
    loop {
        match stream.message().await {
            Ok(Some(msg)) => {
                *got = true;
                let result = pick(&msg.svids, sel)
                    .and_then(|s| Identity::from_parts(&s.wit_svid, &s.wit_svid_key));
                let mut st = sh.lock();
                st.settled = true;
                match result {
                    Ok(id) => {
                        st.generation += 1;
                        let e = Event::Reloaded {
                            id: id.id.to_string(),
                            exp: id.exp,
                            generation: st.generation,
                        };
                        st.identity = Some(Arc::new(id));
                        st.last_error = None;
                        st.expired_told = false;
                        drop(st);
                        sh.cv.notify_all();
                        sh.tell(e);
                    }
                    Err(e) => {
                        st.last_error = Some(e.clone());
                        drop(st);
                        sh.cv.notify_all();
                        sh.tell(Event::Refused(e));
                    }
                }
            }
            Ok(None) => return Ended::Broke("the Workload API closed the WIT-SVID stream".into()),
            Err(s) => return ended(s),
        }
    }
}

/// Note a failure: kept as the last error, told once per distinct reason.
fn failed(sh: &Shared, which: usize, e: Ended) {
    let mut st = sh.lock();
    let tell = match e {
        Ended::Unimplemented => {
            let why = if which == 0 {
                "the Workload API does not serve WIT-SVIDs (FetchWITSVID is unimplemented: SPIRE needs the WIT-SVID profile enabled)"
            } else {
                "the Workload API does not serve WIT bundles (FetchWITBundles is unimplemented)"
            };
            if which == 0 {
                st.last_error = Some(why.into());
            }
            if st.unimplemented_told[which] {
                None
            } else {
                st.unimplemented_told[which] = true;
                Some(Event::Unimplemented(if which == 0 {
                    "FetchWITSVID"
                } else {
                    "FetchWITBundles"
                }))
            }
        }
        Ended::Broke(why) => {
            let first = which != 0 || st.last_error.as_deref() != Some(why.as_str());
            if which == 0 {
                st.last_error = Some(why.clone());
            }
            first.then_some(Event::Refused(why))
        }
    };
    if which == 0 {
        st.settled = true;
    }
    drop(st);
    sh.cv.notify_all();
    if let Some(e) = tell {
        sh.tell(e);
    }
}

async fn svid_loop(socket: Socket, sel: Selector, sh: Arc<Shared>) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let mut got = false;
        let e = svid_stream(&socket, &sel, &sh, &mut got).await;
        if got {
            backoff = BACKOFF_MIN;
        }
        let unimplemented = matches!(e, Ended::Unimplemented);
        failed(&sh, 0, e);
        let wait = if unimplemented { BACKOFF_MAX } else { backoff };
        tokio::time::sleep(wait).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

async fn bundle_stream(socket: &Socket, sh: &Shared, got: &mut bool) -> Ended {
    let mut grpc = match client(socket).await {
        Ok(g) => g,
        Err(e) => return Ended::Broke(e),
    };
    if let Err(e) = grpc.ready().await {
        return Ended::Broke(format!("the Workload API: {e}"));
    }
    let codec = tonic_prost::ProstCodec::<WitBundlesRequest, WitBundlesResponse>::default();
    let path = http::uri::PathAndQuery::from_static(FETCH_WIT_BUNDLES);
    let mut stream = match grpc
        .server_streaming(request(WitBundlesRequest {}), path, codec)
        .await
    {
        Ok(r) => r.into_inner(),
        Err(s) => return ended(s),
    };
    loop {
        match stream.message().await {
            Ok(Some(msg)) => {
                *got = true;
                let b = bundles_of(&msg);
                let domains: Vec<String> = b.keys().cloned().collect();
                let mut st = sh.lock();
                st.bundles = b;
                st.bundle_generation += 1;
                drop(st);
                sh.cv.notify_all();
                sh.tell(Event::Bundles { domains });
            }
            Ok(None) => {
                return Ended::Broke("the Workload API closed the WIT bundle stream".into());
            }
            Err(s) => return ended(s),
        }
    }
}

async fn bundle_loop(socket: Socket, sh: Arc<Shared>) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let mut got = false;
        let e = bundle_stream(&socket, &sh, &mut got).await;
        if got {
            backoff = BACKOFF_MIN;
        }
        let unimplemented = matches!(e, Ended::Unimplemented);
        failed(&sh, 1, e);
        let wait = if unimplemented { BACKOFF_MAX } else { backoff };
        tokio::time::sleep(wait).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// A Workload API server for tests: serves `FetchWITSVID` and
/// `FetchWITBundles` from values the test sets, and pushes each new value
/// to every open stream.
#[cfg(any(test, feature = "internal-mocks"))]
pub mod mock;

#[cfg(test)]
mod tests;
