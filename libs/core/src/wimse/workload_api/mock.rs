// SPDX-License-Identifier: AGPL-3.0-only
//! A SPIFFE Workload API server for tests: `FetchWITSVID` and
//! `FetchWITBundles` over a unix socket or loopback TCP, serving what the
//! test sets and pushing every new value to each open stream. It refuses a
//! call without the `workload.spiffe.io: true` metadata (as a real agent
//! does), and can answer `Unimplemented` (an agent without the WIT-SVID
//! profile).

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::sync::watch;
use tonic::codegen::{BoxFuture, BoxStream, http};
use tonic::server::{NamedService, ServerStreamingService};
use tonic::{Request, Response, Status};

use super::{
    FETCH_WIT_BUNDLES, FETCH_WIT_SVID, SECURITY_HEADER, Socket, WitBundlesRequest,
    WitBundlesResponse, WitSvid, WitSvidRequest, WitSvidResponse,
};

struct State {
    svids: watch::Sender<Option<WitSvidResponse>>,
    bundles: watch::Sender<Option<WitBundlesResponse>>,
    unimplemented: AtomicBool,
    calls: AtomicUsize,
    refused: AtomicUsize,
    asked_for: Mutex<Vec<String>>,
}

impl State {
    /// The checks every call goes through; counts it.
    fn admit<T>(&self, req: &Request<T>) -> Result<(), Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let ok = req
            .metadata()
            .get(SECURITY_HEADER)
            .is_some_and(|v| v.as_bytes() == b"true");
        if !ok {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err(Status::invalid_argument(
                "security header missing from request",
            ));
        }
        if self.unimplemented.load(Ordering::SeqCst) {
            return Err(Status::unimplemented("WIT-SVIDs are not enabled"));
        }
        Ok(())
    }
}

/// A running mock; stops when dropped.
pub struct MockWorkloadApi {
    state: Arc<State>,
    socket: Socket,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MockWorkloadApi {
    /// Listen on the unix socket `path`.
    pub fn unix(path: &Path) -> Result<MockWorkloadApi, String> {
        Self::start(Socket::Unix(path.to_path_buf()))
    }

    /// Listen on a free loopback TCP port.
    pub fn tcp() -> Result<MockWorkloadApi, String> {
        Self::start(Socket::Tcp(([127, 0, 0, 1], 0).into()))
    }

    fn start(socket: Socket) -> Result<MockWorkloadApi, String> {
        let state = Arc::new(State {
            svids: watch::channel(None).0,
            bundles: watch::channel(None).0,
            unimplemented: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            asked_for: Mutex::new(Vec::new()),
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        // Bind before returning, so a client started next finds it.
        let (bound, socket) = match socket {
            Socket::Unix(p) => {
                let l = rt
                    .block_on(async { tokio::net::UnixListener::bind(&p) })
                    .map_err(|e| format!("bind {}: {e}", p.display()))?;
                (Listener::Unix(l), Socket::Unix(p))
            }
            Socket::Tcp(a) => {
                let l = rt
                    .block_on(tokio::net::TcpListener::bind(a))
                    .map_err(|e| format!("bind {a}: {e}"))?;
                let a = l.local_addr().map_err(|e| e.to_string())?;
                (Listener::Tcp(l), Socket::Tcp(a))
            }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let svc = Svc(state.clone());
        let thread = std::thread::Builder::new()
            .name("wimse-mock-workload-api".into())
            .spawn(move || {
                rt.block_on(async move {
                    let router = tonic::transport::Server::builder().add_service(svc);
                    match bound {
                        Listener::Unix(l) => {
                            let incoming = futures_util::stream::unfold(l, |l| async move {
                                let next = l.accept().await.map(|(s, _)| s);
                                Some((next, l))
                            });
                            tokio::select! {
                                _ = stopped => {}
                                _ = router.serve_with_incoming(incoming) => {}
                            }
                        }
                        Listener::Tcp(l) => {
                            let incoming = futures_util::stream::unfold(l, |l| async move {
                                let next = l.accept().await.map(|(s, _)| s);
                                Some((next, l))
                            });
                            tokio::select! {
                                _ = stopped => {}
                                _ = router.serve_with_incoming(incoming) => {}
                            }
                        }
                    }
                });
                // Dropping the runtime here ends every open stream.
            })
            .map_err(|e| e.to_string())?;
        Ok(MockWorkloadApi {
            state,
            socket,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// Where it listens.
    pub fn socket(&self) -> Socket {
        self.socket.clone()
    }

    /// The address as configuration spells it.
    pub fn address(&self) -> String {
        match &self.socket {
            Socket::Unix(p) => format!("unix://{}", p.display()),
            Socket::Tcp(a) => format!("tcp://{a}"),
        }
    }

    /// Serve these WIT-SVIDs, now and to every open stream.
    pub fn set_svids(&self, svids: Vec<WitSvid>) {
        self.state
            .svids
            .send_replace(Some(WitSvidResponse { svids }));
    }

    /// Serve these bundles (`spiffe://<td>` → JWK set JSON).
    pub fn set_bundles(&self, bundles: HashMap<String, String>) {
        self.state
            .bundles
            .send_replace(Some(WitBundlesResponse { bundles }));
    }

    /// Answer every call `Unimplemented` (or stop doing so).
    pub fn set_unimplemented(&self, on: bool) {
        self.state.unimplemented.store(on, Ordering::SeqCst);
    }

    /// Calls received, of either method.
    pub fn calls(&self) -> usize {
        self.state.calls.load(Ordering::SeqCst)
    }

    /// Calls refused for lacking the security header.
    pub fn refused(&self) -> usize {
        self.state.refused.load(Ordering::SeqCst)
    }

    /// The `spiffe_id` of each `FetchWITSVID` call, in order.
    pub fn asked_for(&self) -> Vec<String> {
        self.state
            .asked_for
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for MockWorkloadApi {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Socket::Unix(p) = &self.socket {
            let _ = std::fs::remove_file(p);
        }
    }
}

enum Listener {
    Unix(tokio::net::UnixListener),
    Tcp(tokio::net::TcpListener),
}

/// Each value a watch holds, from the current one on; ends when the mock
/// stops.
fn follow<T: Clone + Send + Sync + 'static>(rx: watch::Receiver<Option<T>>) -> BoxStream<T> {
    Box::pin(futures_util::stream::unfold(
        (rx, true),
        |(mut rx, mut fresh)| async move {
            loop {
                if !fresh && rx.changed().await.is_err() {
                    return None;
                }
                fresh = false;
                let v = rx.borrow_and_update().clone();
                if let Some(v) = v {
                    return Some((Ok(v), (rx, false)));
                }
            }
        },
    ))
}

struct Svids(Arc<State>);

impl ServerStreamingService<WitSvidRequest> for Svids {
    type Response = WitSvidResponse;
    type ResponseStream = BoxStream<WitSvidResponse>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<WitSvidRequest>) -> Self::Future {
        let st = self.0.clone();
        Box::pin(async move {
            st.admit(&req)?;
            st.asked_for
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(req.into_inner().spiffe_id);
            Ok(Response::new(follow(st.svids.subscribe())))
        })
    }
}

struct Bundles(Arc<State>);

impl ServerStreamingService<WitBundlesRequest> for Bundles {
    type Response = WitBundlesResponse;
    type ResponseStream = BoxStream<WitBundlesResponse>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<WitBundlesRequest>) -> Self::Future {
        let st = self.0.clone();
        Box::pin(async move {
            st.admit(&req)?;
            Ok(Response::new(follow(st.bundles.subscribe())))
        })
    }
}

/// The `SpiffeWorkloadAPI` service, routed by path as generated code would.
#[derive(Clone)]
struct Svc(Arc<State>);

impl NamedService for Svc {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

impl tower::Service<http::Request<tonic::body::Body>> for Svc {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let st = self.0.clone();
        match req.uri().path() {
            FETCH_WIT_SVID => Box::pin(async move {
                let codec = tonic_prost::ProstCodec::<WitSvidResponse, WitSvidRequest>::default();
                let mut grpc = tonic::server::Grpc::new(codec);
                Ok(grpc.server_streaming(Svids(st), req).await)
            }),
            FETCH_WIT_BUNDLES => Box::pin(async move {
                let codec =
                    tonic_prost::ProstCodec::<WitBundlesResponse, WitBundlesRequest>::default();
                let mut grpc = tonic::server::Grpc::new(codec);
                Ok(grpc.server_streaming(Bundles(st), req).await)
            }),
            _ => Box::pin(async move { Ok(Status::unimplemented("no such method").into_http()) }),
        }
    }
}
