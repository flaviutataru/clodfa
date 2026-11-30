//! Clodfa proxy: an HTTP/1.1 front for the shield.
//!
//! Every request goes through [`clodfa_shield::Shield::decide`], then:
//! - `Direct` / `Scrub` → forwarded to the upstream (header hygiene in [`client`]; nothing cached);
//! - `Challenge` → a small page whose script solves the proof of work, posts it to
//!   `/__clodfa/verify` (which sets the pass cookie) and reloads;
//! - `Tiny503` → exactly [`clodfa_shield::tiny_503`];
//! - `Drop` → the connection is closed without a response.
//!
//! The proxy only passes, blocks or challenges. It never sends anything to an address other
//! than the connection it is answering, and it never caches.

pub mod client;
pub mod config;
pub mod page;

use bytes::Bytes;
use clodfa_shield::clock::MonotonicClock;
use clodfa_shield::{Action, Decision, Request as ShieldRequest, Shield};
use config::Settings;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

pub type Body = BoxBody<Bytes, hyper::Error>;

/// Returned by the request handler when the shield says `Drop`: hyper then closes the
/// connection without writing a response.
#[derive(Debug)]
pub struct DropConnection;

impl std::fmt::Display for DropConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection dropped by the shield")
    }
}

impl std::error::Error for DropConnection {}

/// Shared state for all connections.
///
/// The shield sits behind one `std::sync::Mutex`. `decide` is a few hash-map lookups with no I/O
/// and no `.await`, so the lock is held for about a microsecond and never across a suspension
/// point; a blocking mutex is the right tool (an async mutex would only add overhead). Sharding
/// by client-key hash would remove the contention, but today each `Shield` owns its own trust
/// circuit breaker (a global baseline) and random secret, so shards would change behaviour; it
/// becomes worthwhile once the breaker is shared and the secret is persistent (task T2).
pub struct Proxy {
    cfg: Settings,
    shield: Mutex<Shield<MonotonicClock>>,
    upstream: Client<HttpConnector, Incoming>,
}

fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A small generated response that must never be stored by any cache.
fn small(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Response<Body> {
    let body = body.into();
    let mut r = Response::new(full(body.clone()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    r
}

/// The shield's tiny block page, header for header (see `clodfa_shield::tiny_503`).
pub fn tiny_503_response() -> Response<Body> {
    let raw = clodfa_shield::tiny_503();
    let (head, body) = raw.split_once("\r\n\r\n").expect("tiny_503 has a head");
    let mut lines = head.split("\r\n");
    let status = lines.next().expect("status line");
    let code: u16 = status
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap();
    let mut r = Response::new(full(body.to_string()));
    *r.status_mut() = StatusCode::from_u16(code).expect("valid status");
    for line in lines {
        let (k, v) = line.split_once(": ").expect("header line");
        r.headers_mut().append(
            hyper::header::HeaderName::from_bytes(k.as_bytes()).expect("header name"),
            HeaderValue::from_str(v).expect("header value"),
        );
    }
    r
}

impl Proxy {
    pub fn new(cfg: Settings) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        // One shared, pooled upstream client: connections are reused across all clients.
        let upstream = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_timer(TokioTimer::new())
            .build(connector);
        Self {
            shield: Mutex::new(Shield::new(cfg.shield.clone(), MonotonicClock::new())),
            cfg,
            upstream,
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.cfg
    }

    fn decide(
        &self,
        addr: &str,
        is_browser: bool,
        token: &str,
        nonce: &str,
        pass: &str,
    ) -> Decision {
        let req = ShieldRequest {
            addr,
            is_browser,
            challenge_token: token,
            nonce,
            pass_cookie: pass,
        };
        let mut shield = self.shield.lock().unwrap_or_else(|p| p.into_inner());
        shield.decide(&req)
    }

    fn pass_cookie_header(&self, token: &str, tls: bool) -> HeaderValue {
        let secure = if tls { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
            client::PASS_COOKIE,
            self.cfg.shield.pass_ttl_s
        ))
        .expect("token is plain ASCII")
    }

    fn challenge(&self, d: &Decision) -> Response<Body> {
        let token = d.challenge_token.as_deref().unwrap_or("");
        // 503 + Retry-After: a search engine reads "busy, come back", never indexes the page.
        let mut r = small(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/html; charset=utf-8",
            page::challenge_page(token),
        );
        let h = r.headers_mut();
        h.insert("retry-after", HeaderValue::from_static("5"));
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(page::csp()),
        );
        h.insert("x-robots-tag", HeaderValue::from_static("noindex"));
        h.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        r
    }

    /// Handle one request. `Err(DropConnection)` closes the connection silently.
    pub async fn handle(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, DropConnection> {
        let peer_ip: IpAddr = peer.ip();
        let addr = client::client_ip(peer_ip, req.headers(), &self.cfg)
            .map(|ip| ip.to_string())
            .unwrap_or_default(); // "" -> the shield blocks: invalid client address
        let tls = client::is_tls(peer_ip, req.headers(), &self.cfg);
        let pass = client::pass_cookie(req.headers());

        if req.uri().path() == page::VERIFY_PATH {
            return self.verify(req, &addr, &pass, tls).await;
        }

        let browser = client::is_browser(req.method(), req.headers());
        let d = self.decide(&addr, browser, "", "", &pass);
        match d.action {
            Action::Direct | Action::Scrub => Ok(self.forward(req, peer_ip, tls, d.action).await),
            Action::Challenge => Ok(self.challenge(&d)),
            Action::Tiny503 => Ok(tiny_503_response()),
            Action::Drop => Err(DropConnection),
        }
    }

    /// `POST /__clodfa/verify` with `token=…&nonce=…`: on success, set the pass cookie.
    async fn verify(
        &self,
        req: Request<Incoming>,
        addr: &str,
        pass: &str,
        tls: bool,
    ) -> Result<Response<Body>, DropConnection> {
        if req.method() != Method::POST {
            let mut r = small(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "POST only\n");
            r.headers_mut()
                .insert("allow", HeaderValue::from_static("POST"));
            return Ok(r);
        }
        let too_large = || {
            let mut r = small(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "Too large\n");
            r.headers_mut()
                .insert("connection", HeaderValue::from_static("close"));
            r
        };
        let limit = self.cfg.max_verify_body_bytes;
        let declared = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > limit as u64) {
            return Ok(too_large());
        }
        let read = tokio::time::timeout(
            self.cfg.body_read_timeout,
            Limited::new(req.into_body(), limit).collect(),
        )
        .await;
        let body = match read {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => return Ok(too_large()),
            _ => return Err(DropConnection), // slow or broken client: just close
        };
        let (token, nonce) = client::verify_form(&body);
        // Always the browser path: the verify call comes from the challenge page's script.
        let d = self.decide(addr, true, &token, &nonce, pass);
        match d.action {
            Action::Direct | Action::Scrub => {
                let mut r = small(StatusCode::NO_CONTENT, "text/plain", "");
                r.headers_mut().remove(CONTENT_LENGTH);
                r.headers_mut().remove(CONTENT_TYPE);
                if let Some(p) = d.pass_token.as_deref() {
                    r.headers_mut()
                        .insert("set-cookie", self.pass_cookie_header(p, tls));
                }
                Ok(r)
            }
            Action::Challenge => Ok(small(
                StatusCode::FORBIDDEN,
                "text/plain",
                "Verification failed, please reload the page.\n",
            )),
            Action::Tiny503 => Ok(tiny_503_response()),
            Action::Drop => Err(DropConnection),
        }
    }

    async fn forward(
        &self,
        req: Request<Incoming>,
        peer: IpAddr,
        tls: bool,
        action: Action,
    ) -> Response<Body> {
        let (mut parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let path = if path.starts_with('/') { path } else { "/" }; // absolute-form or '*'
        let mut uri = Uri::builder().scheme("http");
        if let Some(a) = self.cfg.upstream.authority() {
            uri = uri.authority(a.clone());
        }
        let Ok(uri) = uri.path_and_query(path).build() else {
            return small(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n");
        };
        parts.uri = uri;
        parts.version = hyper::Version::HTTP_11;
        let label = if action == Action::Direct {
            "direct"
        } else {
            "scrub"
        };
        client::upstream_headers(&mut parts.headers, peer, tls, label, &self.cfg);
        let fut = self.upstream.request(Request::from_parts(parts, body));
        match tokio::time::timeout(self.cfg.upstream_timeout, fut).await {
            Ok(Ok(resp)) => {
                let (mut parts, body) = resp.into_parts();
                client::strip_hop_by_hop(&mut parts.headers);
                Response::from_parts(parts, body.boxed())
            }
            Ok(Err(_)) => small(
                StatusCode::BAD_GATEWAY,
                "text/plain",
                "The site's server is not answering right now. Please try again shortly.\n",
            ),
            Err(_) => small(
                StatusCode::GATEWAY_TIMEOUT,
                "text/plain",
                "The site's server took too long to answer. Please try again shortly.\n",
            ),
        }
    }
}

/// A bound listener plus the shared proxy state.
pub struct Server {
    listener: TcpListener,
    proxy: Arc<Proxy>,
}

impl Server {
    pub async fn bind(cfg: Settings) -> std::io::Result<Self> {
        let listener = TcpListener::bind(cfg.listen).await?;
        Ok(Self {
            listener,
            proxy: Arc::new(Proxy::new(cfg)),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve until `shutdown` resolves, then stop accepting and give open connections up to
    /// ten seconds to finish.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let cfg = &self.proxy.cfg;
        let mut http = hyper::server::conn::http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(cfg.header_read_timeout)
            .max_header_size(cfg.max_header_bytes)
            .max_headers(100)
            .title_case_headers(true)
            .auto_date_header(false);
        // TODO(T2): once `Shield::save_state` / `load_state` land (branch shield-state), call
        // `load_state` in `Proxy::new`, spawn a task here that calls `save_state` periodically
        // (e.g. every 60 s, taking the shield lock only for the snapshot and writing the file
        // outside the lock), and call it once more after the drain below.
        let limit = Arc::new(Semaphore::new(cfg.max_connections));
        let graceful = GracefulShutdown::new();
        tokio::pin!(shutdown);
        loop {
            // At the connection cap we stop accepting; new connections wait in the kernel backlog.
            let Ok(permit) = limit.clone().acquire_owned().await else {
                break;
            };
            let (stream, peer) = tokio::select! {
                res = self.listener.accept() => match res {
                    Ok(x) => x,
                    Err(_) => {
                        // e.g. out of file descriptors: back off instead of spinning
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = &mut shutdown => break,
            };
            let _ = stream.set_nodelay(true);
            let proxy = self.proxy.clone();
            let svc = hyper::service::service_fn(move |req| {
                let proxy = proxy.clone();
                async move { proxy.handle(req, peer).await }
            });
            let conn = graceful.watch(http.serve_connection(TokioIo::new(stream), svc));
            tokio::spawn(async move {
                let _ = conn.await;
                drop(permit);
            });
        }
        drop(self.listener);
        let _ = tokio::time::timeout(Duration::from_secs(10), graceful.shutdown()).await;
        // TODO(T2): final `save_state` here, so a restart or upgrade keeps bans and trust.
    }
}
