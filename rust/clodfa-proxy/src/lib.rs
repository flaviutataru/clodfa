//! Clodfa proxy: an HTTP/1.1 front for the shield.
//!
//! Every connection first passes the [`ConnectionGuard`] (per-address caps; trusted proxies
//! exempt) and a minimum-data-rate check ([`io`]). Every request is then classified for
//! search-engine crawlers ([`dns`], no I/O on the request path) and goes through
//! [`clodfa_shield::Shield::decide`]:
//! - `Direct` / `Scrub` → forwarded to the upstream (header hygiene in [`client`]; nothing cached);
//! - `Challenge` → a small page whose script solves the proof of work, posts it to
//!   `/__clodfa/verify` (which sets the pass cookie) and reloads;
//! - `Tiny503` → exactly [`clodfa_shield::tiny_503`];
//! - `Drop` → the connection is closed without a response.
//!
//! The proxy only passes, blocks or challenges. It never sends anything to an address other
//! than the connection it is answering (DNS queries for crawler checks go to the configured
//! resolvers, never to the client), and it never caches.

pub mod client;
pub mod config;
pub mod dns;
pub mod io;
pub mod page;

use bytes::Bytes;
use clodfa_shield::clock::MonotonicClock;
use clodfa_shield::conn::{Admit, ConnLimits, ConnectionGuard};
use clodfa_shield::crawler::{
    CrawlerConfig, CrawlerProfile, CrawlerVerifier, PendingBudget, RangeList,
};
use clodfa_shield::{persist, secret, Action, CrawlerStatus, Decision, Request as ShieldRequest};
use clodfa_shield::{RestoreReport, Shield};
use config::{canonical, Settings};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, USER_AGENT};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use io::{now_ms, BudgetedIo, Phase, PhaseReset, TimedBody};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};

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

/// Pending crawler claims share this budget (per second, burst); beyond it they take the
/// normal path, so a flood of fake "Googlebot" requests gets no exemption.
const PENDING_CLAIM_RATE: f64 = 20.0;
const PENDING_CLAIM_BURST: f64 = 100.0;

const SECRET_FILE: &str = "secret";
const STATE_FILE: &str = "shield.state";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Crawlers {
    verifier: Arc<Mutex<CrawlerVerifier>>,
    pending: Mutex<PendingBudget>,
    wake: Arc<Notify>,
    dns: bool,
}

/// Shared state for all connections.
///
/// The shield sits behind one `std::sync::Mutex`. `decide` is a few hash-map lookups with no I/O
/// and no `.await`, so the lock is held for microseconds and never across a suspension point;
/// a blocking mutex is the right tool. State snapshots copy the tables under the lock and write
/// the file outside it. Sharding by client-key hash would remove contention but would split the
/// trust breaker's global baseline; measure first.
pub struct Proxy {
    cfg: Settings,
    shield: Mutex<Shield<MonotonicClock>>,
    upstream: Client<HttpConnector, TimedBody>,
    crawlers: Crawlers,
    guard: Mutex<ConnectionGuard>,
    state_file: Option<PathBuf>,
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

/// Create the state folder (0700 on Unix) if missing.
fn ensure_dir(dir: &std::path::Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| {
        format!(
            "could not create the state folder {}: {e}. Create it and make it writable by the user running Clodfa, or change state_dir.",
            dir.display()
        )
    })
}

impl Proxy {
    /// Build the proxy: load (or create) the secret and the saved shield state when
    /// `state_dir` is set. Errors are plain sentences meant for the operator.
    pub fn new(cfg: Settings) -> Result<Self, String> {
        let mut shield_cfg = cfg.shield.clone();
        let mut state_file = None;
        let mut restore = None;
        if let Some(dir) = &cfg.state_dir {
            ensure_dir(dir)?;
            // TODO(VERDICT item 1): pass and challenge expiry must be wall-clock based before
            // a persistent secret is safe across restarts; landing on a parallel branch.
            let s = secret::load_or_create(&dir.join(SECRET_FILE)).map_err(|e| e.to_string())?;
            shield_cfg.secret = Some(s);
            state_file = Some(dir.join(STATE_FILE));
        } else {
            eprintln!(
                "clodfa-proxy: note: state_dir is not set, so bans and trust are forgotten on restart and every visitor gets a new challenge. Set state_dir (e.g. /var/lib/clodfa) to keep them."
            );
        }
        let mut shield = Shield::try_new(shield_cfg, MonotonicClock::new())
            .map_err(|e| format!("shield settings: {e}"))?;
        if let Some(path) = &state_file {
            restore = Some(shield.load_state(path));
        }
        match restore {
            Some(RestoreReport::Restored { trust_records }) => {
                eprintln!("clodfa-proxy: restored shield state ({trust_records} clients)")
            }
            Some(RestoreReport::Fresh { warning }) => {
                eprintln!("clodfa-proxy: warning: saved shield state not used: {warning}")
            }
            Some(RestoreReport::NoFile) | None => {}
        }

        let mut verifier =
            CrawlerVerifier::new(CrawlerConfig::default(), CrawlerProfile::defaults());
        for (idx, set) in &cfg.crawler_ranges {
            verifier.set_ranges(
                *idx,
                RangeList {
                    creation_time: None,
                    set: set.clone(),
                },
            );
        }

        let guard = ConnectionGuard::new(ConnLimits {
            max_total: cfg.max_connections,
            max_per_client: cfg.max_connections_per_client,
            // Never tightened under pressure: one address can be a whole carrier NAT.
            pressure_per_client: cfg.max_connections_per_client,
            new_conn_rate_per_s: cfg.new_connections_per_s,
            new_conn_burst: cfg.new_connections_per_s * 3.0,
            ..ConnLimits::default()
        });

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        // One shared, pooled upstream client: connections are reused across all clients.
        let upstream = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_timer(TokioTimer::new())
            .build(connector);
        Ok(Self {
            shield: Mutex::new(shield),
            crawlers: Crawlers {
                verifier: Arc::new(Mutex::new(verifier)),
                pending: Mutex::new(PendingBudget::new(PENDING_CLAIM_RATE, PENDING_CLAIM_BURST)),
                wake: Arc::new(Notify::new()),
                dns: cfg.crawler_dns,
            },
            guard: Mutex::new(guard),
            state_file,
            cfg,
            upstream,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.cfg
    }

    /// Save the shield state: copy under the lock, write the file outside it (blocking I/O on
    /// a blocking thread). No-op without `state_dir`.
    pub async fn save_state(&self) {
        let Some(path) = self.state_file.clone() else {
            return;
        };
        let snap = lock(&self.shield).export_state(wall_ms());
        let res = tokio::task::spawn_blocking(move || persist::write_atomic(&path, &snap)).await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("clodfa-proxy: warning: could not save shield state: {e}"),
            Err(e) => eprintln!("clodfa-proxy: warning: state save task failed: {e}"),
        }
    }

    /// Crawler status for the shield. Request path: cache lookups only.
    fn crawler_status(&self, ip: Option<IpAddr>, user_agent: &str) -> CrawlerStatus {
        let Some(ip) = ip else {
            return CrawlerStatus::None;
        };
        let now = now_ms();
        let status = lock(&self.crawlers.verifier).classify(ip, user_agent, now);
        match status.crawler_status() {
            CrawlerStatus::Pending if !self.crawlers.dns => CrawlerStatus::None,
            CrawlerStatus::Pending => {
                self.crawlers.wake.notify_one();
                if lock(&self.crawlers.pending).allow(now) {
                    CrawlerStatus::Pending
                } else {
                    CrawlerStatus::None
                }
            }
            other => other,
        }
    }

    fn decide(&self, req: &ShieldRequest) -> Decision {
        lock(&self.shield).decide(req)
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

    fn body_policy(&self) -> clodfa_shield::conn::ReadPolicy {
        io::header_policy(
            self.cfg.body_read_timeout,
            self.cfg.body_max,
            self.cfg.min_data_rate_bytes_per_s,
        )
    }

    /// Handle one request. `Err(DropConnection)` closes the connection silently.
    pub async fn handle(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, DropConnection> {
        let peer_ip: IpAddr = peer.ip();
        let ip = client::client_ip(peer_ip, req.headers(), &self.cfg);
        let addr = ip.map(|ip| ip.to_string()).unwrap_or_default(); // "" -> invalid -> blocked
        let tls = client::is_tls(peer_ip, req.headers(), &self.cfg);
        let pass = client::pass_cookie(req.headers());

        if req.uri().path() == page::VERIFY_PATH {
            return self.verify(req, &addr, &pass, tls).await;
        }

        let ua = req
            .headers()
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let crawler = self.crawler_status(ip, ua);
        let browser = client::is_browser(req.method(), req.headers());
        let d = self.decide(&ShieldRequest {
            addr: &addr,
            is_browser: browser,
            pass_cookie: &pass,
            crawler,
            ..Default::default()
        });
        match d.action {
            Action::Direct | Action::Scrub => Ok(self.forward(req, peer_ip, tls, &d).await),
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
        let body = TimedBody::new(req.into_body(), self.body_policy());
        let read = tokio::time::timeout(
            self.cfg.body_read_timeout,
            Limited::new(body, limit).collect(),
        )
        .await;
        let body = match read {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => return Ok(too_large()),
            _ => return Err(DropConnection), // slow or broken client: just close
        };
        let (token, nonce) = client::verify_form(&body);
        // Always the browser path: the verify call comes from the challenge page's script.
        let d = self.decide(&ShieldRequest {
            addr,
            is_browser: true,
            challenge_token: &token,
            nonce: &nonce,
            pass_cookie: pass,
            ..Default::default()
        });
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
        d: &Decision,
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
        let label = if d.action == Action::Direct {
            "direct"
        } else {
            "scrub"
        };
        client::upstream_headers(&mut parts.headers, peer, tls, label, &self.cfg);
        parts
            .headers
            .insert("x-clodfa-reason", HeaderValue::from_static(d.reason));
        let body = TimedBody::new(body, self.body_policy());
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

/// Releases a connection-guard slot when the connection task ends, however it ends.
struct GuardSlot {
    proxy: Arc<Proxy>,
    ip: IpAddr,
}

impl Drop for GuardSlot {
    fn drop(&mut self) {
        lock(&self.proxy.guard).release(self.ip);
    }
}

/// Resolves on Ctrl-C or SIGTERM (what systemd and Docker send to stop a service).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// A bound listener plus the shared proxy state.
pub struct Server {
    listener: TcpListener,
    proxy: Arc<Proxy>,
    resolver: Option<Arc<dyn dns::AsyncResolver>>,
}

impl Server {
    /// Bind with the system DNS resolver for crawler checks.
    pub async fn bind(cfg: Settings) -> Result<Self, String> {
        let resolver: Option<Arc<dyn dns::AsyncResolver>> = if cfg.crawler_dns {
            Some(Arc::new(dns::SystemResolver::new()?))
        } else {
            None
        };
        Self::bind_with_resolver(cfg, resolver).await
    }

    /// Bind with a given resolver (tests use a fake one).
    pub async fn bind_with_resolver(
        cfg: Settings,
        resolver: Option<Arc<dyn dns::AsyncResolver>>,
    ) -> Result<Self, String> {
        let mut cfg = cfg;
        // Without a resolver, claims could never be checked: never treat them as pending.
        cfg.crawler_dns &= resolver.is_some();
        let listen = cfg.listen;
        let proxy = Arc::new(Proxy::new(cfg)?);
        let listener = TcpListener::bind(listen).await.map_err(|e| {
            format!(
                "could not listen on {listen}: {e}. Is another program using this port, or does it need root (ports below 1024)?"
            )
        })?;
        Ok(Self {
            listener,
            proxy,
            resolver,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn proxy(&self) -> Arc<Proxy> {
        self.proxy.clone()
    }

    /// Serve until `shutdown` resolves, then stop accepting, give open connections up to ten
    /// seconds to finish, and save the shield state.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let proxy = self.proxy.clone();
        let cfg = &proxy.cfg;
        let mut http = hyper::server::conn::http1::Builder::new();
        // hyper's timer is the hard ceiling (also bounds idle keep-alive before the next
        // request); the min-data-rate budget in `io` is the finer check.
        http.timer(TokioTimer::new())
            .header_read_timeout(cfg.header_max)
            .max_header_size(cfg.max_header_bytes)
            .max_headers(100)
            .title_case_headers(true)
            .auto_date_header(false);
        let header_policy = io::header_policy(
            cfg.header_read_timeout,
            cfg.header_max,
            cfg.min_data_rate_bytes_per_s,
        );

        let mut background = Vec::new();
        if let (true, Some(r)) = (cfg.crawler_dns, self.resolver.clone()) {
            background.push(tokio::spawn(dns::worker(
                proxy.crawlers.verifier.clone(),
                r,
                proxy.crawlers.wake.clone(),
            )));
        }
        if proxy.state_file.is_some() {
            let p = proxy.clone();
            let every = cfg.save_interval;
            background.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.tick().await; // the first tick fires at once
                loop {
                    tick.tick().await;
                    p.save_state().await;
                }
            }));
        }

        // Hard global cap (trusted proxies included); the guard adds per-address caps.
        let limit = Arc::new(Semaphore::new(cfg.max_connections));
        let graceful = GracefulShutdown::new();
        tokio::pin!(shutdown);
        loop {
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
            // Connection caps use the socket peer, never X-Forwarded-For. Trusted proxies
            // carry many visitors on few connections, so they are exempt.
            let ip = canonical(peer.ip());
            let slot = if cfg.is_trusted_proxy(ip) {
                None
            } else {
                let mut g = lock(&proxy.guard);
                match g.admit(ip, now_ms()) {
                    Admit::Accept => {
                        g.handshake_done(ip); // no TLS yet: nothing to wait for
                        Some(GuardSlot {
                            proxy: proxy.clone(),
                            ip,
                        })
                    }
                    _ => {
                        drop(g);
                        drop(stream); // close without reading anything
                        continue;
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            let phase = Phase::default();
            let sock = BudgetedIo::new(stream, phase.clone(), header_policy);
            let p = proxy.clone();
            let svc = hyper::service::service_fn(move |req| {
                let p = p.clone();
                let phase = phase.clone();
                async move {
                    phase.serving();
                    let resp = p.handle(req, peer).await?;
                    Ok::<_, DropConnection>(resp.map(|b| PhaseReset::new(b, phase).boxed()))
                }
            });
            let conn = graceful.watch(http.serve_connection(TokioIo::new(sock), svc));
            tokio::spawn(async move {
                let _ = conn.await;
                drop(slot);
                drop(permit);
            });
        }
        drop(self.listener);
        let _ = tokio::time::timeout(Duration::from_secs(10), graceful.shutdown()).await;
        for t in background {
            t.abort();
        }
        proxy.save_state().await;
    }
}
