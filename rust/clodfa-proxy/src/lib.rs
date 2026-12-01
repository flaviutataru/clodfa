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

pub mod attack;
pub mod client;
pub mod config;
pub mod dns;
pub mod io;
pub mod metrics;
pub mod page;

use bytes::Bytes;
use clodfa_shield::challenge::Minter;
use clodfa_shield::clock::MonotonicClock;
use clodfa_shield::conn::{Admit, ConnLimits, ConnectionGuard};
use clodfa_shield::crawler::{
    CrawlerConfig, CrawlerProfile, CrawlerVerifier, PendingBudget, RangeList,
};
use clodfa_shield::ratelimit::TokenBucket;
use clodfa_shield::{persist, secret, Action, CrawlerStatus, Decision, Request as ShieldRequest};
use clodfa_shield::{ClientKey, FloodMode, RestoreReport, Shield};
use config::{canonical, Settings, UnderAttack};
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
use metrics::{CountingBody, Kind, Metrics};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Mints challenge tokens outside the shield lock (same secret and difficulty).
    minter: Minter,
    upstream: Client<HttpConnector, TimedBody>,
    crawlers: Crawlers,
    guard: Mutex<ConnectionGuard>,
    state_file: Option<PathBuf>,
    pub metrics: Arc<Metrics>,
    /// Bounds the bytes spent serving the solver script to clients that do not cache it.
    solver_budget: Mutex<TokenBucket>,
    /// "Under attack" posture currently applied.
    under_attack: AtomicBool,
}

/// Challenge token as long as any real one (10-digit expiry, 2-digit difficulty, 16 + 32 hex),
/// for sizing.
const SIZING_TOKEN: &str = "1800000000.16.0011223344556677.00112233445566778899aabbccddeeff";

/// Bytes on the wire for one challenge response (status line, headers and the page), as used
/// to size `reserved_challenge` from `challenge_bandwidth_mbit`.
pub fn challenge_wire_bytes() -> usize {
    let r = challenge_response(SIZING_TOKEN);
    let body = page::challenge_page(SIZING_TOKEN).len() as u64;
    // + `Connection: close\r\n`, which hyper adds itself when the client asked for it.
    (metrics::head_bytes(&r) + body) as usize + 19
}

fn challenge_response(token: &str) -> Response<Body> {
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

/// Remember what kind of answer a response is (for the bytes-out metrics).
fn tag(mut r: Response<Body>, kind: Kind) -> Response<Body> {
    r.extensions_mut().insert(kind);
    r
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
            // Token expiry is wall-clock time (R1), so a pass keeps its exact lifetime across
            // restarts and workers sharing this secret.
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

        let minter = shield.minter();
        let under_attack = cfg.under_attack == UnderAttack::On;
        if under_attack {
            apply_posture(&mut shield, &cfg, true);
            eprintln!("clodfa-proxy: under attack mode ON (configured): every new browser gets a challenge; visitors without JavaScript are not served");
        }
        let solver_rate = cfg.shield.reserved_challenge.rate_per_s.max(50.0) * 2.0;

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
            minter,
            metrics: Arc::new(Metrics::default()),
            solver_budget: Mutex::new(TokenBucket::new(solver_rate, solver_rate.max(200.0))),
            under_attack: AtomicBool::new(under_attack),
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

    /// Decide with the lock held only for the decision itself: a challenge token is minted
    /// after the lock is released (HMAC + randomness were about 70% of the challenge path).
    fn decide(&self, req: &ShieldRequest) -> Decision {
        self.metrics.decisions.fetch_add(1, Ordering::Relaxed);
        let mut d = lock(&self.shield).decide_deferred(req);
        if d.action == Action::Challenge && d.challenge_token.is_none() {
            if let Ok(key) = ClientKey::parse(req.addr) {
                d.challenge_token = Some(self.minter.issue(key, wall_ms() / 1000));
            }
        }
        d
    }

    /// Is the "under attack" posture applied right now?
    pub fn under_attack(&self) -> bool {
        self.under_attack.load(Ordering::Relaxed)
    }

    /// Switch the "under attack" posture (logged). No-op if already in that state.
    pub fn set_under_attack(&self, on: bool, why: &str) {
        if self.under_attack.swap(on, Ordering::Relaxed) == on {
            return;
        }
        apply_posture(&mut lock(&self.shield), &self.cfg, on);
        if on {
            eprintln!("clodfa-proxy: under attack mode ON ({why}): every new browser gets a challenge within the bandwidth reserve; visitors without JavaScript are not served");
        } else {
            eprintln!(
                "clodfa-proxy: under attack mode OFF ({why}): back to flood_mode as configured"
            );
        }
    }

    /// Plain-text stats for the operator (aggregates only).
    pub fn stats_text(&self) -> String {
        let st = lock(&self.shield).stats.clone();
        let mut out = String::new();
        for (k, n, b) in self.metrics.snapshot() {
            out.push_str(&format!(
                "responses_{} {n}\nbytes_out_{} {b}\n",
                k.name(),
                k.name()
            ));
        }
        out.push_str(&format!(
            "dropped {}\ndecisions {}\nunder_attack {}\nchallenge_wire_bytes {}\nsolver_bytes {}\n",
            self.metrics.dropped.load(Ordering::Relaxed),
            self.metrics.decisions.load(Ordering::Relaxed),
            u8::from(self.under_attack()),
            challenge_wire_bytes(),
            page::solver_js().len(),
        ));
        out.push_str(&format!("shield {st:?}\n"));
        out
    }

    /// `/__clodfa/solver.<hash>.js` (immutable) or `/__clodfa/solver.js` (ETag). Served before
    /// the shield (the page that needs it was already decided), within a global budget.
    fn solver(&self, req: &Request<Incoming>, hashed: bool) -> Response<Body> {
        if !lock(&self.solver_budget).allow(now_ms()) {
            return tag(tiny_503_response(), Kind::Tiny503);
        }
        let etag = page::solver_etag();
        let not_modified = req
            .headers()
            .get(hyper::header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
        let mut r = if not_modified {
            let mut r = Response::new(full(Bytes::new()));
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            r
        } else {
            let mut r = Response::new(full(Bytes::from_static(page::solver_js().as_bytes())));
            let h = r.headers_mut();
            h.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            );
            h.insert(CONTENT_LENGTH, HeaderValue::from(page::solver_js().len()));
            r
        };
        let h = r.headers_mut();
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static(if hashed {
                "public, max-age=31536000, immutable"
            } else {
                "public, max-age=86400"
            }),
        );
        h.insert(hyper::header::ETAG, HeaderValue::from_static(etag));
        h.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        tag(r, Kind::Solver)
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
        tag(
            challenge_response(d.challenge_token.as_deref().unwrap_or("")),
            Kind::Challenge,
        )
    }

    fn body_policy(&self) -> clodfa_shield::conn::ReadPolicy {
        io::header_policy(
            self.cfg.body_read_timeout,
            self.cfg.body_max,
            self.cfg.min_data_rate_bytes_per_s,
        )
    }

    /// Expire the pass cookie (same attributes as when it was set).
    fn clear_pass_cookie(&self, r: &mut Response<Body>, tls: bool) {
        let secure = if tls { "; Secure" } else { "" };
        let v = format!(
            "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure}",
            client::PASS_COOKIE
        );
        if let Ok(v) = HeaderValue::from_str(&v) {
            r.headers_mut().append(hyper::header::SET_COOKIE, v);
        }
    }

    /// Handle one request. `conn_id` is unique per client connection (assigned at accept).
    /// `Err(DropConnection)` closes the connection silently.
    pub async fn handle(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        conn_id: u64,
    ) -> Result<Response<Body>, DropConnection> {
        let peer_ip: IpAddr = peer.ip();
        let ip = client::client_ip(peer_ip, req.headers(), &self.cfg);
        let addr = ip.map(|ip| ip.to_string()).unwrap_or_default(); // "" -> invalid -> blocked
        let tls = client::is_tls(peer_ip, req.headers(), &self.cfg);
        let pass = client::pass_cookie(req.headers());

        let path = req.uri().path();
        if path == page::VERIFY_PATH {
            return self.verify(req, &addr, &pass, tls, conn_id).await;
        }
        if path == page::solver_path() || path == page::SOLVER_PLAIN_PATH {
            let hashed = path == page::solver_path();
            return Ok(self.solver(&req, hashed));
        }

        let ua = req
            .headers()
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let crawler = self.crawler_status(ip, ua);
        let browser = client::is_browser(req.method(), req.headers());
        // The connection id lets the shield tell two people behind one address (two
        // connections) from one client cycling minted passes on one connection.
        let d = self.decide(&ShieldRequest {
            addr: &addr,
            is_browser: browser,
            pass_cookie: &pass,
            crawler,
            conn_id: Some(conn_id),
            ..Default::default()
        });
        let mut r = match d.action {
            Action::Direct | Action::Scrub => self.forward(req, peer_ip, tls, &d).await,
            Action::Challenge => self.challenge(&d),
            Action::Tiny503 => tag(tiny_503_response(), Kind::Tiny503),
            Action::Drop => {
                self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                return Err(DropConnection);
            }
        };
        // A revoked, forged or expired pass: expire the cookie so the browser stops sending
        // it (with a challenge, it gets a fresh one right away).
        if d.clear_pass {
            self.clear_pass_cookie(&mut r, tls);
        }
        Ok(r)
    }

    /// `POST /__clodfa/verify` with `token=…&nonce=…`: on success, set the pass cookie.
    async fn verify(
        &self,
        req: Request<Incoming>,
        addr: &str,
        pass: &str,
        tls: bool,
        conn_id: u64,
    ) -> Result<Response<Body>, DropConnection> {
        if req.method() != Method::POST {
            let mut r = small(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "POST only\n");
            r.headers_mut()
                .insert("allow", HeaderValue::from_static("POST"));
            return Ok(tag(r, Kind::Verify));
        }
        let too_large = || {
            let mut r = small(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "Too large\n");
            r.headers_mut()
                .insert("connection", HeaderValue::from_static("close"));
            tag(r, Kind::Verify)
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
            conn_id: Some(conn_id),
            ..Default::default()
        });
        // A new pass replaces the cookie anyway; otherwise expire a dead one.
        let clear = d.clear_pass && d.pass_token.is_none();
        let r = match d.action {
            Action::Direct | Action::Scrub => {
                let mut r = small(StatusCode::NO_CONTENT, "text/plain", "");
                r.headers_mut().remove(CONTENT_LENGTH);
                r.headers_mut().remove(CONTENT_TYPE);
                if let Some(p) = d.pass_token.as_deref() {
                    r.headers_mut()
                        .insert("set-cookie", self.pass_cookie_header(p, tls));
                }
                Ok(tag(r, Kind::Verify))
            }
            Action::Challenge => Ok(tag(
                small(
                    StatusCode::FORBIDDEN,
                    "text/plain",
                    "Verification failed, please reload the page.\n",
                ),
                Kind::Verify,
            )),
            Action::Tiny503 => Ok(tag(tiny_503_response(), Kind::Tiny503)),
            Action::Drop => {
                self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                Err(DropConnection)
            }
        };
        r.map(|mut r| {
            if clear {
                self.clear_pass_cookie(&mut r, tls);
            }
            r
        })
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
            return tag(
                small(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n"),
                Kind::Error,
            );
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
                tag(Response::from_parts(parts, body.boxed()), Kind::Proxied)
            }
            Ok(Err(_)) => tag(
                small(
                    StatusCode::BAD_GATEWAY,
                    "text/plain",
                    "The site's server is not answering right now. Please try again shortly.\n",
                ),
                Kind::Error,
            ),
            Err(_) => tag(
                small(
                    StatusCode::GATEWAY_TIMEOUT,
                    "text/plain",
                    "The site's server took too long to answer. Please try again shortly.\n",
                ),
                Kind::Error,
            ),
        }
    }
}

/// Normal posture: `flood_mode` and reserve as configured. Under attack: Tiered, with the
/// bandwidth-sized reserve (every new browser gets a challenge while the bandwidth allows).
fn apply_posture(shield: &mut Shield<MonotonicClock>, cfg: &Settings, under_attack: bool) {
    if under_attack {
        shield.set_flood_mode(FloodMode::Tiered);
        if let Some(r) = cfg.bandwidth_reserve.clone() {
            let _ = shield.set_reserved_challenge(r);
        }
    } else {
        shield.set_flood_mode(cfg.shield.flood_mode);
        let _ = shield.set_reserved_challenge(cfg.shield.reserved_challenge.clone());
    }
}

/// How often the automatic switch looks at the counters.
const AUTO_WINDOW: Duration = Duration::from_secs(10);

/// Requests that met an empty new-client budget so far (enforced, log-only, or let through on
/// the reserved challenge budget).
fn budget_pressure(st: &clodfa_shield::ShieldStats) -> u64 {
    st.new_client_shed + st.new_client_would_shed + st.reserved_challenge_issued
}

async fn auto_switch(proxy: Arc<Proxy>, mut sw: attack::AutoSwitch) {
    let start = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(AUTO_WINDOW);
    tick.tick().await;
    let mut last = (
        budget_pressure(&lock(&proxy.shield).stats),
        proxy.metrics.decisions.load(Ordering::Relaxed),
    );
    loop {
        tick.tick().await;
        let now = (
            budget_pressure(&lock(&proxy.shield).stats),
            proxy.metrics.decisions.load(Ordering::Relaxed),
        );
        let (p, n) = (now.0 - last.0, now.1 - last.1);
        last = now;
        if let Some(on) = sw.observe(p, n, start.elapsed().as_secs()) {
            let pct = if n == 0 {
                0.0
            } else {
                100.0 * p as f64 / n as f64
            };
            proxy.set_under_attack(
                on,
                &format!("auto: {pct:.0}% of the last {n} requests met an empty new-client budget"),
            );
        }
    }
}

async fn serve_stats(listener: TcpListener, proxy: Arc<Proxy>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let p = proxy.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |_req: Request<Incoming>| {
                let text = p.stats_text();
                async move {
                    let mut r = Response::new(Full::new(Bytes::from(text)));
                    r.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    Ok::<_, std::convert::Infallible>(r)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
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
        if let Some(addr) = cfg.stats_listen {
            match TcpListener::bind(addr).await {
                Ok(l) => background.push(tokio::spawn(serve_stats(l, proxy.clone()))),
                Err(e) => eprintln!("clodfa-proxy: warning: stats page not started on {addr}: {e}"),
            }
        }
        if let UnderAttack::Auto {
            engage_ratio,
            engage_s,
            release_ratio,
            release_s,
        } = cfg.under_attack
        {
            let sw = attack::AutoSwitch::new(engage_ratio, engage_s, release_ratio, release_s);
            background.push(tokio::spawn(auto_switch(proxy.clone(), sw)));
        }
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
        // Per-connection id for the shield (passes seen per connection); never reused.
        let mut next_conn: u64 = 0;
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
            next_conn += 1;
            let conn_id = next_conn;
            let phase = Phase::default();
            let sock = BudgetedIo::new(stream, phase.clone(), header_policy);
            let p = proxy.clone();
            let svc = hyper::service::service_fn(move |req| {
                let p = p.clone();
                let phase = phase.clone();
                async move {
                    phase.serving();
                    let resp = p.handle(req, peer, conn_id).await?;
                    let kind = resp
                        .extensions()
                        .get::<Kind>()
                        .copied()
                        .unwrap_or(Kind::Error);
                    p.metrics.add_response(kind, metrics::head_bytes(&resp));
                    let m = p.metrics.clone();
                    Ok::<_, DropConnection>(
                        resp.map(|b| PhaseReset::new(CountingBody::new(b, kind, m), phase).boxed()),
                    )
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
