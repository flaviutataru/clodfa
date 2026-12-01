//! End-to-end tests for the wiring: crawler verification, persistent secret and state,
//! connection caps, minimum data rate. Raw TCP against an in-process dummy upstream; DNS is a
//! fake resolver.

use clodfa_proxy::config::FileConfig;
use clodfa_proxy::dns::{AsyncResolver, DnsFuture};
use clodfa_proxy::Server;
use clodfa_shield::challenge::solve;
use clodfa_shield::crawler::DnsError;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn dummy_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let mut out = format!("UPSTREAM {} {}\n", req.method(), req.uri());
                    for (k, v) in req.headers() {
                        out.push_str(&format!("{}: {}\n", k, v.to_str().unwrap_or("?")));
                    }
                    // Read the whole body, like most applications do.
                    let body = req.into_body().collect().await;
                    if body.is_err() {
                        out.push_str("BODY ERROR\n");
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(out))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// Fake DNS: PTR and A records from maps; anything else is "not found".
#[derive(Default)]
struct FakeDns {
    ptr: HashMap<IpAddr, Vec<String>>,
    a: HashMap<String, Vec<IpAddr>>,
}

impl AsyncResolver for FakeDns {
    fn reverse(&self, ip: IpAddr) -> DnsFuture<'_, Vec<String>> {
        let r = self.ptr.get(&ip).cloned().ok_or(DnsError::NotFound);
        Box::pin(async move { r })
    }
    fn forward(&self, host: String) -> DnsFuture<'_, Vec<IpAddr>> {
        let r = self.a.get(&host).cloned().ok_or(DnsError::NotFound);
        Box::pin(async move { r })
    }
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    done: tokio::task::JoinHandle<()>,
}

async fn start_with(
    upstream: SocketAddr,
    yaml: &str,
    dns: Option<Arc<dyn AsyncResolver>>,
) -> Running {
    let mut f = FileConfig::from_yaml(yaml).unwrap();
    f.listen = "127.0.0.1:0".into();
    f.upstream = format!("http://{upstream}");
    let server = Server::bind_with_resolver(f.validate().unwrap(), dns)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    let done = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Running { addr, stop, done }
}

async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .expect("server answered or closed in time");
    String::from_utf8_lossy(&buf).into_owned()
}

fn get(extra: &str) -> String {
    format!("GET / HTTP/1.1\r\nHost: example.test\r\n{extra}Connection: close\r\n\r\n")
}

const GOOGLEBOT: &str = "User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\n";
const BROWSER: &str = "Accept: text/html\r\nUser-Agent: Mozilla/5.0 test\r\n";

fn via(ip: &str) -> String {
    format!("X-Forwarded-For: {ip}\r\n")
}

fn tmpdir(name: &str) -> PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("clodfa-proxy-{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn reason(resp: &str) -> Option<&str> {
    resp.lines()
        .find_map(|l| l.strip_prefix("x-clodfa-reason: "))
}

/// Poll until `pred` holds for a response (verification runs in the background).
async fn eventually(addr: SocketAddr, req: &str, pred: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let r = raw(addr, req).await;
        if pred(&r) || Instant::now() > deadline {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn googlebot_from_published_range_is_proxied_not_challenged() {
    let dir = tmpdir("ranges");
    let file = dir.join("googlebot.json");
    std::fs::write(
        &file,
        r#"{"creationTime":"2026-11-30T00:00:00","prefixes":[{"ipv4Prefix":"66.249.64.0/19"},{"ipv6Prefix":"2001:4860:4801::/48"}]}"#,
    )
    .unwrap();
    let up = dummy_upstream().await;
    let yaml = format!(
        "trusted_proxies: [127.0.0.1]\ncrawler_dns: false\ncrawler_ranges: [{{operator: google, file: {}}}]",
        file.display()
    );
    let px = start_with(up, &yaml, None).await;
    let r = raw(px.addr, &get(&format!("{GOOGLEBOT}{}", via("66.249.66.1")))).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(reason(&r), Some("verified crawler"));
    // The same User-Agent from elsewhere is just a browser-looking client: challenged.
    let r = raw(px.addr, &get(&format!("{GOOGLEBOT}{}", via("203.0.113.9")))).await;
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("data-t="),
        "{r}"
    );
}

#[tokio::test]
async fn googlebot_verified_by_reverse_dns_is_proxied_not_challenged() {
    let ip: IpAddr = "66.249.66.2".parse().unwrap();
    let mut dns = FakeDns::default();
    dns.ptr
        .insert(ip, vec!["crawl-66-249-66-2.googlebot.com.".into()]);
    dns.a
        .insert("crawl-66-249-66-2.googlebot.com".into(), vec![ip]);
    let up = dummy_upstream().await;
    let px = start_with(up, "trusted_proxies: [127.0.0.1]", Some(Arc::new(dns))).await;
    let req = get(&format!("{GOOGLEBOT}{}", via("66.249.66.2")));
    // While the check runs, the claim is proxied (never challenged or banned).
    let first = raw(px.addr, &req).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(
        matches!(
            reason(&first),
            Some("crawler claim pending" | "verified crawler")
        ),
        "{first}"
    );
    let r = eventually(px.addr, &req, |r| reason(r) == Some("verified crawler")).await;
    assert_eq!(reason(&r), Some("verified crawler"), "{r}");
}

#[tokio::test]
async fn fake_googlebot_is_not_exempt() {
    let mut dns = FakeDns::default();
    // Its PTR points into Google's domain, but the forward lookup does not confirm it.
    let ip: IpAddr = "203.0.113.50".parse().unwrap();
    dns.ptr.insert(ip, vec!["crawl-1.googlebot.com".into()]);
    dns.a.insert(
        "crawl-1.googlebot.com".into(),
        vec!["66.249.66.1".parse().unwrap()],
    );
    let up = dummy_upstream().await;
    let px = start_with(up, "trusted_proxies: [127.0.0.1]", Some(Arc::new(dns))).await;
    let req = get(&format!("{GOOGLEBOT}{}", via("203.0.113.50")));
    let r = eventually(px.addr, &req, |r| r.contains("data-t=")).await;
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("data-t="),
        "challenged: {r}"
    );
    assert_ne!(reason(&r), Some("verified crawler"));
}

#[tokio::test]
async fn secret_and_state_survive_a_restart() {
    let dir = tmpdir("state");
    let up = dummy_upstream().await;
    // A 2 s pass, so expiry can be observed.
    let yaml = format!(
        "difficulty: 8\npass_ttl_s: 2\nstate_dir: {}",
        dir.join("st").display()
    );
    let px = start_with(up, &yaml, None).await;
    // Let the first process run a while: with uptime-based expiry (the old bug), its pass
    // would then stay valid in a freshly started process long after the 2 s.
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let page = raw(px.addr, &get(BROWSER)).await;
    let start = page.find("data-t=\"").unwrap() + 8;
    let token = page[start..].split('"').next().unwrap().to_string();
    let form = format!("token={token}&nonce={}", solve(&token).unwrap());
    let ok = raw(
        px.addr,
        &format!(
            "POST /__clodfa/verify HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        ),
    )
    .await;
    let issued = Instant::now();
    let cookie = ok
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("pass cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();

    px.stop.send(()).unwrap();
    px.done.await.unwrap(); // drains, then saves

    let secret = dir.join("st").join("secret");
    let state = dir.join("st").join("shield.state");
    assert!(state.exists(), "state saved on shutdown");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secret).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // A new process with the same folder: same secret and wall-clock expiry, so the pass is
    // still accepted within its lifetime...
    let px2 = start_with(up, &yaml, None).await;
    let with_pass = get(&format!("{BROWSER}Cookie: {cookie}\r\n"));
    let r = raw(px2.addr, &with_pass).await;
    assert!(
        issued.elapsed() < Duration::from_secs(2),
        "test ran too slowly"
    );
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(reason(&r), Some("valid pass"));

    // ...and refused once it has expired by the wall clock, although this process has been
    // up for less time than the first one had been when it issued the pass.
    let wait = Duration::from_millis(4200).saturating_sub(issued.elapsed());
    tokio::time::sleep(wait).await;
    let r = raw(px2.addr, &with_pass).await;
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("data-t="),
        "expired pass gets a challenge: {r}"
    );
}

#[tokio::test]
async fn per_address_connection_cap_but_trusted_proxies_exempt() {
    let up = dummy_upstream().await;
    let px = start_with(up, "max_connections_per_client: 2", None).await;
    let _a = TcpStream::connect(px.addr).await.unwrap();
    let _b = TcpStream::connect(px.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = raw(px.addr, &get("")).await;
    assert_eq!(
        r, "",
        "third connection from the same address closed unread"
    );
    drop((_a, _b));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        raw(px.addr, &get("")).await.contains("UPSTREAM"),
        "slots released"
    );

    let px = start_with(
        up,
        "max_connections_per_client: 2\ntrusted_proxies: [127.0.0.1]",
        None,
    )
    .await;
    let _a = TcpStream::connect(px.addr).await.unwrap();
    let _b = TcpStream::connect(px.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(raw(px.addr, &get("")).await.contains("UPSTREAM"));
}

#[tokio::test]
async fn header_drip_below_the_minimum_rate_is_cut() {
    let up = dummy_upstream().await;
    // hyper's own ceiling is 30 s; the min-rate budget must act long before.
    let px = start_with(up, "header_read_timeout_s: 1\nheader_max_s: 30", None).await;
    let mut s = TcpStream::connect(px.addr).await.unwrap();
    let started = Instant::now();
    let req = get("X-Pad: aaaaaaaaaaaaaaaaaaaa\r\n");
    let mut closed = false;
    for b in req.as_bytes() {
        if s.write_all(&[*b]).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        if started.elapsed() > Duration::from_secs(4) {
            break;
        }
    }
    let mut buf = Vec::new();
    if !closed {
        let _ = tokio::time::timeout(Duration::from_secs(1), s.read_to_end(&mut buf)).await;
    }
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "cut by the budget, not by the 30 s ceiling"
    );
    assert!(!String::from_utf8_lossy(&buf).contains("UPSTREAM"));
}

#[tokio::test]
async fn stalled_upload_is_cut() {
    let up = dummy_upstream().await;
    let px = start_with(up, "body_read_timeout_s: 1", None).await;
    let mut s = TcpStream::connect(px.addr).await.unwrap();
    let started = Instant::now();
    s.write_all(b"POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(8), s.read_to_end(&mut buf)).await;
    let out = String::from_utf8_lossy(&buf);
    assert!(started.elapsed() < Duration::from_secs(5), "{out}");
    assert!(
        !out.starts_with("HTTP/1.1 200") || out.contains("BODY ERROR"),
        "{out}"
    );
}

// ------------------------------------------------------------ pass revocation, conn id

async fn start_proxy(
    upstream: SocketAddr,
    yaml: &str,
    tweak: impl FnOnce(&mut clodfa_proxy::config::Settings),
) -> (SocketAddr, Arc<clodfa_proxy::Proxy>) {
    let mut f = FileConfig::from_yaml(yaml).unwrap();
    f.listen = "127.0.0.1:0".into();
    f.upstream = format!("http://{upstream}");
    let mut s = f.validate().unwrap();
    tweak(&mut s);
    let server = Server::bind_with_resolver(s, None).await.unwrap();
    let addr = server.local_addr().unwrap();
    let p = server.proxy();
    tokio::spawn(server.run(std::future::pending()));
    (addr, p)
}

/// Solve a challenge as `extra` and return the `clodfa_pass=…` pair.
async fn earn_pass(addr: SocketAddr, extra: &str) -> String {
    let page = raw(addr, &get(&format!("{BROWSER}{extra}"))).await;
    let start = page.find("data-t=\"").expect("challenge") + 8;
    let token = page[start..].split('"').next().unwrap().to_string();
    let form = format!("token={token}&nonce={}", solve(&token).unwrap());
    let ok = raw(
        addr,
        &format!(
            "POST /__clodfa/verify HTTP/1.1\r\nHost: h\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        ),
    )
    .await;
    ok.lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("pass cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

const CLEARED: &str = "Set-Cookie: clodfa_pass=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";

#[tokio::test]
async fn forged_cookie_is_cleared_and_challenged() {
    let up = dummy_upstream().await;
    let (px, _) = start_proxy(up, "difficulty: 8", |_| {}).await;
    let r = raw(
        px,
        &get(&format!(
            "{BROWSER}Cookie: clodfa_pass=1999999999.0011223344556677.00112233445566778899aabbccddeeff\r\n"
        )),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("data-t="),
        "{r}"
    );
    assert!(r.lines().any(|l| l == CLEARED), "{r}");
    // No cookie, nothing to clear.
    let r = raw(px, &get(BROWSER)).await;
    assert!(!r.contains("Max-Age=0"), "{r}");
}

#[tokio::test]
async fn revoked_pass_is_cleared_and_re_challenged() {
    let up = dummy_upstream().await;
    let (px, proxy) = start_proxy(up, "difficulty: 8\nrate: 1\nburst: 2", |s| {
        s.shield.strike_cooldown_ms = 0;
        s.shield.strikes_before_ban = 2;
    })
    .await;
    let pass = earn_pass(px, "").await;
    let with_pass = get(&format!("{BROWSER}Cookie: {pass}\r\n"));
    // Flood with the pass until the shield revokes it.
    let mut revoked = None;
    for _ in 0..50 {
        let r = raw(px, &with_pass).await;
        if r.contains(CLEARED) {
            revoked = Some(r);
            break;
        }
    }
    let r = revoked.expect("pass revoked within 50 requests");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(
        proxy.stats_text().contains("passes_revoked: 1"),
        "{}",
        proxy.stats_text()
    );
    // Later, the dead pass gets a challenge plus the clearing cookie, never the origin.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let r = raw(px, &with_pass).await;
    assert!(!r.contains("UPSTREAM"), "{r}");
    assert!(r.contains(CLEARED), "{r}");
}

/// Two requests on one keep-alive connection; returns both responses.
async fn two_on_one_connection(addr: SocketAddr, a: &str, b: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut out = Vec::new();
    for req in [a, b] {
        s.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed early");
            got.extend_from_slice(&buf[..n]);
            if let Some(h) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&got[..h]).to_ascii_lowercase();
                let cl: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if got.len() >= h + 4 + cl {
                    break;
                }
            }
        }
        out.push(String::from_utf8_lossy(&got).into_owned());
    }
    (out.remove(0), out.remove(0))
}

#[tokio::test]
async fn two_passes_on_one_connection_count_as_minting() {
    let up = dummy_upstream().await;
    let (px, proxy) = start_proxy(up, "difficulty: 8", |_| {}).await;
    let (p1, p2) = (earn_pass(px, "").await, earn_pass(px, "").await);
    assert_ne!(p1, p2);
    let keep = |p: &str| format!("GET / HTTP/1.1\r\nHost: h\r\n{BROWSER}Cookie: {p}\r\n\r\n");
    let minting = |p: &clodfa_proxy::Proxy| {
        let t = p.stats_text();
        let at = t.find("minting_suspected: ").unwrap() + "minting_suspected: ".len();
        t[at..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };

    // Two people behind one address: one pass per connection, no suspicion.
    raw(px, &get(&format!("{BROWSER}Cookie: {p1}\r\n"))).await;
    raw(px, &get(&format!("{BROWSER}Cookie: {p2}\r\n"))).await;
    assert_eq!(minting(&proxy), 0);
    // The same pass twice on one connection: fine.
    let (a, b) = two_on_one_connection(px, &keep(&p1), &keep(&p1)).await;
    assert!(a.contains("UPSTREAM") && b.contains("UPSTREAM"));
    assert_eq!(minting(&proxy), 0);
    // Two different passes on one connection: minting.
    let (a, b) = two_on_one_connection(px, &keep(&p1), &keep(&p2)).await;
    assert!(a.contains("UPSTREAM"), "{a}");
    assert!(b.starts_with("HTTP/1.1"), "{b}");
    assert_eq!(minting(&proxy), 1, "{}", proxy.stats_text());
}
