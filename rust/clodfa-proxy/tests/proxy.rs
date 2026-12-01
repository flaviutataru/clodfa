//! End-to-end tests: a real proxy in front of an in-process dummy upstream, driven over raw TCP
//! so the exact bytes on the wire are checked.

use clodfa_proxy::config::FileConfig;
use clodfa_proxy::Server;
use clodfa_shield::challenge::solve;
use clodfa_shield::tiny_503;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upstream that echoes what it received: request line, then every header.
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

async fn start(upstream: SocketAddr, yaml: &str) -> SocketAddr {
    let mut f = FileConfig::from_yaml(yaml).unwrap();
    f.listen = "127.0.0.1:0".into();
    f.upstream = format!("http://{upstream}");
    let server = Server::bind_with_resolver(f.validate().unwrap(), None)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.run(std::future::pending()));
    addr
}

/// Send raw bytes, read until the server closes (requests say `Connection: close`).
async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .expect("server answered or closed in time");
    String::from_utf8_lossy(&buf).into_owned()
}

struct Resp {
    status: u16,
    head: String,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

fn parse(r: &str) -> Resp {
    let (head, body) = r.split_once("\r\n\r\n").unwrap_or((r, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Resp {
        status,
        head: head.to_string(),
        body: body.to_string(),
    }
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n{extra}Connection: close\r\n\r\n")
}

const BROWSER: &str = "Accept: text/html,application/xhtml+xml\r\nUser-Agent: Mozilla/5.0 test\r\n";

fn token_from_page(body: &str) -> String {
    let start = body.find("data-t=\"").expect("challenge page") + 8;
    body[start..].split('"').next().unwrap().to_string()
}

async fn verify(addr: SocketAddr, token: &str, nonce: &str, extra: &str) -> Resp {
    let form = format!("token={token}&nonce={nonce}");
    let req = format!(
        "POST /__clodfa/verify HTTP/1.1\r\nHost: example.test\r\n{extra}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    parse(&raw(addr, &req).await)
}

#[tokio::test]
async fn browser_is_challenged_solves_gets_cookie_and_is_proxied() {
    let up = dummy_upstream().await;
    let px = start(up, "difficulty: 8").await;

    let r = parse(&raw(px, &get("/page?x=1", BROWSER)).await);
    assert_eq!(r.status, 503, "{}", r.head);
    assert_eq!(r.header("Cache-Control").as_deref(), Some("no-store"));
    assert!(r
        .header("Content-Security-Policy")
        .unwrap()
        .contains("script-src 'sha256-"));
    assert!(
        !r.body.contains("UPSTREAM"),
        "challenge served by the proxy"
    );
    let token = token_from_page(&r.body);

    // A wrong answer is refused and sets nothing.
    let bad = verify(px, &token, "not-a-solution", "").await;
    assert_eq!(bad.status, 403);
    assert!(bad.header("Set-Cookie").is_none());

    let token = token_from_page(&parse(&raw(px, &get("/", BROWSER)).await).body);
    let nonce = solve(&token).unwrap();
    let ok = verify(px, &token, &nonce, "").await;
    assert_eq!(ok.status, 204, "{}", ok.head);
    let cookie = ok.header("Set-Cookie").expect("pass cookie");
    assert!(cookie.starts_with("clodfa_pass="), "{cookie}");
    for attr in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=86400"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    assert!(!cookie.contains("Secure"), "plain HTTP: no Secure flag");

    // Replaying the same solution is refused.
    assert_eq!(verify(px, &token, &nonce, "").await.status, 403);

    let pass = cookie.split(';').next().unwrap();
    let r = parse(
        &raw(
            px,
            &get(
                "/page?x=1",
                &format!("{BROWSER}Cookie: theme=dark; {pass}\r\n"),
            ),
        )
        .await,
    );
    assert_eq!(r.status, 200, "{}", r.head);
    assert!(r.body.starts_with("UPSTREAM GET /page?x=1\n"), "{}", r.body);
    assert!(
        r.body.contains("cookie: theme=dark\n"),
        "app cookies kept: {}",
        r.body
    );
    assert!(!r.body.contains("clodfa_pass"), "pass cookie not forwarded");
    assert!(r.body.contains("x-clodfa-action: scrub\n"));
    assert!(r.body.contains("host: example.test\n"), "Host preserved");
}

#[tokio::test]
async fn non_browser_is_scrubbed_and_proxied() {
    let up = dummy_upstream().await;
    let px = start(up, "").await;
    let extra = "User-Agent: curl/8\r\nX-Clodfa-Action: direct\r\nX-Clodfa-Evil: 1\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: https\r\n";
    let r = parse(&raw(px, &get("/api", extra)).await);
    assert_eq!(r.status, 200, "{}", r.head);
    assert!(r.body.starts_with("UPSTREAM GET /api\n"));
    assert!(r.body.contains("x-clodfa-action: scrub\n"), "{}", r.body);
    assert!(!r.body.contains("x-clodfa-evil"));
    assert!(
        !r.body.contains("6.6.6.6"),
        "forged forwarding headers dropped"
    );
    assert!(r.body.contains("x-forwarded-for: 127.0.0.1\n"));
    assert!(r.body.contains("x-forwarded-proto: http\n"));

    // A POST with a body is forwarded too (never challenged: it would lose the form).
    let req = "POST /form HTTP/1.1\r\nHost: h\r\nAccept: text/html\r\nUser-Agent: Mozilla\r\nContent-Length: 3\r\nConnection: close\r\n\r\na=1";
    let r = parse(&raw(px, req).await);
    assert_eq!(r.status, 200);
    assert!(r.body.contains("content-length: 3\n"), "{}", r.body);
}

#[tokio::test]
async fn chunked_with_conflicting_length_is_reframed() {
    let up = dummy_upstream().await;
    let px = start(up, "").await;
    // Classic smuggling shape: Transfer-Encoding and a lying Content-Length.
    let req = "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let r = parse(&raw(px, req).await);
    if r.status == 200 {
        assert!(!r.body.contains("content-length: 4"), "{}", r.body);
    } else {
        assert_eq!(r.status, 400, "rejected outright is also fine: {}", r.head);
    }
}

#[tokio::test]
async fn flood_gets_the_exact_tiny_503() {
    let up = dummy_upstream().await;
    let px = start(up, "rate: 1\nburst: 3").await;
    let mut seen = Vec::new();
    for _ in 0..6 {
        seen.push(raw(px, &get("/", "User-Agent: flood\r\n")).await);
    }
    assert!(seen[0].contains("UPSTREAM"));
    assert_eq!(seen.last().unwrap(), &tiny_503(), "byte-for-byte tiny 503");
}

#[tokio::test]
async fn forwarded_for_is_ignored_from_untrusted_peers() {
    let up = dummy_upstream().await;
    let px = start(up, "rate: 1\nburst: 3").await;
    // Rotating a forged X-Forwarded-For does not escape the limit: the key is the socket peer.
    let mut last = String::new();
    for i in 0..6 {
        last = raw(
            px,
            &get("/", &format!("X-Forwarded-For: 203.0.113.{i}\r\n")),
        )
        .await;
    }
    assert_eq!(last, tiny_503());
}

#[tokio::test]
async fn forwarded_for_is_honoured_from_trusted_proxies() {
    let up = dummy_upstream().await;
    let px = start(
        up,
        "rate: 1\nburst: 3\ndifficulty: 8\ntrusted_proxies: [127.0.0.1]",
    )
    .await;
    let a = "X-Forwarded-For: 1.1.1.1, 203.0.113.7\r\n"; // 1.1.1.1 is client-written, ignored
    let mut last = String::new();
    for _ in 0..6 {
        last = raw(px, &get("/", a)).await;
    }
    assert_eq!(last, tiny_503(), "203.0.113.7 is rate limited");

    // Another client behind the same proxy is unaffected.
    let r = parse(&raw(px, &get("/", "X-Forwarded-For: 203.0.113.8\r\n")).await);
    assert_eq!(r.status, 200);
    assert!(
        r.body.contains("x-forwarded-for: 203.0.113.8, 127.0.0.1\n"),
        "{}",
        r.body
    );

    // TLS stated by the trusted proxy: the pass cookie gets Secure.
    let tls = format!("{BROWSER}X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n");
    let token = token_from_page(&parse(&raw(px, &get("/", &tls)).await).body);
    let ok = verify(px, &token, &solve(&token).unwrap(), &tls).await;
    assert_eq!(ok.status, 204, "{}", ok.head);
    assert!(ok.header("Set-Cookie").unwrap().ends_with("; Secure"));
}

#[tokio::test]
async fn drop_mode_closes_without_answer() {
    let up = dummy_upstream().await;
    let px = start(up, "rate: 1\nburst: 1\nblock_mode: drop").await;
    assert!(raw(px, &get("/", "")).await.contains("UPSTREAM"));
    assert_eq!(
        raw(px, &get("/", "")).await,
        "",
        "connection closed, nothing sent"
    );
}

#[tokio::test]
async fn verify_endpoint_limits() {
    let up = dummy_upstream().await;
    let px = start(up, "max_verify_body_bytes: 200").await;
    let r = parse(&raw(px, &get("/__clodfa/verify", "")).await);
    assert_eq!(r.status, 405);
    let big = "x".repeat(500);
    let r = parse(
        &raw(
            px,
            &format!(
                "POST /__clodfa/verify HTTP/1.1\r\nHost: h\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{big}"
            ),
        )
        .await,
    );
    assert_eq!(r.status, 413);
    // Chunked body without a length, over the limit.
    let chunk = format!("{:x}\r\n{big}\r\n0\r\n\r\n", big.len());
    let r = parse(
        &raw(
            px,
            &format!(
                "POST /__clodfa/verify HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk}"
            ),
        )
        .await,
    );
    assert_eq!(r.status, 413);
}

#[tokio::test]
async fn connection_hygiene() {
    let up = dummy_upstream().await;
    let px = start(up, "header_read_timeout_s: 1\nmax_header_bytes: 2048").await;

    // Slowloris: headers never finish -> closed after the timeout, upstream never called.
    let started = std::time::Instant::now();
    let r = raw(px, "GET / HTTP/1.1\r\nHost: h\r\nX-Slow: 1\r\n").await;
    assert!(!r.contains("UPSTREAM"));
    assert!(started.elapsed() < Duration::from_secs(5));

    // Oversized header block refused.
    let huge = format!("X-Big: {}\r\n", "a".repeat(4096));
    let r = parse(&raw(px, &get("/", &huge)).await);
    assert_eq!(r.status, 431, "{}", r.head);
}

#[tokio::test]
async fn upstream_down_gives_a_plain_502() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap() // listener dropped: nothing listens here any more
    };
    let px = start(dead, "").await;
    let r = parse(&raw(px, &get("/", "")).await);
    assert_eq!(r.status, 502);
    assert!(r.body.contains("not answering"));
}
