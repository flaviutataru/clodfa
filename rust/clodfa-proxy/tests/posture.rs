//! S4-S7: solver served as a cached file, bytes-out metrics, log_only, the under-attack switch.

use clodfa_proxy::config::{FileConfig, Settings};
use clodfa_proxy::{page, Proxy, Server};
use clodfa_shield::NewClientBudget;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn dead_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

fn settings(yaml: &str, up: SocketAddr) -> Settings {
    let mut f = FileConfig::from_yaml(yaml).unwrap();
    f.listen = "127.0.0.1:0".into();
    f.upstream = format!("http://{up}");
    f.validate().unwrap()
}

async fn start(s: Settings) -> (SocketAddr, Arc<Proxy>) {
    let server = Server::bind_with_resolver(s, None).await.unwrap();
    let addr = server.local_addr().unwrap();
    let p = server.proxy();
    tokio::spawn(server.run(std::future::pending()));
    (addr, p)
}

async fn raw(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: h\r\n{extra}Connection: close\r\n\r\n")
}

const BROWSER: &str = "Accept: text/html\r\nUser-Agent: Mozilla/5.0 test\r\n";

fn browser_from(ip: &str) -> String {
    format!("{BROWSER}X-Forwarded-For: {ip}\r\n")
}

fn header<'a>(r: &'a str, name: &str) -> Option<&'a str> {
    r.split("\r\n\r\n").next()?.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

fn body(r: &str) -> &str {
    r.split_once("\r\n\r\n").map_or("", |x| x.1)
}

#[tokio::test]
async fn solver_is_a_cached_file_and_the_page_is_about_1kb() {
    let (px, proxy) = start(settings("difficulty: 8", dead_upstream().await)).await;
    let page = raw(px, &get("/", BROWSER)).await;
    assert!(page.starts_with("HTTP/1.1 503"));
    assert!(body(&page).contains(page::solver_path()));
    let wire = page.len();
    println!(
        "challenge response: {} bytes on the wire ({} body); solver.js {} bytes",
        wire,
        body(&page).len(),
        page::solver_js().len()
    );
    assert!(wire < 1200, "challenge response is {wire} bytes");
    // The sizing estimate matches what was sent, give or take a header hyper adds itself
    // (`Connection: close`, 19 bytes) and the token's length.
    let est = clodfa_proxy::challenge_wire_bytes();
    assert!(est.abs_diff(wire) <= 24, "estimate {est} vs sent {wire}");

    let js = raw(px, &get(page::solver_path(), "")).await;
    assert!(js.starts_with("HTTP/1.1 200"), "{js}");
    assert_eq!(body(&js), page::solver_js());
    assert_eq!(
        header(&js, "Cache-Control"),
        Some("public, max-age=31536000, immutable")
    );
    assert!(header(&js, "Content-Type")
        .unwrap()
        .starts_with("application/javascript"));
    let etag = header(&js, "ETag").unwrap().to_string();
    let again = raw(
        px,
        &get(page::solver_path(), &format!("If-None-Match: {etag}\r\n")),
    )
    .await;
    assert!(again.starts_with("HTTP/1.1 304"), "{again}");
    assert_eq!(body(&again), "");
    let plain = raw(px, &get(page::SOLVER_PLAIN_PATH, "")).await;
    assert_eq!(
        header(&plain, "Cache-Control"),
        Some("public, max-age=86400")
    );

    let stats = proxy.stats_text();
    let line = |k: &str| -> u64 {
        stats
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap()
            .parse()
            .unwrap()
    };
    assert_eq!(line("responses_challenge"), 1);
    let counted = line("bytes_out_challenge") as usize;
    assert!(
        counted.abs_diff(wire) <= 24,
        "counted {counted} vs sent {wire}: {stats}"
    );
    assert_eq!(line("responses_solver"), 3);
    assert_eq!(
        line("decisions"),
        1,
        "the solver does not go through the shield"
    );
}

fn tiny_budget(mut s: Settings) -> Settings {
    s.shield.hierarchy.new_clients = Some(NewClientBudget {
        rate_per_s: 0.001,
        burst: 1.0,
    });
    s
}

#[tokio::test]
async fn under_attack_on_challenges_new_browsers_and_still_sheds_bots() {
    let up = dead_upstream().await;
    let yaml = "difficulty: 8\ntrusted_proxies: [127.0.0.1]\nchallenge_bandwidth_mbit: 10\nunder_attack: on";
    let (px, proxy) = start(tiny_budget(settings(yaml, up))).await;
    assert!(proxy.under_attack());
    for i in 1..=5 {
        let r = raw(px, &get("/", &browser_from(&format!("203.0.113.{i}")))).await;
        assert!(r.contains("data-t="), "new browser {i} challenged: {r}");
    }
    let bot = raw(
        px,
        &get("/", "User-Agent: bot\r\nX-Forwarded-For: 203.0.113.50\r\n"),
    )
    .await;
    assert_eq!(
        bot,
        clodfa_shield::tiny_503(),
        "non-browsers are still shed"
    );

    // Switching off restores Shed: new browsers beyond the budget get the 503 again.
    proxy.set_under_attack(false, "test");
    let r = raw(px, &get("/", &browser_from("203.0.113.60"))).await;
    assert_eq!(r, clodfa_shield::tiny_503());
    proxy.set_under_attack(true, "test");
    let r = raw(px, &get("/", &browser_from("203.0.113.61"))).await;
    assert!(r.contains("data-t="));
}

#[tokio::test]
async fn log_only_counts_but_does_not_shed() {
    let up = dead_upstream().await;
    let yaml = "difficulty: 8\ntrusted_proxies: [127.0.0.1]\nlog_only: true";
    let (px, proxy) = start(tiny_budget(settings(yaml, up))).await;
    for i in 1..=5 {
        let r = raw(px, &get("/", &browser_from(&format!("198.51.100.{i}")))).await;
        assert!(r.contains("data-t="), "{r}");
    }
    assert!(
        proxy.stats_text().contains("new_client_would_shed: 4"),
        "{}",
        proxy.stats_text()
    );

    // Without log_only the same traffic is shed.
    let (px, _) = start(tiny_budget(settings(
        "difficulty: 8\ntrusted_proxies: [127.0.0.1]",
        up,
    )))
    .await;
    raw(px, &get("/", &browser_from("198.51.100.1"))).await;
    let r = raw(px, &get("/", &browser_from("198.51.100.2"))).await;
    assert_eq!(r, clodfa_shield::tiny_503());
}
