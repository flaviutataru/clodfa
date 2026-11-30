//! What the proxy reads from an incoming request before asking the shield: the real client
//! address, whether it looks like a browser, the pass cookie, and the challenge answer.
//! Also the header hygiene applied to anything forwarded upstream.

use crate::config::{canonical, Settings};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONNECTION, COOKIE, USER_AGENT};
use hyper::Method;
use std::net::{IpAddr, SocketAddr};

pub const PASS_COOKIE: &str = "clodfa_pass";
/// Headers starting with this prefix are Clodfa's own; inbound copies are always removed.
pub const INTERNAL_PREFIX: &str = "x-clodfa-";

const XFF: &str = "x-forwarded-for";
const XFP: &str = "x-forwarded-proto";

/// Hop-by-hop headers (RFC 9110 §7.6.1): never forwarded in either direction.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn parse_forwarded_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip())) // "1.2.3.4:5" or "[::1]:5"
        .map(canonical)
}

/// The client address the shield should judge.
///
/// `X-Forwarded-For` is honoured only when the socket peer is a trusted proxy. The list is then
/// walked from the right (the entry added by the closest proxy), skipping trusted proxies; the
/// first untrusted address is the client. Entries further left were written by the client and
/// are never believed. `None` means a trusted proxy sent an unreadable entry: the shield then
/// blocks the request as having an invalid address.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, cfg: &Settings) -> Option<IpAddr> {
    let peer = canonical(peer);
    if !cfg.is_trusted_proxy(peer) {
        return Some(peer);
    }
    let mut entries: Vec<&str> = Vec::new();
    for v in headers.get_all(XFF) {
        let v = v.to_str().ok()?;
        entries.extend(v.split(',').map(str::trim).filter(|e| !e.is_empty()));
    }
    let mut current = peer;
    for e in entries.iter().rev() {
        if !cfg.is_trusted_proxy(current) {
            return Some(current);
        }
        current = parse_forwarded_ip(e)?;
    }
    Some(current)
}

/// The connection to the visitor is TLS: either forced in the config (TLS terminated in front)
/// or stated by a trusted proxy.
pub fn is_tls(peer: IpAddr, headers: &HeaderMap, cfg: &Settings) -> bool {
    cfg.secure_cookie
        || (cfg.is_trusted_proxy(peer)
            && headers
                .get(XFP)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("https")))
}

/// A page load from a browser: GET/HEAD, asks for HTML, has a User-Agent.
///
/// Only page loads are challenged: a challenge on a POST would lose the form body. A client
/// can lie either way; lying "browser" only earns it a challenge, lying "not a browser" keeps it
/// on the scrubbed, rate-limited path that never earns trust.
pub fn is_browser(method: &Method, headers: &HeaderMap) -> bool {
    (method == Method::GET || method == Method::HEAD)
        && headers
            .get(USER_AGENT)
            .is_some_and(|v| !v.as_bytes().trim_ascii().is_empty())
        && headers
            .get_all(ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// Value of the pass cookie, or "" when absent.
pub fn pass_cookie(headers: &HeaderMap) -> String {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, _)| *name == PASS_COOKIE)
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

/// `token` and `nonce` from an `application/x-www-form-urlencoded` body. Both are plain ASCII
/// (hex, digits and dots), so no percent-decoding: anything encoded simply fails verification.
pub fn verify_form(body: &[u8]) -> (String, String) {
    let text = std::str::from_utf8(body).unwrap_or("");
    let (mut token, mut nonce) = (String::new(), String::new());
    for pair in text.split('&') {
        match pair.split_once('=') {
            Some(("token", v)) => token = v.to_string(),
            Some(("nonce", v)) => nonce = v.to_string(),
            _ => {}
        }
    }
    (token, nonce)
}

/// Remove hop-by-hop headers, including any named in `Connection`.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    for n in named {
        headers.remove(n);
    }
    for h in HOP_BY_HOP {
        headers.remove(h);
    }
}

/// Prepare a request's headers for the upstream:
/// - `Content-Length` dropped when `Transfer-Encoding` was present (no smuggling);
/// - hop-by-hop headers and inbound `X-Clodfa-*` headers removed (only Clodfa sets those);
/// - `X-Forwarded-For` rebuilt: the inbound chain is kept only from a trusted proxy, then the
///   peer is appended; `X-Forwarded-Proto` set; `X-Real-IP` and `Forwarded` dropped;
/// - the pass cookie removed (it is Clodfa's, the application has no use for it);
/// - `X-Clodfa-Action` set to the shield's decision.
pub fn upstream_headers(
    headers: &mut HeaderMap,
    peer: IpAddr,
    tls: bool,
    action: &'static str,
    cfg: &Settings,
) {
    // Request smuggling guard: when the client sent Transfer-Encoding, the body was decoded by
    // that framing, so any Content-Length it also sent is meaningless; never pass it on (the
    // upstream request is re-framed by the client library).
    if headers.contains_key(hyper::header::TRANSFER_ENCODING) {
        headers.remove(hyper::header::CONTENT_LENGTH);
    }
    strip_hop_by_hop(headers);
    let internal: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().starts_with(INTERNAL_PREFIX))
        .cloned()
        .collect();
    for k in internal {
        headers.remove(k);
    }

    let peer = canonical(peer);
    let prior: Vec<String> = if cfg.is_trusted_proxy(peer) {
        headers
            .get_all(XFF)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    // Only X-Forwarded-For/-Proto are rebuilt; other forwarding headers are dropped so the
    // application never reads a value the client wrote.
    for h in [XFF, XFP, "x-real-ip", "forwarded"] {
        headers.remove(h);
    }
    let mut chain = prior.join(", ");
    if !chain.is_empty() {
        chain.push_str(", ");
    }
    chain.push_str(&peer.to_string());
    if let Ok(v) = HeaderValue::from_str(&chain) {
        headers.insert(XFF, v);
    }
    headers.insert(
        XFP,
        HeaderValue::from_static(if tls { "https" } else { "http" }),
    );

    let cookies: Vec<String> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .filter(|c| c.split_once('=').map_or(*c, |(n, _)| n).trim() != PASS_COOKIE)
        .map(str::to_string)
        .collect();
    headers.remove(COOKIE);
    if !cookies.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&cookies.join("; ")) {
            headers.insert(COOKIE, v);
        }
    }
    headers.insert("x-clodfa-action", HeaderValue::from_static(action));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileConfig;

    fn settings(trusted: &[&str]) -> Settings {
        FileConfig {
            upstream: "http://127.0.0.1:1".into(),
            trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
        .validate()
        .unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn xff_ignored_from_untrusted_peer() {
        let cfg = settings(&[]);
        let h = hdrs(&[(XFF, "203.0.113.9")]);
        assert_eq!(
            client_ip(ip("198.51.100.1"), &h, &cfg),
            Some(ip("198.51.100.1"))
        );
    }

    #[test]
    fn xff_walked_from_the_right_past_trusted_proxies() {
        let cfg = settings(&["10.0.0.0/8"]);
        // client forged "1.1.1.1"; real client 203.0.113.9; then two trusted hops
        let h = hdrs(&[(XFF, "1.1.1.1, 203.0.113.9"), (XFF, "10.0.0.5")]);
        assert_eq!(client_ip(ip("10.0.0.1"), &h, &cfg), Some(ip("203.0.113.9")));
        // no header: the proxy itself
        assert_eq!(
            client_ip(ip("10.0.0.1"), &HeaderMap::new(), &cfg),
            Some(ip("10.0.0.1"))
        );
        // ports and brackets tolerated, mapped IPv4 normalised
        let h = hdrs(&[(XFF, "[2001:db8::1]:443")]);
        assert_eq!(client_ip(ip("10.0.0.1"), &h, &cfg), Some(ip("2001:db8::1")));
        let h = hdrs(&[(XFF, "::ffff:203.0.113.9")]);
        assert_eq!(
            client_ip(ip("::ffff:10.0.0.1"), &h, &cfg),
            Some(ip("203.0.113.9"))
        );
        // garbage written by a trusted proxy: invalid -> the shield blocks
        let h = hdrs(&[(XFF, "unknown")]);
        assert_eq!(client_ip(ip("10.0.0.1"), &h, &cfg), None);
        // garbage left of the real client is never read
        let h = hdrs(&[(XFF, "garbage, 203.0.113.9")]);
        assert_eq!(client_ip(ip("10.0.0.1"), &h, &cfg), Some(ip("203.0.113.9")));
    }

    #[test]
    fn browser_detection() {
        let b = hdrs(&[
            (ACCEPT.as_str(), "text/html,*/*"),
            (USER_AGENT.as_str(), "Mozilla/5.0"),
        ]);
        assert!(is_browser(&Method::GET, &b));
        assert!(is_browser(&Method::HEAD, &b));
        assert!(
            !is_browser(&Method::POST, &b),
            "never challenge a form post"
        );
        assert!(!is_browser(
            &Method::GET,
            &hdrs(&[(ACCEPT.as_str(), "text/html")])
        ));
        assert!(!is_browser(
            &Method::GET,
            &hdrs(&[(USER_AGENT.as_str(), "curl/8")])
        ));
        assert!(!is_browser(
            &Method::GET,
            &hdrs(&[
                (ACCEPT.as_str(), "application/json"),
                (USER_AGENT.as_str(), "x")
            ])
        ));
    }

    #[test]
    fn cookies_and_form() {
        let h = hdrs(&[(COOKIE.as_str(), "a=1; clodfa_pass=123.ab.cd ; b=2")]);
        assert_eq!(pass_cookie(&h), "123.ab.cd");
        assert_eq!(pass_cookie(&HeaderMap::new()), "");
        assert_eq!(
            verify_form(b"token=1.8.ab.cd&nonce=42&x=y"),
            ("1.8.ab.cd".to_string(), "42".to_string())
        );
        assert_eq!(verify_form(&[0xff, 0xfe]), (String::new(), String::new()));
    }

    #[test]
    fn upstream_header_hygiene() {
        let cfg = settings(&[]);
        let mut h = hdrs(&[
            (XFF, "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-clodfa-action", "direct"),
            ("x-clodfa-anything", "1"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("upgrade", "websocket"),
            (COOKIE.as_str(), "clodfa_pass=1.a.b; session=s"),
            ("host", "example.com"),
        ]);
        upstream_headers(&mut h, ip("198.51.100.1"), false, "scrub", &cfg);
        assert_eq!(h[XFF], "198.51.100.1");
        assert_eq!(h[XFP], "http");
        assert_eq!(h["x-clodfa-action"], "scrub");
        assert_eq!(h[COOKIE], "session=s");
        assert_eq!(h["host"], "example.com");
        for gone in [
            "x-real-ip",
            "x-clodfa-anything",
            "connection",
            "x-secret",
            "upgrade",
        ] {
            assert!(!h.contains_key(gone), "{gone}");
        }

        let cfg = settings(&["10.0.0.0/8"]);
        let mut h = hdrs(&[(XFF, "203.0.113.9"), (COOKIE.as_str(), "clodfa_pass=x")]);
        upstream_headers(&mut h, ip("10.0.0.1"), true, "direct", &cfg);
        assert_eq!(h[XFF], "203.0.113.9, 10.0.0.1");
        assert_eq!(h[XFP], "https");
        assert!(!h.contains_key(COOKIE));
    }
}
