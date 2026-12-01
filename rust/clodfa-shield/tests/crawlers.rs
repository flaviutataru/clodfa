//! Crawler handling at the top of `Shield::decide` (VERDICT item 3).

use clodfa_shield::clock::FakeClock;
use clodfa_shield::crawler::{
    conclude, CrawlerConfig, CrawlerProfile, CrawlerVerifier, DnsError, Status, Verification,
};
use clodfa_shield::{
    Action, ClientKey, CrawlerStatus, HierarchyConfig, LevelLimit, NewClientBudget, Request,
    Shield, ShieldConfig,
};
use std::net::IpAddr;

fn shield(h: HierarchyConfig) -> Shield<FakeClock> {
    let cfg = ShieldConfig {
        rate_per_s: 1.0,
        burst: 2.0,
        strikes_before_ban: 2,
        strike_cooldown_ms: 0,
        difficulty: 8,
        hierarchy: h,
        ..Default::default()
    };
    let clock = FakeClock::default();
    clock.t.set(1_000_000_000);
    Shield::new(cfg, clock)
}

fn req(addr: &str, crawler: CrawlerStatus) -> Request<'_> {
    Request {
        addr,
        is_browser: true, // crawlers ask for HTML like browsers do
        crawler,
        ..Default::default()
    }
}

#[test]
fn verified_crawler_is_never_challenged_never_trusted_never_banned() {
    let mut s = shield(HierarchyConfig::default());
    let g = "66.249.66.1";
    let d = s.decide(&req(g, CrawlerStatus::Verified));
    assert_eq!((d.action, d.reason), (Action::Scrub, "verified crawler"));
    assert!(d.challenge_token.is_none() && d.pass_token.is_none());
    assert!(
        !s.trust.contains(ClientKey::parse(g).unwrap()),
        "no trust record"
    );

    // Own bucket: 4x burst (8), then slowed with the tiny 503, never struck or banned.
    let mut blocked = 0;
    for _ in 0..20 {
        let d = s.decide(&req(g, CrawlerStatus::Verified));
        if d.action == Action::Tiny503 {
            assert_eq!(d.reason, "verified crawler rate limited");
            blocked += 1;
        }
    }
    assert!(blocked > 0);
    for _ in 0..5 {
        s.clock().advance_s(5);
        for _ in 0..30 {
            s.decide(&req(g, CrawlerStatus::Verified));
        }
    }
    s.clock().advance_s(10);
    assert_eq!(
        s.decide(&req(g, CrawlerStatus::Verified)).action,
        Action::Scrub,
        "still not banned"
    );
    assert!(!s.trust.contains(ClientKey::parse(g).unwrap()));
}

#[test]
fn verified_crawler_skips_group_limits() {
    let h = HierarchyConfig {
        v4: vec![LevelLimit {
            prefix: 24,
            rate_per_s: 0.001,
            burst: 1.0,
        }],
        new_clients: None,
        ..Default::default()
    };
    let mut s = shield(h);
    // A neighbour uses the whole /24 budget.
    s.decide(&Request {
        addr: "66.249.66.9",
        ..Default::default()
    });
    for i in 1..=5 {
        let a = format!("66.249.66.{i}");
        assert_eq!(
            s.decide(&req(&a, CrawlerStatus::Verified)).action,
            Action::Scrub
        );
    }
    let d = s.decide(&Request {
        addr: "66.249.66.20",
        ..Default::default()
    });
    assert_eq!(d.reason, "group rate limited", "others still are");
}

#[test]
fn pending_claim_is_not_challenged_struck_or_banned_but_is_limited() {
    let mut s = shield(HierarchyConfig {
        new_clients: None,
        ..Default::default()
    });
    let a = "198.51.100.7";
    let d = s.decide(&req(a, CrawlerStatus::Pending));
    assert_eq!(
        (d.action, d.reason),
        (Action::Scrub, "crawler claim pending")
    );
    // Flooding while pending is slowed (normal per-client limit) but earns no ban.
    for _ in 0..5 {
        for _ in 0..20 {
            s.decide(&req(a, CrawlerStatus::Pending));
        }
        s.clock().advance_s(1);
    }
    s.clock().advance_s(5);
    let d = s.decide(&req(a, CrawlerStatus::Pending));
    assert_eq!(d.action, Action::Scrub, "{d:?}");
    // The same flood without a pending claim gets banned (strikes_before_ban = 2).
    let b = "198.51.100.8";
    let mut banned = false;
    for _ in 0..5 {
        for _ in 0..20 {
            banned |= s.decide(&req(b, CrawlerStatus::None)).reason
                == "rate limit exceeded repeatedly: banned";
        }
        s.clock().advance_s(1);
    }
    assert!(banned);
}

#[test]
fn pending_claims_draw_on_the_new_client_budget() {
    let mut s = shield(HierarchyConfig {
        new_clients: Some(NewClientBudget {
            rate_per_s: 0.001,
            burst: 2.0,
        }),
        ..Default::default()
    });
    let mut reasons = Vec::new();
    for i in 1..=4 {
        let a = format!("203.0.113.{i}");
        reasons.push(s.decide(&req(&a, CrawlerStatus::Pending)).reason);
    }
    assert_eq!(
        reasons,
        [
            "crawler claim pending",
            "crawler claim pending",
            "too many new clients",
            "too many new clients"
        ]
    );
}

#[test]
fn default_request_is_unchanged_normal_path() {
    let mut s = shield(HierarchyConfig::default());
    assert_eq!(Request::default().crawler, CrawlerStatus::None);
    let d = s.decide(&req("192.0.2.1", CrawlerStatus::None));
    assert_eq!(d.action, Action::Challenge);
}

#[test]
fn async_style_verification_matches_the_blocking_one() {
    let mut v = CrawlerVerifier::new(CrawlerConfig::default(), CrawlerProfile::defaults());
    let ip: IpAddr = "66.249.66.1".parse().unwrap();
    assert_eq!(
        v.classify(ip, "Mozilla/5.0 (compatible; Googlebot/2.1)", 0),
        Status::Pending(0)
    );
    let (queued, _) = v.next_pending().unwrap();
    assert_eq!(queued, ip);
    // Only official names on a dot boundary are worth a forward lookup.
    let cands = v.rdns_candidates(&[
        "crawl-66-249-66-1.GOOGLEBOT.com.".into(),
        "evilgooglebot.com".into(),
    ]);
    assert_eq!(cands, vec![("crawl-66-249-66-1.googlebot.com".into(), 0)]);
    assert_eq!(
        conclude(ip, &[(0, Ok(vec![ip]))]),
        Verification::Verified(0)
    );
    assert_eq!(
        conclude(ip, &[(0, Ok(vec!["1.2.3.4".parse().unwrap()]))]),
        Verification::Rejected
    );
    assert_eq!(
        conclude(ip, &[(0, Err(DnsError::Temporary))]),
        Verification::Temporary
    );
    assert_eq!(
        v.record(ip, Verification::Verified(0), 1),
        Status::Verified(0)
    );
    assert_eq!(v.classify(ip, "Googlebot", 2), Status::Verified(0));
    assert_eq!(
        v.classify(ip, "Googlebot", 2).crawler_status(),
        CrawlerStatus::Verified
    );
    let fake: IpAddr = "203.0.113.5".parse().unwrap();
    v.classify(fake, "Googlebot", 3);
    v.record(fake, Verification::Rejected, 4);
    let st = v.classify(fake, "Googlebot", 5);
    assert_eq!(st, Status::Impostor(0));
    assert_eq!(st.crawler_status(), CrawlerStatus::None);
}

#[test]
fn pending_claim_uses_the_unverified_non_browser_rate_class() {
    let cfg = ShieldConfig {
        rate_per_s: 10.0,
        burst: 40.0,
        non_browser_factor: 0.5,
        hierarchy: HierarchyConfig {
            new_clients: None,
            ..Default::default()
        },
        ..Default::default()
    };
    let clock = FakeClock::default();
    clock.t.set(1_000_000_000);
    let mut s = Shield::new(cfg, clock);
    let passed = (0..60)
        .filter(|_| {
            s.decide(&req("198.51.100.20", CrawlerStatus::Pending))
                .action
                == Action::Scrub
        })
        .count();
    assert_eq!(
        passed, 20,
        "half the burst, like any unverified non-browser"
    );
}
