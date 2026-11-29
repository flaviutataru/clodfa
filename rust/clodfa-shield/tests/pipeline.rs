//! End-to-end behaviour of the shield pipeline (mirrors tests/test_shield_pipeline.py).

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::{tiny_503, Action, Request, Shield, ShieldConfig};

fn shield() -> Shield<FakeClock> {
    let cfg = ShieldConfig {
        rate_per_s: 1.0,
        burst: 2.0,
        strikes_before_ban: 2,
        difficulty: 8,
        ..Default::default()
    };
    let clock = FakeClock::default();
    clock.t.set(1_000_000_000);
    Shield::new(cfg, clock)
}

fn browser(addr: &str) -> Request<'_> {
    Request {
        addr,
        is_browser: true,
        ..Default::default()
    }
}

fn bot(addr: &str) -> Request<'_> {
    Request {
        addr,
        is_browser: false,
        ..Default::default()
    }
}

#[test]
fn first_contact_challenged_then_scrubbed_with_pass() {
    let mut s = shield();
    let d = s.decide(&browser("192.0.2.1"));
    assert_eq!(d.action, Action::Challenge);
    let tok = d.challenge_token.unwrap();
    let nonce = solve(&tok).unwrap();
    let d2 = s.decide(&Request {
        challenge_token: &tok,
        nonce: &nonce,
        ..browser("192.0.2.1")
    });
    assert_eq!(d2.action, Action::Scrub);
    assert!(d2.pass_token.is_some());
}

#[test]
fn non_browser_never_trusted() {
    let mut s = shield();
    for _ in 0..5 {
        assert_eq!(s.decide(&bot("192.0.2.8")).action, Action::Scrub);
        advance(&mut s, 2);
    }
    assert!(s.trust.is_empty());
}

#[test]
fn invalid_address_and_garbage_tokens_do_not_crash() {
    let mut s = shield();
    for bad in ["", "1.2.3.4:80", "[::1]", "not-an-ip"] {
        assert_eq!(s.decide(&browser(bad)).action, Action::Tiny503);
    }
    for tok in ["99999.ab.é", "é", "....", "\n"] {
        let d = s.decide(&Request {
            challenge_token: tok,
            nonce: "1",
            pass_cookie: tok,
            ..browser("192.0.2.30")
        });
        assert_eq!(d.action, Action::Challenge);
        advance(&mut s, 2);
    }
}

#[test]
fn heavy_page_is_one_strike_flood_is_banned() {
    let mut s = shield();
    for _ in 0..60 {
        s.decide(&bot("192.0.2.12"));
    }
    assert_ne!(s.decide(&bot("192.0.2.12")).reason, "banned");

    let mut s = shield();
    for _ in 0..3 {
        for _ in 0..10 {
            s.decide(&bot("198.51.100.7"));
        }
        advance(&mut s, 11); // past the strike cooldown
    }
    assert_eq!(s.decide(&bot("198.51.100.7")).reason, "banned");
}

fn advance(s: &mut Shield<FakeClock>, secs: u64) {
    s.clock().advance_s(secs);
}

#[test]
fn trusted_after_days_of_real_visits_goes_direct() {
    let mut s = shield();
    for _ in 0..8 {
        let d = s.decide(&browser("192.0.2.40"));
        if d.action == Action::Challenge {
            let tok = d.challenge_token.unwrap();
            let n = solve(&tok).unwrap();
            let d2 = s.decide(&Request {
                challenge_token: &tok,
                nonce: &n,
                ..browser("192.0.2.40")
            });
            let pass = d2.pass_token.unwrap();
            for _ in 0..3 {
                advance(&mut s, 2);
                s.decide(&Request {
                    pass_cookie: &pass,
                    ..browser("192.0.2.40")
                });
            }
        }
        advance(&mut s, DAY / 1000);
    }
    assert_eq!(s.decide(&browser("192.0.2.40")).action, Action::Direct);
}

#[test]
fn tiny_page_is_valid_http() {
    let r = tiny_503();
    let (head, body) = r.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("503") && head.contains("Retry-After"));
    assert!(head.contains(&format!("Content-Length: {}", body.len())));
}
