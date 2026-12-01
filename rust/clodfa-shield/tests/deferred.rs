//! Minting challenge tokens outside the shield (`decide_deferred` + `Minter`) and the run-time
//! flood-mode setters.

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::FakeClock;
use clodfa_shield::{
    Action, ClientKey, FloodMode, HierarchyConfig, NewClientBudget, Request, Shield, ShieldConfig,
};

fn cfg() -> ShieldConfig {
    ShieldConfig {
        difficulty: 8,
        secret: Some([7u8; 32]),
        ..Default::default()
    }
}

fn shield(c: ShieldConfig) -> Shield<FakeClock> {
    let clock = FakeClock::default();
    clock.t.set(1_000_000_000);
    clock.set_wall_ms(1_800_000_000_000);
    Shield::new(c, clock)
}

fn browser(addr: &str) -> Request<'_> {
    Request {
        addr,
        is_browser: true,
        ..Default::default()
    }
}

#[test]
fn deferred_decisions_match_and_minted_tokens_verify() {
    let (mut a, mut b) = (shield(cfg()), shield(cfg()));
    let addrs: Vec<String> = (1..=30).map(|i| format!("192.0.2.{}", i % 7)).collect();
    for x in &addrs {
        let (da, db) = (a.decide(&browser(x)), b.decide_deferred(&browser(x)));
        assert_eq!((da.action, da.reason), (db.action, db.reason));
        if da.action == Action::Challenge {
            assert!(da.challenge_token.is_some());
            assert!(db.challenge_token.is_none(), "left to the caller");
        }
    }
    // A token minted outside is accepted by the shield exactly like its own.
    let mut s = shield(cfg());
    let d = s.decide_deferred(&browser("198.51.100.1"));
    assert_eq!(d.action, Action::Challenge);
    let m = s.minter();
    let key = ClientKey::parse("198.51.100.1").unwrap();
    let token = m.issue(key, s.unix_now_s());
    let nonce = solve(&token).unwrap();
    let d = s.decide(&Request {
        challenge_token: &token,
        nonce: &nonce,
        ..browser("198.51.100.1")
    });
    assert_eq!(d.reason, "challenge solved");
    assert!(d.pass_token.is_some());
    // ...and only for the client it was minted for.
    let token = m.issue(key, s.unix_now_s());
    let nonce = solve(&token).unwrap();
    let d = s.decide(&Request {
        challenge_token: &token,
        nonce: &nonce,
        ..browser("198.51.100.2")
    });
    assert_eq!(d.action, Action::Challenge);
}

#[test]
fn flood_mode_and_reserve_can_change_at_run_time() {
    let mut s = shield(ShieldConfig {
        hierarchy: HierarchyConfig {
            new_clients: Some(NewClientBudget {
                rate_per_s: 0.001,
                burst: 1.0,
            }),
            ..Default::default()
        },
        ..cfg()
    });
    assert_eq!(s.flood_mode(), FloodMode::Shed);
    assert_eq!(s.decide(&browser("203.0.113.1")).action, Action::Challenge);
    assert_eq!(
        s.decide(&browser("203.0.113.2")).reason,
        "too many new clients"
    );

    s.set_flood_mode(FloodMode::Tiered);
    s.set_reserved_challenge(NewClientBudget {
        rate_per_s: 0.001,
        burst: 2.0,
    })
    .unwrap();
    assert_eq!(s.decide(&browser("203.0.113.3")).action, Action::Challenge);
    assert_eq!(s.decide(&browser("203.0.113.4")).action, Action::Challenge);
    assert_eq!(
        s.decide(&browser("203.0.113.5")).reason,
        "too many new clients"
    );
    // Non-browsers are still shed in Tiered.
    let bot = Request {
        addr: "203.0.113.6",
        ..Default::default()
    };
    assert_eq!(s.decide(&bot).reason, "too many new clients");

    s.set_flood_mode(FloodMode::Shed);
    assert_eq!(
        s.decide(&browser("203.0.113.7")).reason,
        "too many new clients"
    );
    assert!(s
        .set_reserved_challenge(NewClientBudget {
            rate_per_s: 0.0,
            burst: 1.0
        })
        .is_err());
}
