//! Persistent secret and state: restart restores bans and trust, bad files never crash.

mod common;

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::persist;
use clodfa_shield::secret;
use clodfa_shield::{Action, ClientKey, Request, RestoreReport, Shield, ShieldConfig};
use std::fs;

fn shield(secret: Option<[u8; 32]>) -> Shield<FakeClock> {
    let cfg = ShieldConfig {
        rate_per_s: 1.0,
        burst: 2.0,
        strikes_before_ban: 2,
        difficulty: 8,
        secret,
        ..Default::default()
    };
    let clock = FakeClock::default();
    clock.t.set(5_000); // a restarted process: its monotonic clock starts near zero
    Shield::new(cfg, clock)
}

fn browser(addr: &str) -> Request<'_> {
    Request {
        addr,
        is_browser: true,
        ..Default::default()
    }
}

fn ban_via_abuse(s: &mut Shield<FakeClock>, addr: &str) {
    for round in 0..3 {
        for _ in 0..10 {
            s.decide(&browser(addr));
        }
        s.clock().advance_s(11 + round); // past the strike cooldown
    }
    assert_eq!(s.decide(&browser(addr)).reason, "banned");
}

fn make_high(s: &mut Shield<FakeClock>, addr: &str) {
    let key = ClientKey::parse(addr).unwrap();
    for _ in 0..8 {
        for _ in 0..10 {
            s.trust.reward(key, s.clock().t.get());
        }
        s.clock().advance_s(DAY / 1000);
    }
}

#[test]
fn restart_restores_bans_and_high_trust() {
    let dir = common::tmpdir("restart");
    let path = dir.join("state");
    let mut a = shield(None);
    make_high(&mut a, "192.0.2.10");
    ban_via_abuse(&mut a, "192.0.2.66");
    assert_eq!(a.decide(&browser("192.0.2.10")).action, Action::Direct);
    a.save_state(&path).unwrap();

    let mut b = shield(None); // new process, new clock, new random secret
    assert_eq!(
        b.load_state(&path),
        RestoreReport::Restored { trust_records: 2 }
    );
    let d = b.decide(&browser("192.0.2.66"));
    assert_eq!((d.action, d.reason), (Action::Tiny503, "banned"));
    assert_eq!(b.decide(&browser("192.0.2.10")).action, Action::Direct);
    // Unrelated clients are untouched.
    assert_eq!(b.decide(&browser("192.0.2.99")).action, Action::Challenge);
}

#[test]
fn ban_count_survives_so_repeat_offenders_keep_doubling() {
    let dir = common::tmpdir("bancount");
    let path = dir.join("state");
    let mut a = shield(None);
    let key = ClientKey::parse("192.0.2.5").unwrap();
    a.trust.ban(key, 5_000);
    a.trust.ban(key, 5_000); // second ban: 2 hours
    a.save_state(&path).unwrap();
    let mut b = shield(None);
    b.load_state(&path);
    // 1h30 later (still inside the doubled ban, past a single one).
    b.clock().advance_s(5400);
    assert_eq!(b.decide(&browser("192.0.2.5")).reason, "banned");
}

#[test]
fn downtime_counts_as_ban_time_served_and_as_idle_time() {
    let mut a = shield(None);
    let key = ClientKey::parse("192.0.2.5").unwrap();
    a.trust.ban(key, 5_000); // 1 hour
    make_high(&mut a, "192.0.2.10");
    let snap = a.export_state(1_000_000);
    let mut b = shield(None);
    b.import_state(&snap, 1_000_000 + 2 * 3_600_000); // down for 2 hours
    assert_ne!(b.decide(&browser("192.0.2.5")).reason, "banned");

    let mut c = shield(None);
    c.import_state(&snap, 1_000_000 + 40 * DAY); // down for 40 days
    assert_ne!(
        c.decide(&browser("192.0.2.10")).action,
        Action::Direct,
        "trust eroded during a long absence"
    );
}

#[test]
fn expired_bans_and_zero_scores_are_not_persisted() {
    let mut a = shield(None);
    let expired = ClientKey::parse("192.0.2.1").unwrap();
    a.trust.ban(expired, 5_000);
    a.clock().advance_s(2 * 3600); // ban over, score 0
    a.trust
        .reward(ClientKey::parse("192.0.2.2").unwrap(), a.clock().t.get());
    let snap = a.export_state(1);
    assert_eq!(snap.trust.len(), 1);
    assert_eq!(snap.trust[0].key, ClientKey::parse("192.0.2.2").unwrap());
}

#[test]
fn breaker_baseline_is_restored() {
    let mut a = shield(None);
    // Learn a baseline: 30 calm minutes of trusted traffic, 300 requests each (High clients
    // that stay under their own rate limit by spreading over many addresses).
    let addrs: Vec<String> = (0..60).map(|i| format!("192.0.2.{}", 100 + i)).collect();
    for _day in 0..8 {
        for ad in &addrs {
            let key = ClientKey::parse(ad).unwrap();
            for _ in 0..10 {
                a.trust.reward(key, a.clock().t.get());
            }
        }
        a.clock().advance_s(DAY / 1000);
    }
    a.clock().advance_s(60);
    for _minute in 0..60 {
        for i in 0..300 {
            a.decide(&browser(&addrs[i % 60]));
        }
        a.clock().advance_s(60);
    }
    a.decide(&browser(&addrs[0]));
    let snap = a.export_state(0);
    let base = snap.breaker_baseline.expect("baseline learned");
    assert!(base > 100.0, "{base}");
    let mut b = shield(None);
    b.import_state(&snap, 0);
    assert_eq!(b.export_state(0).breaker_baseline, Some(base));
}

#[test]
fn state_file_is_private_and_atomic_no_temp_left() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::tmpdir("atomic");
    let path = dir.join("state");
    let mut a = shield(None);
    a.trust.ban(ClientKey::V4(1), 5_000);
    a.save_state(&path).unwrap();
    a.save_state(&path).unwrap(); // overwrite works
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert!(fs::read_to_string(&path)
        .unwrap()
        .starts_with("CLODFA-STATE 3\n"));
}

#[test]
fn failed_save_leaves_the_old_snapshot_intact() {
    let dir = common::tmpdir("failsave");
    let path = dir.join("state");
    let mut a = shield(None);
    a.trust.ban(ClientKey::V4(1), 5_000);
    a.save_state(&path).unwrap();
    let before = fs::read(&path).unwrap();
    // A directory in the way of the temp file makes the write fail.
    let bad = dir.join("nodir/state");
    assert!(a.save_state(&bad).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn missing_file_is_a_first_run() {
    let dir = common::tmpdir("missing");
    let mut s = shield(None);
    assert_eq!(s.load_state(&dir.join("nope")), RestoreReport::NoFile);
}

#[test]
fn corrupt_old_or_hostile_files_mean_fresh_start_not_a_crash() {
    let mut good = shield(None);
    good.trust.ban(ClientKey::V4(1), 5_000);
    let dir = common::tmpdir("corrupt");
    let gpath = dir.join("good");
    good.save_state(&gpath).unwrap();
    let good_text = fs::read_to_string(&gpath).unwrap();

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("garbage", vec![0xff, 0xfe, 0x00, 0x01, 0x80]),
        ("text", b"hello world\n".to_vec()),
        (
            "truncated",
            good_text.as_bytes()[..good_text.len() / 2].to_vec(),
        ),
        (
            "future version",
            b"CLODFA-STATE 9\nsaved 1\nend 0 0\n".to_vec(),
        ),
        (
            "bit flip",
            good_text.replacen("t 4:1", "t 4:2", 1).into_bytes(),
        ),
        ("huge line", vec![b'a'; 5_000_000]),
    ];
    for (name, bytes) in cases {
        let p = dir.join(format!("case-{}", name.replace(' ', "-")));
        fs::write(&p, bytes).unwrap();
        let mut s = shield(None);
        match s.load_state(&p) {
            RestoreReport::Fresh { warning } => {
                assert!(warning.contains("starting"), "{name}: {warning}")
            }
            other => panic!("{name}: {other:?}"),
        }
        assert!(s.trust.is_empty(), "{name}");
        // The shield works normally, and the bad file was kept aside.
        assert_eq!(s.decide(&browser("192.0.2.1")).action, Action::Challenge);
        assert!(!p.exists(), "{name}: moved aside");
        assert!(dir
            .join(format!("case-{}.corrupt", name.replace(' ', "-")))
            .exists());
        // A new save then works over the same path.
        s.save_state(&p).unwrap();
    }
}

#[test]
fn unreadable_state_path_is_fresh_start() {
    let dir = common::tmpdir("dirpath");
    let mut s = shield(None);
    // The path is a directory: reading fails, we start fresh.
    assert!(matches!(s.load_state(&dir), RestoreReport::Fresh { .. }));
}

#[test]
fn restore_never_exceeds_the_trust_cap() {
    let mut a = shield(None);
    for i in 0..300u32 {
        a.trust.ban(ClientKey::V4(i), 5_000);
    }
    let snap = a.export_state(1);
    let mut b = Shield::new(
        ShieldConfig {
            max_tracked: 100,
            ..Default::default()
        },
        FakeClock::default(),
    );
    b.import_state(&snap, 1);
    assert_eq!(b.trust.len(), 100);
}

#[test]
fn two_workers_sharing_the_secret_file_accept_each_others_tokens() {
    let dir = common::tmpdir("workers");
    let sp = dir.join("secret");
    let s1 = secret::load_or_create(&sp).unwrap();
    let s2 = secret::load_or_create(&sp).unwrap();
    assert_eq!(s1, s2);
    let mut w1 = shield(Some(s1));
    let mut w2 = shield(Some(s2));
    let d = w1.decide(&browser("192.0.2.1"));
    let token = d.challenge_token.unwrap();
    let nonce = solve(&token).unwrap();
    let solved = w2.decide(&Request {
        addr: "192.0.2.1",
        is_browser: true,
        challenge_token: &token,
        nonce: &nonce,
        ..Default::default()
    });
    assert_eq!(solved.action, Action::Scrub);
    // A pass issued by worker 2 is accepted by worker 1, and by a restarted worker.
    let pass = solved.pass_token.unwrap();
    let mut w3 = shield(Some(secret::load_or_create(&sp).unwrap()));
    for w in [&mut w1, &mut w3] {
        let d = w.decide(&Request {
            addr: "192.0.2.1",
            is_browser: true,
            pass_cookie: &pass,
            ..Default::default()
        });
        assert_eq!(d.reason, "valid pass");
    }
    // Without the shared secret, the pass is worthless.
    let mut stranger = shield(None);
    let d = stranger.decide(&Request {
        addr: "192.0.2.1",
        is_browser: true,
        pass_cookie: &pass,
        ..Default::default()
    });
    assert_eq!(d.action, Action::Challenge);
}

#[test]
fn persist_module_roundtrips_through_the_file() {
    let dir = common::tmpdir("rt");
    let p = dir.join("s");
    let snap = persist::StateSnapshot {
        saved_wall_ms: 7,
        breaker_baseline: None,
        trust: vec![],
        ..Default::default()
    };
    persist::write_atomic(&p, &snap).unwrap();
    match persist::read(&p) {
        persist::LoadOutcome::Loaded(s) => assert_eq!(s, snap),
        o => panic!("{o:?}"),
    }
}

#[test]
fn insecure_secret_file_stops_startup_with_a_clear_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::tmpdir("perm");
    let sp = dir.join("secret");
    secret::load_or_create(&sp).unwrap();
    fs::set_permissions(&sp, fs::Permissions::from_mode(0o644)).unwrap();
    let e = secret::load_or_create(&sp).unwrap_err().to_string();
    assert!(
        e.contains("readable by other users") && e.contains("chmod 600"),
        "{e}"
    );
}
