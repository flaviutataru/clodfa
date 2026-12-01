//! Snapshot and restore of the shield's learned state across restarts.
//!
//! What is kept: trust records (score, bans, ban count, today's gain) and the circuit
//! breaker's calm-period baseline. What is not: rate-limit buckets, strikes, replay tables
//! (all short-lived by nature), expired bans and zero-score records (they carry nothing).
//!
//! Format (version 3; older versions are treated as old and ignored) is a small line-based text file, hand-written so the crate needs no
//! serde/bincode dependency in the part of the code that faces the internet, and so an admin
//! can read it:
//!
//! ```text
//! CLODFA-STATE 3
//! saved <unix ms>
//! breaker <baseline | ->
//! weekly <progress ms> <weekly baseline> ...       (breaker ceiling history, may be absent)
//! r <pass id> <expires unix s>                       (revoked passes, zero or more)
//! a <4|6>:<group value> <active days>                (addresses with a pass history)
//! t <4|6>:<group value> <score> <idle ms> <gained today> <ban remaining ms> <bans> <age ms> <active days>
//! ...
//! end <number of t lines> <FNV-1a 64 of every byte above, hex>
//! ```
//!
//! Times are relative (idle, ban remaining) plus the wall-clock save time, because the shield's
//! monotonic clock restarts at zero. On restore, the downtime (now - saved) counts as idle time
//! and as ban time served.
//!
//! The checksum catches truncation and bit rot (not tampering: the file is written 0600 in a
//! directory only the shield's user should write; an attacker with that access has the secret
//! anyway). Any problem (bad checksum, unknown version, parse error) means the whole file is
//! rejected: a start from fresh state with a warning, never a crash and never a half-loaded
//! state. The bad file is moved to `<name>.corrupt` for inspection.
//!
//! Writes are atomic: temp file in the same directory, fsync, rename, so a crash leaves either
//! the old or the new snapshot. Several workers writing to one path: last writer wins (give
//! each worker its own path, or have one worker own the snapshot; see the report).

use crate::key::ClientKey;
use crate::trust::TrustEntry;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const FORMAT_VERSION: u32 = 3;
/// A snapshot bigger than this is not ours (500k records is about 50 MB).
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StateSnapshot {
    pub saved_wall_ms: u64,
    pub breaker_baseline: Option<f64>,
    pub trust: Vec<TrustEntry>,
    /// Breaker ceiling history: uptime progress into the current week (ms) and the weekly
    /// baselines of the last ~30 days.
    pub breaker_weekly: (u64, Vec<f64>),
    /// Revoked pass ids with their Unix expiry (seconds). Unexpired ones only.
    pub revoked_passes: Vec<(u64, u64)>,
    /// Active days per address that showed valid passes (the shared-address allowance grows
    /// with these).
    pub address_days: Vec<(ClientKey, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Empty,
    BadHeader,
    UnsupportedVersion(String),
    BadChecksum,
    Truncated,
    BadLine(usize),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Empty => write!(f, "file is empty"),
            DecodeError::BadHeader => write!(f, "not a Clodfa state file"),
            DecodeError::UnsupportedVersion(v) => {
                write!(
                    f,
                    "format version {v} (this build reads version {FORMAT_VERSION})"
                )
            }
            DecodeError::BadChecksum => write!(f, "checksum mismatch (damaged file)"),
            DecodeError::Truncated => write!(f, "file is cut short"),
            DecodeError::BadLine(n) => write!(f, "cannot read line {n}"),
        }
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn key_str(k: ClientKey) -> String {
    match k {
        ClientKey::V4(v) => format!("4:{v}"),
        ClientKey::V6Prefix(p) => format!("6:{p}"),
    }
}

fn parse_key(s: &str) -> Option<ClientKey> {
    let (fam, val) = s.split_once(':')?;
    match fam {
        "4" => val.parse().ok().map(ClientKey::V4),
        "6" => val.parse().ok().map(ClientKey::V6Prefix),
        _ => None,
    }
}

pub fn encode(s: &StateSnapshot) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "CLODFA-STATE {FORMAT_VERSION}");
    let _ = writeln!(out, "saved {}", s.saved_wall_ms);
    match s.breaker_baseline.filter(|b| b.is_finite()) {
        Some(b) => {
            let _ = writeln!(out, "breaker {b}");
        }
        None => out.push_str("breaker -\n"),
    }
    if s.breaker_weekly.1.iter().all(|b| b.is_finite()) && !s.breaker_weekly.1.is_empty() {
        let _ = write!(out, "weekly {}", s.breaker_weekly.0);
        for b in &s.breaker_weekly.1 {
            let _ = write!(out, " {b}");
        }
        out.push('\n');
    }
    for (id, exp) in &s.revoked_passes {
        let _ = writeln!(out, "r {id} {exp}");
    }
    for (k, d) in &s.address_days {
        let _ = writeln!(out, "a {} {d}", key_str(*k));
    }
    for e in &s.trust {
        let _ = writeln!(
            out,
            "t {} {} {} {} {} {} {} {}",
            key_str(e.key),
            if e.score.is_finite() { e.score } else { 0.0 },
            e.idle_ms,
            if e.gained_today.is_finite() {
                e.gained_today
            } else {
                0.0
            },
            e.ban_remaining_ms,
            e.bans,
            e.age_ms,
            e.active_days
        );
    }
    let sum = fnv1a64(out.as_bytes());
    let _ = writeln!(out, "end {} {:016x}", s.trust.len(), sum);
    out
}

pub fn decode(text: &str) -> Result<StateSnapshot, DecodeError> {
    if text.trim().is_empty() {
        return Err(DecodeError::Empty);
    }
    if !text.ends_with('\n') {
        return Err(DecodeError::Truncated);
    }
    let mut lines = text.split_inclusive('\n');
    let header = lines.next().ok_or(DecodeError::Empty)?;
    let version = header
        .strip_prefix("CLODFA-STATE ")
        .ok_or(DecodeError::BadHeader)?
        .trim_end();
    if version != FORMAT_VERSION.to_string() {
        return Err(DecodeError::UnsupportedVersion(
            version.chars().take(16).collect(),
        ));
    }
    // Checksum first: nothing is parsed from a damaged file.
    let end_at = text.rfind("end ").ok_or(DecodeError::Truncated)?;
    if end_at != 0 && !text[..end_at].ends_with('\n') {
        return Err(DecodeError::Truncated);
    }
    let (body, tail) = text.split_at(end_at);
    let mut t = tail.trim_end().split(' ');
    let (_, count, sum) = (t.next(), t.next(), t.next());
    let (Some(count), Some(sum), None) = (count, sum, t.next()) else {
        return Err(DecodeError::Truncated);
    };
    if u64::from_str_radix(sum, 16).ok() != Some(fnv1a64(body.as_bytes())) {
        return Err(DecodeError::BadChecksum);
    }
    let count: usize = count.parse().map_err(|_| DecodeError::Truncated)?;

    let mut saved = None;
    let mut breaker = None;
    let mut trust = Vec::new();
    let mut weekly: (u64, Vec<f64>) = (0, Vec::new());
    let mut revoked = Vec::new();
    let mut address_days = Vec::new();
    for (i, line) in body.lines().enumerate().skip(1) {
        let n = i + 1;
        let bad = || DecodeError::BadLine(n);
        let mut f = line.split(' ');
        match f.next() {
            Some("saved") => {
                saved = Some(f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?);
            }
            Some("breaker") => {
                breaker = match f.next().ok_or_else(bad)? {
                    "-" => None,
                    v => Some(
                        v.parse::<f64>()
                            .ok()
                            .filter(|x| x.is_finite())
                            .ok_or_else(bad)?,
                    ),
                };
            }
            Some("weekly") => {
                let progress = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let mut v = Vec::new();
                for x in f {
                    v.push(
                        x.parse::<f64>()
                            .ok()
                            .filter(|b| b.is_finite() && *b >= 0.0)
                            .ok_or_else(bad)?,
                    );
                }
                if v.len() > 16 {
                    return Err(bad());
                }
                weekly = (progress, v);
            }
            Some("r") => {
                let id = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let exp = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                if f.next().is_some() {
                    return Err(bad());
                }
                revoked.push((id, exp));
            }
            Some("a") => {
                let k = f.next().and_then(parse_key).ok_or_else(bad)?;
                let d = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                if f.next().is_some() {
                    return Err(bad());
                }
                address_days.push((k, d));
            }
            Some("t") => {
                let key = f.next().and_then(parse_key).ok_or_else(bad)?;
                let score: f64 = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let idle_ms = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let gained: f64 = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let ban_remaining_ms = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let bans = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let age_ms = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                let active_days = f.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                if f.next().is_some() || !score.is_finite() || !gained.is_finite() {
                    return Err(bad());
                }
                trust.push(TrustEntry {
                    key,
                    score,
                    idle_ms,
                    gained_today: gained,
                    ban_remaining_ms,
                    bans,
                    age_ms,
                    active_days,
                });
            }
            _ => return Err(bad()),
        }
    }
    if trust.len() != count {
        return Err(DecodeError::Truncated);
    }
    Ok(StateSnapshot {
        saved_wall_ms: saved.ok_or(DecodeError::BadLine(2))?,
        breaker_baseline: breaker,
        trust,
        breaker_weekly: weekly,
        revoked_passes: revoked,
        address_days,
    })
}

/// Write the snapshot atomically (temp file + fsync + rename), mode 0600.
pub fn write_atomic(path: &Path, snap: &StateSnapshot) -> io::Result<()> {
    let text = encode(snap);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".into());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    let result = (|| {
        let mut f = open_private(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    } else if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all(); // best effort: make the rename durable
        }
    }
    result
}

#[cfg(unix)]
fn open_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[derive(Debug)]
pub enum LoadOutcome {
    /// Nothing to restore (first run).
    NoFile,
    Loaded(StateSnapshot),
    /// The file was unusable: start fresh. `warning` is meant for the operator's log.
    Fresh {
        warning: String,
    },
}

/// Read a snapshot. Never fails: every problem becomes `Fresh` with a plain-language warning.
pub fn read(path: &Path) -> LoadOutcome {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LoadOutcome::NoFile,
        Err(e) => {
            return LoadOutcome::Fresh {
                warning: format!(
                    "cannot read state file {}: {e}; starting fresh",
                    path.display()
                ),
            }
        }
    };
    let too_big = f
        .metadata()
        .map(|m| m.len() > MAX_FILE_BYTES)
        .unwrap_or(false);
    let mut text = String::new();
    let read_ok = !too_big
        && (&mut f)
            .take(MAX_FILE_BYTES)
            .read_to_string(&mut text)
            .is_ok();
    let problem = if too_big {
        "file is far too large".to_string()
    } else if !read_ok {
        "file is not valid text".to_string()
    } else {
        match decode(&text) {
            Ok(s) => return LoadOutcome::Loaded(s),
            Err(e) => e.to_string(),
        }
    };
    let aside = corrupt_path(path);
    let moved = fs::rename(path, &aside).is_ok();
    LoadOutcome::Fresh {
        warning: format!(
            "state file {} is unusable ({problem}); starting with fresh state{}",
            path.display(),
            if moved {
                format!(" (old file kept as {})", aside.display())
            } else {
                String::new()
            }
        ),
    }
}

fn corrupt_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".corrupt");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StateSnapshot {
        StateSnapshot {
            saved_wall_ms: 1_700_000_000_000,
            breaker_baseline: Some(312.5),
            trust: vec![
                TrustEntry {
                    key: ClientKey::V4(0xC000_0201),
                    score: 41.25,
                    idle_ms: 5000,
                    gained_today: 8.0,
                    ban_remaining_ms: 0,
                    bans: 0,
                    age_ms: 9_000_000,
                    active_days: 3,
                },
                TrustEntry {
                    key: ClientKey::V6Prefix(0x2001_0db8_0001_0002),
                    score: 0.0,
                    idle_ms: 1,
                    gained_today: 0.0,
                    ban_remaining_ms: 3_600_000,
                    bans: 3,
                    age_ms: 0,
                    active_days: 0,
                },
            ],
            breaker_weekly: (123, vec![100.0, 150.5]),
            revoked_passes: vec![(77, 1_700_000_999)],
            address_days: vec![(ClientKey::V4(5), 4)],
        }
    }

    #[test]
    fn roundtrip() {
        let s = sample();
        assert_eq!(decode(&encode(&s)).unwrap(), s);
        let none = StateSnapshot {
            breaker_baseline: None,
            trust: vec![],
            ..s
        };
        assert_eq!(decode(&encode(&none)).unwrap(), none);
    }

    #[test]
    fn every_truncation_and_byte_flip_is_rejected() {
        let text = encode(&sample());
        for cut in 0..text.len() {
            if text.is_char_boundary(cut) {
                assert!(decode(&text[..cut]).is_err(), "cut at {cut}");
            }
        }
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            let mut b = bytes.to_vec();
            b[i] ^= 0x01;
            if let Ok(t) = String::from_utf8(b) {
                assert!(decode(&t).is_err(), "flip at {i}");
            }
        }
    }

    #[test]
    fn unknown_version_and_garbage() {
        assert_eq!(decode(""), Err(DecodeError::Empty));
        assert_eq!(decode("hello\n"), Err(DecodeError::BadHeader));
        assert!(matches!(
            decode("CLODFA-STATE 9\nend 0 0\n"),
            Err(DecodeError::UnsupportedVersion(_))
        ));
        assert!(decode("\u{0}\u{1}\u{2}").is_err());
    }

    #[test]
    fn hostile_numbers_rejected() {
        // A correct checksum over nonsense values must still be refused by the parser.
        let body = "CLODFA-STATE 2\nsaved 1\nbreaker -\nt 4:1 NaN 0 0 0 0 0 0\n";
        let text = format!("{body}end 1 {:016x}\n", fnv1a64(body.as_bytes()));
        assert!(decode(&text).is_err());
    }
}
