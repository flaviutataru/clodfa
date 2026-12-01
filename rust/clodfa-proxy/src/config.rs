//! Proxy configuration: a small YAML file plus CLI overrides, validated once at start-up.
//!
//! Every error is a plain-language sentence that says what is wrong and how to fix it.

use clodfa_shield::crawler::{load_ranges_json, CidrSet, CrawlerProfile, RangeLimits};
use clodfa_shield::{FloodMode, NewClientBudget, ShieldConfig};
use hyper::Uri;
use serde::Deserialize;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// The raw file format (every field optional; defaults are safe for a small site).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    /// Address and port to listen on, e.g. `0.0.0.0:8080`.
    pub listen: String,
    /// The real web server, e.g. `http://127.0.0.1:8000` (plain HTTP for now).
    pub upstream: String,
    /// Proxies/load balancers whose `X-Forwarded-For` we believe: IPs or CIDR ranges.
    pub trusted_proxies: Vec<String>,
    /// Proof-of-work difficulty in leading zero bits (16 = about 65 000 hashes, well under a second).
    pub difficulty: u32,
    /// Sustained requests per second allowed per client.
    pub rate: f64,
    /// Short bursts allowed above the rate.
    pub burst: f64,
    /// How long a browser's pass cookie stays valid, in seconds.
    pub pass_ttl_s: u64,
    /// `tiny503` (default, SEO-safe "busy" page) or `drop` (close the connection silently).
    pub block_mode: String,
    /// Force the `Secure` flag on the pass cookie (set this when TLS is terminated in front).
    pub secure_cookie: bool,
    /// Slow clients must send all request headers within this time.
    pub header_read_timeout_s: u64,
    /// Largest accepted request header block, in bytes.
    pub max_header_bytes: usize,
    /// Largest accepted body on the challenge verification endpoint, in bytes.
    pub max_verify_body_bytes: usize,
    /// Time allowed to send the verification body.
    pub body_read_timeout_s: u64,
    /// Time allowed for the upstream to start answering.
    pub upstream_timeout_s: u64,
    /// Open client connections at most; beyond that new connections wait in the kernel backlog.
    pub max_connections: usize,
    /// Clients tracked at most in each shield table (LRU-capped).
    pub max_tracked: usize,
    /// Open connections per client address (IPv6 grouped by /64). Kept generous and never
    /// tightened under load: many people can share one address (carrier NAT, offices).
    /// Trusted proxies are exempt.
    pub max_connections_per_client: u32,
    /// New connections per second per client address (burst = 3x).
    pub new_connections_per_s: f64,
    /// Minimum upload speed for request headers and bodies, in bytes per second; slower
    /// clients are disconnected (slowloris defence).
    pub min_data_rate_bytes_per_s: u64,
    /// Hard limit for receiving one request's headers, however fast the client is.
    pub header_max_s: u64,
    /// Hard limit for receiving one request body.
    pub body_max_s: u64,
    /// Folder for the shield's secret and saved state (bans, trust). Empty = nothing kept:
    /// a restart forgets bans and logs every visitor out of their pass. Recommended:
    /// /var/lib/clodfa (created if missing, private to the clodfa user).
    pub state_dir: String,
    /// How often the shield state is saved, in seconds (also saved on shutdown).
    pub save_interval_s: u64,
    /// Check search-engine crawlers (Googlebot, Bingbot, Applebot, YandexBot) by reverse DNS.
    pub crawler_dns: bool,
    /// Published crawler IP range files (JSON as published by Google/Bing), loaded at start.
    pub crawler_ranges: Vec<RangeFile>,
    /// What brand-new clients get when the new-client budget is empty during a flood:
    /// `shed` (default: everyone new gets the tiny 503) or `tiered` (browsers still get a
    /// challenge from a small reserved budget, bots get the 503).
    pub flood_mode: String,
    /// Count what the group limits and new-client budgets would refuse, without refusing
    /// (see the stats). Recommended for the first days on a new site.
    pub log_only: bool,
    /// Upload bandwidth (Mbit/s) you accept to spend on challenge pages during a flood. Sizes the
    /// reserved challenge budget: challenges/s = mbit x 125,000 / bytes per challenge
    /// (about 1 KB). 0 = keep the built-in reserve of 50/s. Required for `under_attack`.
    pub challenge_bandwidth_mbit: f64,
    /// `off` (default), `on` (every new browser gets a challenge, within the bandwidth-sized
    /// reserve; visitors without JavaScript are not served), or `auto` (switches itself on when
    /// many requests hit the empty new-client budget, off again after calm).
    pub under_attack: String,
    /// `auto`: share of requests hitting the empty new-client budget that counts as an attack.
    pub under_attack_engage_ratio: f64,
    /// `auto`: how long that share must last before switching on, in seconds.
    pub under_attack_engage_s: u64,
    /// `auto`: share below which it is calm again.
    pub under_attack_release_ratio: f64,
    /// `auto`: how long calm must last before switching off, in seconds.
    pub under_attack_release_s: u64,
    /// Local address for the plain-text stats page (e.g. 127.0.0.1:9090). Empty = off.
    pub stats_listen: String,
}

/// One published range file for a crawler operator.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeFile {
    /// `google`, `bing`, `apple` or `yandex`.
    pub operator: String,
    pub file: String,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".into(),
            upstream: String::new(),
            trusted_proxies: Vec::new(),
            difficulty: 16,
            rate: 10.0,
            burst: 40.0,
            pass_ttl_s: 86_400,
            block_mode: "tiny503".into(),
            secure_cookie: false,
            header_read_timeout_s: 10,
            max_header_bytes: 16 * 1024,
            max_verify_body_bytes: 1024,
            body_read_timeout_s: 10,
            upstream_timeout_s: 30,
            max_connections: 10_000,
            max_tracked: 500_000,
            max_connections_per_client: 100,
            new_connections_per_s: 20.0,
            min_data_rate_bytes_per_s: 500,
            header_max_s: 30,
            body_max_s: 300,
            state_dir: String::new(),
            save_interval_s: 60,
            crawler_dns: true,
            crawler_ranges: Vec::new(),
            flood_mode: "shed".into(),
            log_only: false,
            challenge_bandwidth_mbit: 0.0,
            under_attack: "off".into(),
            under_attack_engage_ratio: 0.2,
            under_attack_engage_s: 120,
            under_attack_release_ratio: 0.05,
            under_attack_release_s: 600,
            stats_listen: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

/// An IP range such as `10.0.0.0/8` or a single address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

/// IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is treated as the IPv4 address everywhere.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let Ok(net) = addr.parse::<IpAddr>().map(canonical) else {
            return err(format!(
                "trusted_proxies: '{s}' is not an IP address or range (examples: 10.0.0.1, 10.0.0.0/8, fd00::/8)"
            ));
        };
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => match p.parse::<u8>() {
                Ok(p) if p <= max => p,
                _ => {
                    return err(format!(
                        "trusted_proxies: '{s}' has an invalid prefix length (0 to {max} for this address)"
                    ))
                }
            },
        };
        Ok(Self { net, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, canonical(ip)) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

/// Validated settings the server runs with.
#[derive(Debug, Clone)]
pub struct Settings {
    pub listen: SocketAddr,
    /// `http://host:port`, no path.
    pub upstream: Uri,
    pub trusted_proxies: Vec<Cidr>,
    pub shield: ShieldConfig,
    pub secure_cookie: bool,
    pub header_read_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_verify_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub upstream_timeout: Duration,
    pub max_connections: usize,
    pub max_connections_per_client: u32,
    pub new_connections_per_s: f64,
    pub min_data_rate_bytes_per_s: u64,
    pub header_max: Duration,
    pub body_max: Duration,
    /// `None`: nothing persisted (warned at start).
    pub state_dir: Option<std::path::PathBuf>,
    pub save_interval: Duration,
    pub crawler_dns: bool,
    /// Published ranges per crawler profile index (`CrawlerProfile::defaults()` order).
    pub crawler_ranges: Vec<(usize, CidrSet)>,
    pub under_attack: UnderAttack,
    /// The reserved challenge budget sized from `challenge_bandwidth_mbit` (None when 0).
    pub bandwidth_reserve: Option<NewClientBudget>,
    pub stats_listen: Option<SocketAddr>,
}

/// The "under attack" switch.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UnderAttack {
    Off,
    On,
    Auto {
        engage_ratio: f64,
        engage_s: u64,
        release_ratio: f64,
        release_s: u64,
    },
}

/// Challenges per second that `mbit` of upload pays for, at `bytes` per challenge on the wire:
/// `mbit x 1,000,000 / 8 / bytes`. Burst = one second's worth.
pub fn reserve_for_bandwidth(mbit: f64, bytes: usize) -> NewClientBudget {
    let rate = (mbit * 1_000_000.0 / 8.0 / bytes.max(1) as f64).max(1.0);
    NewClientBudget {
        rate_per_s: rate,
        burst: rate.max(1.0),
    }
}

impl Settings {
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|c| c.contains(ip))
    }
}

impl FileConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            ConfigError(format!(
                "Could not read the config file '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_yaml(&text)
            .map_err(|e| ConfigError(format!("In config file '{}': {}", path.display(), e.0)))
    }

    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_yaml_ng::from_str(text).map_err(|e| {
            ConfigError(format!(
                "{e}. Check the spelling of the setting names (see the crate README for the list)."
            ))
        })
    }

    pub fn validate(&self) -> Result<Settings, ConfigError> {
        let Ok(listen) = self.listen.trim().parse::<SocketAddr>() else {
            return err(format!(
                "listen: '{}' is not an address with a port (example: 0.0.0.0:8080 or [::]:8080)",
                self.listen
            ));
        };
        if self.upstream.trim().is_empty() {
            return err(
                "upstream is missing: say where your real web server is (example: upstream: http://127.0.0.1:8000)",
            );
        }
        let upstream: Uri = match self.upstream.trim().parse() {
            Ok(u) => u,
            Err(_) => {
                return err(format!(
                    "upstream: '{}' is not a valid URL (example: http://127.0.0.1:8000)",
                    self.upstream
                ))
            }
        };
        match upstream.scheme_str() {
            Some("http") => {}
            Some("https") => {
                return err("upstream: https upstreams are not supported yet; point Clodfa at the plain-HTTP port of your web server (usually on 127.0.0.1)")
            }
            _ => {
                return err(format!(
                    "upstream: '{}' must start with http:// (example: http://127.0.0.1:8000)",
                    self.upstream
                ))
            }
        }
        if upstream.authority().is_none() {
            return err(format!(
                "upstream: '{}' has no host (example: http://127.0.0.1:8000)",
                self.upstream
            ));
        }
        if upstream.path_and_query().is_some_and(|p| p.as_str() != "/") {
            return err(format!(
                "upstream: '{}' must not contain a path; only scheme, host and port",
                self.upstream
            ));
        }
        let upstream = Uri::builder()
            .scheme("http")
            .authority(upstream.authority().unwrap().clone())
            .path_and_query("/")
            .build()
            .expect("rebuilt from valid parts");
        let trusted_proxies = self
            .trusted_proxies
            .iter()
            .map(|s| Cidr::parse(s))
            .collect::<Result<Vec<_>, _>>()?;
        if !(1..=32).contains(&self.difficulty) {
            return err(format!(
                "difficulty: {} is out of range; use 1 to 32 (16 is a good default, each +1 doubles the work)",
                self.difficulty
            ));
        }
        if !(self.rate.is_finite() && self.rate > 0.0) {
            return err("rate must be a positive number of requests per second (example: 10)");
        }
        if !(self.burst.is_finite() && self.burst >= 1.0) {
            return err("burst must be at least 1 (example: 40)");
        }
        let block_with_tiny_503 = match self.block_mode.trim() {
            "tiny503" => true,
            "drop" => false,
            other => {
                return err(format!(
                    "block_mode: '{other}' is unknown; use tiny503 (recommended) or drop"
                ))
            }
        };
        let flood_mode = match self.flood_mode.trim() {
            "shed" => FloodMode::Shed,
            "tiered" => FloodMode::Tiered,
            other => {
                return err(format!(
                    "flood_mode: '{other}' is unknown; use shed (default) or tiered"
                ))
            }
        };
        if self.pass_ttl_s == 0 {
            return err("pass_ttl_s must be at least 1 second (86400 = one day)");
        }
        if self.max_header_bytes < 1024 {
            return err("max_header_bytes must be at least 1024");
        }
        if self.max_verify_body_bytes < 128 {
            return err("max_verify_body_bytes must be at least 128");
        }
        for (name, v) in [
            ("header_read_timeout_s", self.header_read_timeout_s),
            ("body_read_timeout_s", self.body_read_timeout_s),
            ("upstream_timeout_s", self.upstream_timeout_s),
        ] {
            if v == 0 {
                return err(format!("{name} must be at least 1 second"));
            }
        }
        if self.max_connections == 0 || self.max_tracked == 0 {
            return err("max_connections and max_tracked must be at least 1");
        }
        if self.max_connections_per_client == 0 {
            return err("max_connections_per_client must be at least 1 (100 is a safe default)");
        }
        if !(self.new_connections_per_s.is_finite() && self.new_connections_per_s > 0.0) {
            return err("new_connections_per_s must be a positive number (example: 20)");
        }
        if self.min_data_rate_bytes_per_s == 0 {
            return err("min_data_rate_bytes_per_s must be at least 1 (500 is a safe default)");
        }
        for (name, v) in [
            ("header_max_s", self.header_max_s),
            ("body_max_s", self.body_max_s),
            ("save_interval_s", self.save_interval_s),
        ] {
            if v == 0 {
                return err(format!("{name} must be at least 1 second"));
            }
        }
        if self.header_max_s < self.header_read_timeout_s {
            return err("header_max_s must be at least header_read_timeout_s");
        }
        if self.body_max_s < self.body_read_timeout_s {
            return err("body_max_s must be at least body_read_timeout_s");
        }
        let state_dir = match self.state_dir.trim() {
            "" => None,
            d => Some(std::path::PathBuf::from(d)),
        };
        let crawler_ranges = load_crawler_ranges(&self.crawler_ranges)?;
        if !(self.challenge_bandwidth_mbit.is_finite() && self.challenge_bandwidth_mbit >= 0.0) {
            return err("challenge_bandwidth_mbit must be 0 (off) or a positive number of Mbit/s (example: 100)");
        }
        let bandwidth_reserve = (self.challenge_bandwidth_mbit > 0.0).then(|| {
            reserve_for_bandwidth(self.challenge_bandwidth_mbit, crate::challenge_wire_bytes())
        });
        let ratio_ok = |r: f64| r.is_finite() && r > 0.0 && r < 1.0;
        let under_attack = match self.under_attack.trim() {
            "off" => UnderAttack::Off,
            "on" => UnderAttack::On,
            "auto" => {
                if !ratio_ok(self.under_attack_engage_ratio)
                    || !ratio_ok(self.under_attack_release_ratio)
                    || self.under_attack_release_ratio >= self.under_attack_engage_ratio
                {
                    return err("under_attack_engage_ratio and under_attack_release_ratio must be between 0 and 1, release below engage (defaults 0.2 and 0.05)");
                }
                if self.under_attack_engage_s == 0 || self.under_attack_release_s == 0 {
                    return err("under_attack_engage_s and under_attack_release_s must be at least 1 second");
                }
                UnderAttack::Auto {
                    engage_ratio: self.under_attack_engage_ratio,
                    engage_s: self.under_attack_engage_s,
                    release_ratio: self.under_attack_release_ratio,
                    release_s: self.under_attack_release_s,
                }
            }
            other => {
                return err(format!(
                    "under_attack: '{other}' is unknown; use off (default), on or auto"
                ))
            }
        };
        if under_attack != UnderAttack::Off && bandwidth_reserve.is_none() {
            return err("under_attack needs challenge_bandwidth_mbit: the upload bandwidth you accept to spend on challenge pages during an attack (example: 100)");
        }
        let stats_listen = match self.stats_listen.trim() {
            "" => None,
            v => match v.parse::<SocketAddr>() {
                Ok(a) if a.ip().is_loopback() => Some(a),
                Ok(_) => return err("stats_listen must be a loopback address such as 127.0.0.1:9090 (the stats are for the operator; put an authenticated proxy in front to read them remotely)"),
                Err(_) => return err(format!("stats_listen: '{v}' is not an address with a port (example: 127.0.0.1:9090)")),
            },
        };
        Ok(Settings {
            listen,
            upstream,
            trusted_proxies,
            shield: ShieldConfig {
                rate_per_s: self.rate,
                burst: self.burst,
                difficulty: self.difficulty,
                pass_ttl_s: self.pass_ttl_s,
                block_with_tiny_503,
                max_tracked: self.max_tracked,
                flood_mode,
                log_only: self.log_only,
                reserved_challenge: bandwidth_reserve
                    .clone()
                    .unwrap_or_else(|| ShieldConfig::default().reserved_challenge),
                ..ShieldConfig::default()
            },
            secure_cookie: self.secure_cookie,
            header_read_timeout: Duration::from_secs(self.header_read_timeout_s),
            max_header_bytes: self.max_header_bytes,
            max_verify_body_bytes: self.max_verify_body_bytes,
            body_read_timeout: Duration::from_secs(self.body_read_timeout_s),
            upstream_timeout: Duration::from_secs(self.upstream_timeout_s),
            max_connections: self.max_connections,
            max_connections_per_client: self.max_connections_per_client,
            new_connections_per_s: self.new_connections_per_s,
            min_data_rate_bytes_per_s: self.min_data_rate_bytes_per_s,
            header_max: Duration::from_secs(self.header_max_s),
            body_max: Duration::from_secs(self.body_max_s),
            state_dir,
            save_interval: Duration::from_secs(self.save_interval_s),
            crawler_dns: self.crawler_dns,
            crawler_ranges,
            under_attack,
            bandwidth_reserve,
            stats_listen,
        })
    }
}

/// Read and check every published range file; all of an operator's files are merged.
/// A file that fails the safety checks (too broad, too big, empty, garbled) stops start-up:
/// silently ignoring it would challenge the real crawler.
fn load_crawler_ranges(files: &[RangeFile]) -> Result<Vec<(usize, CidrSet)>, ConfigError> {
    let profiles = CrawlerProfile::defaults();
    let mut out: Vec<(usize, CidrSet)> = Vec::new();
    for f in files {
        let op = f.operator.trim().to_ascii_lowercase();
        let Some(idx) = profiles.iter().position(|p| p.name == op) else {
            let names: Vec<&str> = profiles.iter().map(|p| p.name).collect();
            return err(format!(
                "crawler_ranges: unknown operator '{}'; use one of: {}",
                f.operator,
                names.join(", ")
            ));
        };
        let text = std::fs::read_to_string(&f.file).map_err(|e| {
            ConfigError(format!("crawler_ranges: could not read '{}': {e}", f.file))
        })?;
        let list = load_ranges_json(&text, &RangeLimits::default()).map_err(|e| {
            ConfigError(format!(
                "crawler_ranges: '{}' was refused ({e:?}); download the operator's published JSON file again",
                f.file
            ))
        })?;
        match out.iter_mut().find(|(i, _)| *i == idx) {
            Some((_, set)) => set.extend(list.set),
            None => out.push((idx, list.set)),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_contains() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.1.2.3")));
        assert!(c.contains(ip("::ffff:10.1.2.3")));
        assert!(!c.contains(ip("11.0.0.1")));
        let one = Cidr::parse("192.0.2.7").unwrap();
        assert!(one.contains(ip("192.0.2.7")) && !one.contains(ip("192.0.2.8")));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("fe80::1")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        for bad in ["", "10.0.0.0/33", "foo", "10.0.0.0/x", "::/129"] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn defaults_need_an_upstream() {
        let e = FileConfig::default().validate().unwrap_err();
        assert!(e.0.contains("upstream is missing"), "{e}");
    }

    #[test]
    fn yaml_file_parses_and_validates() {
        let f = FileConfig::from_yaml(
            "listen: 127.0.0.1:9000\nupstream: http://127.0.0.1:8000\ntrusted_proxies: [10.0.0.0/8]\nrate: 5\nburst: 10\nblock_mode: drop\n",
        )
        .unwrap();
        let s = f.validate().unwrap();
        assert_eq!(s.listen.port(), 9000);
        assert_eq!(s.upstream.to_string(), "http://127.0.0.1:8000/");
        assert!(s.is_trusted_proxy(ip("10.9.9.9")));
        assert!(!s.shield.block_with_tiny_503);
        assert_eq!(s.shield.flood_mode, FloodMode::Shed, "default stays shed");
    }

    #[test]
    fn flood_mode_key() {
        let s = FileConfig::from_yaml("upstream: http://a:1\nflood_mode: tiered\n")
            .unwrap()
            .validate()
            .unwrap();
        assert_eq!(s.shield.flood_mode, FloodMode::Tiered);
        let s = FileConfig::from_yaml("upstream: http://a:1\nflood_mode: shed\n")
            .unwrap()
            .validate()
            .unwrap();
        assert_eq!(s.shield.flood_mode, FloodMode::Shed);
    }

    #[test]
    fn crawler_range_files_are_checked_and_merged() {
        let dir = std::env::temp_dir().join(format!("clodfa-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b, broad) = (dir.join("a.json"), dir.join("b.json"), dir.join("c.json"));
        std::fs::write(&a, r#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}"#).unwrap();
        std::fs::write(&b, r#"{"prefixes":[{"ipv6Prefix":"2001:4860:4801::/48"}]}"#).unwrap();
        std::fs::write(&broad, r#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#).unwrap();
        let yaml = format!(
            "upstream: http://a:1\ncrawler_ranges:\n  - {{operator: google, file: {}}}\n  - {{operator: Google, file: {}}}\n",
            a.display(),
            b.display()
        );
        let s = FileConfig::from_yaml(&yaml).unwrap().validate().unwrap();
        assert_eq!(s.crawler_ranges.len(), 1, "one operator");
        assert_eq!(s.crawler_ranges[0].1.len(), 2, "both files merged");
        assert!(s.crawler_ranges[0].1.contains(ip("66.249.64.5")));
        let yaml = format!(
            "upstream: http://a:1\ncrawler_ranges: [{{operator: google, file: {}}}]",
            broad.display()
        );
        let e = FileConfig::from_yaml(&yaml)
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(e.0.contains("was refused"), "{e}");
    }

    #[test]
    fn log_only_bandwidth_and_under_attack() {
        let s = FileConfig::from_yaml(
            "upstream: http://a:1\nlog_only: true\nchallenge_bandwidth_mbit: 100\nunder_attack: auto\nstats_listen: 127.0.0.1:9090",
        )
        .unwrap()
        .validate()
        .unwrap();
        assert!(s.shield.log_only);
        let bytes = crate::challenge_wire_bytes();
        let want = 100.0 * 125_000.0 / bytes as f64;
        let r = s.bandwidth_reserve.clone().unwrap();
        assert!(
            (r.rate_per_s - want).abs() < 1e-6,
            "{} vs {want}",
            r.rate_per_s
        );
        assert_eq!(
            s.shield.reserved_challenge, r,
            "tiered uses the same reserve"
        );
        assert!(matches!(
            s.under_attack,
            UnderAttack::Auto { engage_s: 120, .. }
        ));
        let d = FileConfig::from_yaml("upstream: http://a:1")
            .unwrap()
            .validate()
            .unwrap();
        assert!(!d.shield.log_only);
        assert_eq!(d.under_attack, UnderAttack::Off);
        assert_eq!(
            d.shield.reserved_challenge,
            ShieldConfig::default().reserved_challenge
        );
        assert_eq!(reserve_for_bandwidth(8.0, 1000).rate_per_s, 1000.0);
    }

    #[test]
    fn plain_language_errors() {
        let e = FileConfig::from_yaml("upstreem: http://x\n").unwrap_err();
        assert!(e.0.contains("upstreem"), "{e}");
        let cases = [
            ("upstream: https://example.com", "not supported yet"),
            ("upstream: ftp://example.com", "must start with http://"),
            (
                "upstream: http://127.0.0.1:8000/app",
                "must not contain a path",
            ),
            (
                "upstream: http://a:1\nlisten: 8080",
                "not an address with a port",
            ),
            ("upstream: http://a:1\ndifficulty: 99", "out of range"),
            ("upstream: http://a:1\nblock_mode: nuke", "unknown"),
            ("upstream: http://a:1\nflood_mode: nuke", "flood_mode"),
            ("upstream: http://a:1\ntrusted_proxies: [nope]", "not an IP"),
            (
                "upstream: http://a:1\ncrawler_ranges: [{operator: altavista, file: x}]",
                "unknown operator",
            ),
            (
                "upstream: http://a:1\ncrawler_ranges: [{operator: google, file: /nonexistent/g.json}]",
                "could not read",
            ),
            ("upstream: http://a:1\nmax_connections_per_client: 0", "at least 1"),
            ("upstream: http://a:1\nunder_attack: on", "needs challenge_bandwidth_mbit"),
            ("upstream: http://a:1\nunder_attack: panic", "unknown"),
            ("upstream: http://a:1\nchallenge_bandwidth_mbit: -1", "challenge_bandwidth_mbit"),
            ("upstream: http://a:1\nstats_listen: 0.0.0.0:9090", "loopback"),
            (
                "upstream: http://a:1\nchallenge_bandwidth_mbit: 10\nunder_attack: auto\nunder_attack_release_ratio: 0.5",
                "release below engage",
            ),
        ];
        for (yaml, want) in cases {
            let e = FileConfig::from_yaml(yaml)
                .and_then(|f| f.validate())
                .unwrap_err();
            assert!(e.0.contains(want), "{yaml}: {e}");
        }
    }
}
