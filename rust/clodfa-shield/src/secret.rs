//! The shared HMAC secret, kept in a file.
//!
//! All workers (and all restarts) of one install read the same file, so a challenge or pass
//! token issued by one worker is accepted by the others and survives a restart.
//!
//! Rules:
//! - First run: a random 32-byte secret is generated and written with mode 0600. Creation is
//!   race-free: the secret is written to a private temp file, then hard-linked into place
//!   (fails if the file already exists), so two workers starting together end up with the
//!   same secret and nobody ever reads a half-written file.
//! - The file must not be readable by group or others (mode & 0o077 == 0), checked on the open
//!   file handle (no check/use race). Otherwise we refuse to start, with a message that says
//!   how to fix it. A symlink is followed (Docker/Kubernetes secrets are symlinks), the check
//!   applies to the target.
//! - Format: 64 hex characters and a newline. Anything else is an error: we never "repair" or
//!   regenerate over a file we don't understand, since that would silently invalidate every
//!   token and hide a deployment mistake.
//!
//! Unix only for the permission check (on other platforms the check is skipped).
//! Not checked: that the file is owned by the user running the shield.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum SecretError {
    Io { path: PathBuf, source: io::Error },
    InsecurePermissions { path: PathBuf, mode: u32 },
    Malformed { path: PathBuf },
    NotAFile { path: PathBuf },
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretError::Io { path, source } => {
                write!(f, "cannot use the secret file {}: {source}", path.display())
            }
            SecretError::InsecurePermissions { path, mode } => write!(
                f,
                "the secret file {} is readable by other users (mode {:o}). Anyone who can read it \
                 can forge pass tokens. Fix it with: chmod 600 {}",
                path.display(),
                mode & 0o777,
                path.display()
            ),
            SecretError::Malformed { path } => write!(
                f,
                "the secret file {} is not a Clodfa secret (expected 64 hex characters). \
                 Refusing to overwrite it; move it away to generate a new one.",
                path.display()
            ),
            SecretError::NotAFile { path } => {
                write!(f, "{} exists but is not a regular file", path.display())
            }
        }
    }
}

impl std::error::Error for SecretError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SecretError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> SecretError + '_ {
    move |source| SecretError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim_end_matches(['\n', '\r']);
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Read the secret file, or create it on first run. See the module docs for the rules.
pub fn load_or_create(path: &Path) -> Result<[u8; 32], SecretError> {
    match read_existing(path) {
        Err(SecretError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(io_err(dir))?;
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| SecretError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(e.to_string()),
    })?;

    let mut rnd = [0u8; 6];
    getrandom::getrandom(&mut rnd).map_err(|e| SecretError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(e.to_string()),
    })?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "secret".into());
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", to_hex(&rnd)));
    let write = || -> io::Result<()> {
        let mut f = private_create_new(&tmp)?;
        f.write_all(format!("{}\n", to_hex(&secret)).as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(SecretError::Io {
            path: tmp,
            source: e,
        });
    }
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(secret),
        // Another worker won the race: use its secret.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_existing(path),
        Err(e) => Err(SecretError::Io {
            path: path.to_path_buf(),
            source: e,
        }),
    }
}

#[cfg(unix)]
fn private_create_new(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_create_new(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn read_existing(path: &Path) -> Result<[u8; 32], SecretError> {
    let mut f = File::open(path).map_err(io_err(path))?;
    let meta = f.metadata().map_err(io_err(path))?;
    if !meta.is_file() {
        return Err(SecretError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(SecretError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    if meta.len() > 256 {
        return Err(SecretError::Malformed {
            path: path.to_path_buf(),
        });
    }
    let mut text = String::new();
    f.read_to_string(&mut text)
        .map_err(|_| SecretError::Malformed {
            path: path.to_path_buf(),
        })?;
    from_hex(&text).ok_or_else(|| SecretError::Malformed {
        path: path.to_path_buf(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmpdir(name: &str) -> PathBuf {
        let mut r = [0u8; 6];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("clodfa-{name}-{}", to_hex(&r)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn first_run_creates_0600_then_reuses() {
        let d = tmpdir("secret1");
        let p = d.join("sub/secret");
        let a = load_or_create(&p).unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let b = load_or_create(&p).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
        // no temp files left behind
        assert_eq!(fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn group_or_world_readable_refused_with_fix_hint() {
        let d = tmpdir("secret2");
        let p = d.join("secret");
        load_or_create(&p).unwrap();
        for mode in [0o640, 0o604, 0o644, 0o660, 0o777] {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            let e = load_or_create(&p).unwrap_err();
            assert!(
                matches!(e, SecretError::InsecurePermissions { .. }),
                "{mode:o}"
            );
            assert!(e.to_string().contains("chmod 600"));
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            load_or_create(&p).is_ok(),
            "read-only for the owner is fine"
        );
    }

    #[test]
    fn malformed_is_refused_not_overwritten() {
        let d = tmpdir("secret3");
        let p = d.join("secret");
        for bad in ["", "hello", &"zz".repeat(32), &"ab".repeat(31)] {
            fs::write(&p, bad).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(matches!(
                load_or_create(&p),
                Err(SecretError::Malformed { .. })
            ));
            assert_eq!(fs::read_to_string(&p).unwrap(), bad, "left untouched");
        }
    }

    #[test]
    fn directory_is_not_a_secret() {
        let d = tmpdir("secret4");
        assert!(load_or_create(&d).is_err());
    }

    #[test]
    fn concurrent_first_start_agrees() {
        let d = tmpdir("secret5");
        let p = d.join("secret");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || load_or_create(&p).unwrap())
            })
            .collect();
        let all: Vec<[u8; 32]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(all.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
    }
}
