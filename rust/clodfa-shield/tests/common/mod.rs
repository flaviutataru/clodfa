#![allow(dead_code)]
use std::path::PathBuf;

pub fn tmpdir(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    getrandom::getrandom(&mut r).unwrap();
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let d = std::env::temp_dir().join(format!("clodfa-it-{name}-{hex}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}
