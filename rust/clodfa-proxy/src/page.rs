//! The challenge page: a small HTML page whose script solves the proof of work, posts the
//! answer to the verify endpoint (which sets the pass cookie) and reloads.
//!
//! The solver is the one in `shield/challenge.py` (`BROWSER_JS`), with a pure-JS SHA-256
//! instead of `crypto.subtle`: browsers only expose `crypto.subtle` on HTTPS or localhost, and a
//! synchronous hash is also much faster than one promise per attempt.
//!
//! The script is constant (the token travels in a data attribute), so it is served as a
//! separate, content-addressed file, `/__clodfa/solver.<hash>.js`, cached by browsers for a
//! year (`immutable`), with Subresource Integrity on the tag. The page itself is about 0.7 KB,
//! so a challenge costs about 1 KB on the wire instead of 3.4 KB. A plain `/__clodfa/solver.js`
//! (ETag, one day) exists for anyone linking to it by name.

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const VERIFY_PATH: &str = "/__clodfa/verify";
/// The un-hashed name (revalidated with an ETag).
pub const SOLVER_PLAIN_PATH: &str = "/__clodfa/solver.js";

const SCRIPT: &str = r#"(function(){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var W=new Array(64);
function sha(s){
var n=s.length,nw=(((n+8)>>6)+1)*16,m=new Array(nw).fill(0),i,j;
for(i=0;i<n;i++)m[i>>2]|=(s.charCodeAt(i)&255)<<(24-(i&3)*8);
m[n>>2]|=0x80<<(24-(n&3)*8);m[nw-1]=n*8;
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
for(j=0;j<nw;j+=16){
var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(i=0;i<64;i++){
if(i<16)W[i]=m[j+i]|0;else{var x=W[i-15],y=W[i-2];
W[i]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[i-7]+W[i-16])|0;}
var t1=(h+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[i]+W[i])|0;
var t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&b)^(a&c)^(b&c)))|0;
h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;}
return H;}
function zeros(H){var b=0;for(var i=0;i<8;i++){if(H[i]===0){b+=32;continue;}return b+Math.clz32(H[i]);}return b;}
var msg=document.getElementById('m');
function fail(){msg.textContent='Verification failed. Please reload the page to try again.';}
var t=document.documentElement.getAttribute('data-t'),diff=parseInt(t.split('.')[1],10),n=0;
function step(){
var end=n+20000;
for(;n<end;n++){if(zeros(sha(t+':'+n))>=diff){send(String(n));return;}}
setTimeout(step,0);}
function send(nonce){
fetch('/__clodfa/verify',{method:'POST',credentials:'same-origin',
headers:{'Content-Type':'application/x-www-form-urlencoded'},
body:'token='+encodeURIComponent(t)+'&nonce='+nonce}).then(function(r){
if(r.ok){location.reload();}else{fail();}},fail);}
step();
})();"#;

/// The solver script, served as a file.
pub fn solver_js() -> &'static str {
    SCRIPT
}

struct SolverMeta {
    path: String,
    etag: String,
    integrity: String,
}

/// Only same-origin scripts (the tag also carries SRI), only same-origin fetches. Kept compact:
/// every byte here is paid on each challenge.
const CSP: &str = "default-src 'none';script-src 'self';connect-src 'self';style-src 'unsafe-inline';base-uri 'none';form-action 'none';frame-ancestors 'none'";

fn meta() -> &'static SolverMeta {
    static M: OnceLock<SolverMeta> = OnceLock::new();
    M.get_or_init(|| {
        let digest = Sha256::digest(SCRIPT.as_bytes());
        let hexd: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = base64(&digest);
        SolverMeta {
            path: format!("/__clodfa/solver.{}.js", &hexd[..16]),
            etag: format!("\"{}\"", &hexd[..32]),
            integrity: format!("sha256-{b64}"),
        }
    })
}

/// `/__clodfa/solver.<first 16 hex of its SHA-256>.js`: a new script gets a new name, so the
/// old one can be cached forever.
pub fn solver_path() -> &'static str {
    &meta().path
}

pub fn solver_etag() -> &'static str {
    &meta().etag
}

/// Content-Security-Policy for the challenge page.
pub fn csp() -> &'static str {
    CSP
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The page for one challenge token. The token is generated by the shield (digits, hex and
/// dots), but it is still attribute-escaped.
pub fn challenge_page(token: &str) -> String {
    let token: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    format!(
        concat!(
            r#"<!doctype html><html lang="en" data-t="{token}"><meta charset="utf-8">"#,
            r#"<meta name="viewport" content="width=device-width,initial-scale=1">"#,
            r#"<title>One moment</title><script src="{src}" integrity="{sri}" defer></script>"#,
            r#"<body style="font:16px/1.5 system-ui;text-align:center;margin:20vh 1em">"#,
            r#"<p id="m">Checking your browser, this takes about a second&hellip;</p>"#,
            r#"<noscript>This site checks that visitors use a web browser. Please enable JavaScript and reload.</noscript>"#,
            "\n"
        ),
        token = token,
        src = solver_path(),
        sri = meta().integrity,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn page_embeds_token_and_hashed_script() {
        let p = challenge_page("1700.8.abcdef.0123\"><script>");
        assert!(p.contains(r#"data-t="1700.8.abcdef.0123script""#));
        assert!(!p.contains(SCRIPT), "solver served separately");
        assert!(p.contains(solver_path()) && p.contains("integrity=\"sha256-"));
        assert!(SCRIPT.contains(VERIFY_PATH));
        assert!(csp().contains("script-src 'self';"));
        assert!(solver_path().starts_with("/__clodfa/solver.") && solver_path().ends_with(".js"));
        assert_eq!(solver_path().len(), "/__clodfa/solver..js".len() + 16);
        assert!(p.len() < 800, "page body {} bytes", p.len());
        assert!(csp().contains("connect-src 'self'"));
        assert!(!csp().contains("script-src 'unsafe-inline'"));
    }

    /// The JS solver, run in Node when it is installed, must find nonces the Rust verifier
    /// accepts (same hash, same bit counting).
    #[test]
    fn js_solver_matches_rust_when_node_is_available() {
        use std::process::Command;
        if Command::new("node").arg("--version").output().is_err() {
            eprintln!("node not installed: skipping JS solver check");
            return;
        }
        let token = "1700000000.12.0011223344556677.00112233445566778899aabbccddeeff";
        // Minimal DOM stand-ins; `fetch` captures the posted nonce and prints it.
        let harness = format!(
            "var out=null;var document={{documentElement:{{getAttribute:function(){{return '{token}';}}}},getElementById:function(){{return {{}};}}}};\
             var location={{reload:function(){{}}}};\
             function fetch(u,o){{console.log(o.body);return {{then:function(){{}}}};}}\
             function setTimeout(f){{f();}}\n{SCRIPT}"
        );
        let out = Command::new("node")
            .arg("-e")
            .arg(&harness)
            .output()
            .unwrap();
        let body = String::from_utf8_lossy(&out.stdout);
        let nonce = body
            .trim()
            .rsplit("nonce=")
            .next()
            .expect("JS posted a nonce")
            .to_string();
        let mut h = Sha256::new();
        h.update(format!("{token}:{nonce}").as_bytes());
        let bits = clodfa_shield::challenge::leading_zero_bits(&h.finalize());
        assert!(bits >= 12, "nonce {nonce} gives {bits} bits; output {body}");
        assert_eq!(
            Some(nonce),
            clodfa_shield::challenge::solve(token),
            "first nonce found"
        );
    }
}
