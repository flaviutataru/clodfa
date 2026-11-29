"""Light proof-of-work challenge for browsers on first contact.

The server issues a stateless, HMAC-signed challenge. The browser (small JS) finds a nonce so that
sha256(challenge + nonce) starts with `difficulty` zero bits. Real visitors don't notice
(milliseconds); dumb bots that don't run JS never pass. It's a speed bump, not a wall: the shield's
drop/ban stages stay behind it.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Callable, Optional

from .trust import client_key


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        return bits + (8 - byte.bit_length())
    return bits


class Challenger:
    def __init__(
        self,
        secret: Optional[bytes] = None,
        difficulty: int = 16,
        ttl: float = 120,
        clock: Callable[[], float] = time.time,
    ):
        self.secret = secret or secrets.token_bytes(32)
        self.difficulty = difficulty
        self.ttl = ttl
        self.clock = clock
        self._used: dict[str, float] = {}  # replay protection for solved challenges

    def _sign(self, payload: str) -> str:
        return hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()[:32]

    def issue(self, addr: str) -> str:
        return self.issue_key(client_key(addr))

    def issue_key(self, key: str) -> str:
        """Return a challenge token bound to the client and to an expiry time."""
        expires = int(self.clock() + self.ttl)
        rand = secrets.token_hex(8)
        payload = f"{key}|{expires}|{self.difficulty}|{rand}"
        return f"{expires}.{self.difficulty}.{rand}.{self._sign(payload)}"

    # ----- pass tokens: what the browser keeps (as a cookie) after solving a challenge -----
    # A pass is per browser, not per IP: one solved puzzle no longer unlocks a whole office or
    # mobile carrier behind the same address. It expires, and it is stateless (nothing stored).

    def issue_pass(self, key: str, ttl: float = 24 * 3600) -> str:
        expires = int(self.clock() + ttl)
        rand = secrets.token_hex(8)
        return f"{expires}.{rand}.{self._sign(f'pass|{key}|{expires}|{rand}')}"

    def verify_pass(self, key: str, token: str) -> bool:
        try:
            expires_s, rand, sig = token.split(".")
            expires = int(expires_s)
        except ValueError:
            return False
        if expires < self.clock():
            return False
        return hmac.compare_digest(sig, self._sign(f"pass|{key}|{expires}|{rand}"))

    def verify(self, addr: str, token: str, nonce: str) -> bool:
        return self.verify_key(client_key(addr), token, nonce)

    def verify_key(self, key: str, token: str, nonce: str) -> bool:
        try:
            expires_s, diff_s, rand, sig = token.split(".")
            expires, diff = int(expires_s), int(diff_s)
        except ValueError:
            return False
        now = self.clock()
        if expires < now:
            return False
        payload = f"{key}|{expires}|{diff}|{rand}"
        if not hmac.compare_digest(sig, self._sign(payload)):
            return False  # forged, or issued to another client
        if token in self._used:
            return False  # replayed
        digest = hashlib.sha256(f"{token}:{nonce}".encode()).digest()
        if _leading_zero_bits(digest) < diff:
            return False
        self._used[token] = expires
        if len(self._used) > 100_000:
            self._used = {t: e for t, e in self._used.items() if e >= now}
        return True


def solve(token: str, max_tries: int = 10_000_000) -> Optional[str]:
    """Reference solver (what the browser JS does). Used in tests."""
    diff = int(token.split(".")[1])
    for n in range(max_tries):
        if _leading_zero_bits(hashlib.sha256(f"{token}:{n}".encode()).digest()) >= diff:
            return str(n)
    return None


BROWSER_JS = """
// Clodfa shield challenge solver (runs once on first contact).
async function clodfaSolve(token) {
  const diff = parseInt(token.split('.')[1], 10);
  const enc = new TextEncoder();
  for (let n = 0; ; n++) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(token + ':' + n)));
    let bits = 0;
    for (const b of h) { if (b === 0) { bits += 8; continue; } bits += Math.clz32(b) - 24; break; }
    if (bits >= diff) return String(n);
  }
}
"""
