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
from collections import OrderedDict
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
        max_used: int = 200_000,
    ):
        self.secret = secret or secrets.token_bytes(32)
        self.difficulty = difficulty
        self.ttl = ttl
        self.clock = clock
        self.max_used = max_used
        self._used: "OrderedDict[str, float]" = OrderedDict()  # replay protection (by signature)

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
    # A pass is held by the browser that solved the puzzle (other browsers behind the same IP don't
    # get it automatically) and is bound to that client's IP group, so it can't be reused from
    # elsewhere. It expires, and it is stateless (nothing stored server-side).
    # Note: the secret is random per process unless one is passed in. Several workers, or a
    # restart, need a shared persistent secret, otherwise they reject each other's tokens.

    def issue_pass(self, key: str, ttl: float = 24 * 3600) -> str:
        expires = int(self.clock() + ttl)
        rand = secrets.token_hex(8)
        return f"{expires}.{rand}.{self._sign(f'pass|{key}|{expires}|{rand}')}"

    def verify_pass(self, key: str, token: str) -> bool:
        if not _plain(token, 80):
            return False
        parts = token.split(".")
        if len(parts) != 3 or not parts[0].isdigit():
            return False
        expires_s, rand, sig = parts
        expires = int(expires_s)
        if str(expires) != expires_s or expires < self.clock():
            return False  # non-canonical or expired
        return hmac.compare_digest(sig.encode(), self._sign(f"pass|{key}|{expires}|{rand}").encode())

    def verify(self, addr: str, token: str, nonce: str) -> bool:
        return self.verify_key(client_key(addr), token, nonce)

    def verify_key(self, key: str, token: str, nonce: str) -> bool:
        if not _plain(token, 100) or not _plain(nonce, 32):
            return False
        parts = token.split(".")
        if len(parts) != 4 or not parts[0].isdigit() or not parts[1].isdigit():
            return False
        expires_s, diff_s, rand, sig = parts
        expires, diff = int(expires_s), int(diff_s)
        if f"{expires}.{diff}.{rand}.{sig}" != token:
            return False  # only the exact canonical form is accepted (no "0012" variants)
        now = self.clock()
        if expires < now:
            return False
        if not hmac.compare_digest(sig.encode(), self._sign(f"{key}|{expires}|{diff}|{rand}").encode()):
            return False  # forged, or issued to another client
        if sig in self._used:
            return False  # replayed
        digest = hashlib.sha256(f"{token}:{nonce}".encode()).digest()
        if _leading_zero_bits(digest) < diff:
            return False
        # Replay table: ordered by insertion; tokens share one TTL, so the oldest expire first.
        self._used[sig] = expires
        while self._used:
            oldest_sig, oldest_exp = next(iter(self._used.items()))
            if oldest_exp >= now and len(self._used) <= self.max_used:
                break
            self._used.popitem(last=False)
        return True


def _plain(value: str, max_len: int) -> bool:
    """Client-supplied strings must be short printable ASCII (never crash on odd input)."""
    return isinstance(value, str) and 0 < len(value) <= max_len and value.isascii() and value.isprintable()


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
