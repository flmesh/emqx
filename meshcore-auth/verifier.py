#!/usr/bin/env python3
"""EMQX HTTP-authenticator backend for MeshCore observer tokens.

Implements the token scheme used by the MeshCore ecosystem (michaelhart/meshcore-mqtt-broker
and @michaelhart/meshcore-decoder createAuthToken/verifyAuthToken), transcribed from source
on 2026-09-10 rather than from memory. The load-bearing details, every one of which differs
from a standard JWT:

  username   "v1_" + 64-hex public key (case-insensitive; compared uppercased)
  password   header "." payload "." signature
  header     base64url({"alg":"Ed25519","typ":"JWT"}), no padding
  payload    base64url(JSON) with publicKey (UPPERCASE hex), iat, optional exp, optional aud
  signature  Ed25519 over the ASCII bytes of "<header>.<payload>", encoded as HEX --
             NOT base64url. A stock JWT library rejects every real token on this alone.
  verify     with the 32-byte public key taken from the USERNAME; the token is self-signed,
             so possession of the private key is the whole credential.

Response contract is EMQX's HTTP authenticator: HTTP 200 + JSON {"result": allow|deny|ignore,
"acl": [...], "expire_at": <unix>}. A 5xx makes EMQX treat the result as ignore, so if this
service is broken the chain falls through to default-deny rather than erroring open.

    ignore  -> not a MeshCore-shaped client at all; not our business
    deny    -> IS MeshCore-shaped, and the token is bad
"""
import base64
import json
import logging
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

EXPECTED_AUD = os.environ["AUTH_EXPECTED_AUDIENCE"]          # e.g. mqtt.areyoumeshingwith.us -- REQUIRED
CLOCK_SKEW_S = int(os.environ.get("CLOCK_SKEW_S", "300"))      # tolerate iat slightly in the future
LISTEN_PORT = int(os.environ.get("PORT", "8080"))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("meshcore-auth")

HEX64 = re.compile(r"^[0-9A-F]{64}$")


def b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def evaluate(username: str, password: str) -> tuple[str, dict, str]:
    """Return (result, extras, reason). reason is for logs only."""
    # ---- is this even a MeshCore client? -----------------------------------------------
    if not username or not username.startswith("v1_"):
        return "ignore", {}, "not v1_ username"
    pub_hex = username[3:].strip().upper()
    if not HEX64.match(pub_hex):
        return "ignore", {}, "username not v1_<64hex>"

    # ---- from here on it IS MeshCore-shaped; failures are explicit denies -------------
    parts = (password or "").split(".")
    if len(parts) != 3:
        return "deny", {}, "token not 3 parts"
    h_enc, p_enc, sig_hex = parts

    try:
        header = json.loads(b64url_decode(h_enc))
        payload = json.loads(b64url_decode(p_enc))
    except Exception:
        return "deny", {}, "header/payload not decodable"

    if header.get("alg") != "Ed25519" or header.get("typ") != "JWT":
        return "deny", {}, f"bad header {header}"

    if not payload.get("publicKey") or not payload.get("iat"):
        return "deny", {}, "missing publicKey/iat"
    if str(payload["publicKey"]).upper() != pub_hex:
        return "deny", {}, "payload.publicKey != username key"

    now = int(time.time())
    try:
        iat = int(payload["iat"])
    except (TypeError, ValueError):
        return "deny", {}, "iat not an int"
    if iat > now + CLOCK_SKEW_S:
        return "deny", {}, "iat in the future"

    exp = payload.get("exp")
    if exp is not None:
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            return "deny", {}, "exp not an int"
        if now > exp:
            return "deny", {}, "expired"

    # Audience is REQUIRED here (the reference makes it optional). It is what stops a
    # token minted for someone else's broker being replayed against this one.
    if payload.get("aud") != EXPECTED_AUD:
        return "deny", {}, f"aud {payload.get('aud')!r} != {EXPECTED_AUD!r}"

    # ---- the signature ------------------------------------------------------------------
    try:
        sig = bytes.fromhex(sig_hex)                     # hex, per the reference, not base64url
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        key.verify(sig, f"{h_enc}.{p_enc}".encode("ascii"))
    except (ValueError, InvalidSignature):
        return "deny", {}, "signature invalid"

    # ---- authorisation: this key may only speak under its own topic subtree ------------
    # Topic form from the reference broker: meshcore/{IATA}/{PUBLIC_KEY}/{subtopic}.
    # EMQX topic matching is case-sensitive and clients differ on key case, so both are
    # allowed. Everything else is explicitly denied so no later authorizer widens it.
    acl = []
    for k in (pub_hex, pub_hex.lower()):
        acl.append({"permission": "allow", "action": "all", "topic": f"meshcore/+/{k}/#"})
    acl.append({"permission": "deny", "action": "all", "topic": "#"})

    extras = {"acl": acl}
    if exp is not None:
        extras["expire_at"] = exp                        # EMQX forces re-auth at token expiry
    return "allow", extras, "ok"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):                           # quiet the default access log
        pass

    def _json(self, code: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            return self._json(200, {"ok": True, "aud": EXPECTED_AUD})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/auth":
            return self._json(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "bad json"})
        username = req.get("username") or ""
        result, extras, reason = evaluate(username, req.get("password") or "")
        short = (username[3:11] if username.startswith("v1_") else username)[:12]
        # %r escapes control characters, so client-supplied values cannot forge log lines.
        log.info("%s user=%r clientid=%r reason=%r", result.upper(), short, str(req.get("clientid"))[:64], reason[:200])
        self._json(200, {"result": result, **extras})


if __name__ == "__main__":
    log.info("meshcore-auth verifier listening on :%d, aud=%s", LISTEN_PORT, EXPECTED_AUD)
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()
