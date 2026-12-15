"""Unit tests for verifier.py. Run: python3 -m unittest -v test_verifier"""
import base64
import http.client
import json
import os
import subprocess
import sys
import threading
import time
import unittest

os.environ["AUTH_EXPECTED_AUDIENCE"] = "mqtt.example.org"
import verifier  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

AUD = "mqtt.example.org"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def keypair():
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex().upper()
    return k, pub


def token(key, pub, aud=AUD, exp_in=3600, header=None, payload=None, iat=None):
    h = b64(json.dumps(header if header is not None else {"alg": "Ed25519", "typ": "JWT"}).encode())
    body = {"publicKey": pub, "iat": iat if iat is not None else int(time.time()), "aud": aud}
    if exp_in is not None:
        body["exp"] = int(time.time()) + exp_in
    p = b64(json.dumps(payload if payload is not None else body).encode())
    return f"{h}.{p}." + key.sign(f"{h}.{p}".encode()).hex()


class Evaluate(unittest.TestCase):
    def setUp(self):
        self.key, self.pub = keypair()
        self.user = "v1_" + self.pub

    def check(self, password, expected, user=None):
        result, extras, reason = verifier.evaluate(self.user if user is None else user, password)
        self.assertEqual(result, expected, reason)
        return extras

    def test_valid_token_allows_own_subtree_only(self):
        acl = self.check(token(self.key, self.pub), "allow")["acl"]
        self.assertEqual(acl[0]["topic"], f"meshcore/+/{self.pub}/#")
        self.assertEqual(acl[1]["topic"], f"meshcore/+/{self.pub.lower()}/#")
        self.assertEqual(acl[-1], {"permission": "deny", "action": "all", "topic": "#"})

    def test_lowercase_username_key(self):
        self.check(token(self.key, self.pub), "allow", user="v1_" + self.pub.lower())

    def test_token_without_exp_allowed_without_expire_at(self):
        self.assertNotIn("expire_at", self.check(token(self.key, self.pub, exp_in=None), "allow"))

    def test_expire_at_returned(self):
        self.assertIn("expire_at", self.check(token(self.key, self.pub), "allow"))

    def test_expired(self):
        self.check(token(self.key, self.pub, exp_in=-10), "deny")

    def test_wrong_audience(self):
        self.check(token(self.key, self.pub, aud="other.example.org"), "deny")

    def test_missing_audience(self):
        self.check(token(self.key, self.pub, aud=None), "deny")

    def test_tampered_signature(self):
        t = token(self.key, self.pub)
        self.check(t[:-2] + ("00" if t[-2:] != "00" else "11"), "deny")

    def test_signed_by_other_key(self):
        other, _ = keypair()
        self.check(token(other, self.pub), "deny")

    def test_payload_key_differs_from_username(self):
        other, other_pub = keypair()
        self.check(token(other, other_pub), "deny")

    def test_iat_in_future(self):
        self.check(token(self.key, self.pub, iat=int(time.time()) + 3600), "deny")

    def test_non_numeric_and_huge_iat(self):
        self.check(token(self.key, self.pub, iat="soon"), "deny")
        self.check(token(self.key, self.pub, iat=10**400), "deny")

    def test_non_object_header_and_payload(self):
        self.check(token(self.key, self.pub, header=["Ed25519"]), "deny")
        self.check(token(self.key, self.pub, payload="x"), "deny")
        self.check(token(self.key, self.pub, payload=[1, 2]), "deny")

    def test_publickey_not_string(self):
        self.check(token(self.key, self.pub, payload={"publicKey": 5, "iat": int(time.time()), "aud": AUD}), "deny")

    def test_bad_header_alg(self):
        self.check(token(self.key, self.pub, header={"alg": "none", "typ": "JWT"}), "deny")

    def test_garbage_tokens(self):
        for t in ("", "a.b", "a.b.c", "....", "x" * 5000):
            self.check(t, "deny")

    def test_malformed_v1_username_is_denied_not_ignored(self):
        for u in ("v1_", "v1_abc", "v1_" + "G" * 64, "v1_ " + self.pub, "V1_" + self.pub):
            self.check("x.y.z", "deny", user=u)

    def test_non_meshcore_usernames_ignored(self):
        for u in ("beanfield", "corescope", "", "v1", "xv1_" + self.pub):
            self.check("whatever", "ignore", user=u)


class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = verifier.ThreadingHTTPServer(("127.0.0.1", 0), verifier.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def post(self, body: bytes, path="/auth"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("POST", path, body, {"content-type": "application/json"})
        r = c.getresponse()
        return r.status, r.read()

    def test_allow_over_http(self):
        key, pub = keypair()
        status, body = self.post(json.dumps({"username": "v1_" + pub, "password": token(key, pub), "clientid": "x"}).encode())
        self.assertEqual((status, json.loads(body)["result"]), (200, "allow"))

    def test_non_object_bodies_rejected(self):
        for b in (b"[1,2]", b"5", b'"s"', b"null"):
            self.assertEqual(self.post(b)[0], 400, b)

    def test_wrong_types_in_body(self):
        status, body = self.post(json.dumps({"username": ["v1_"], "password": {"a": 1}}).encode())
        self.assertEqual((status, json.loads(body)["result"]), (200, "ignore"))

    def test_oversized_body_rejected(self):
        self.assertEqual(self.post(b"{" + b" " * (verifier.MAX_BODY + 1) + b"}")[0], 413)

    def test_healthz(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/healthz")
        self.assertEqual(c.getresponse().status, 200)


class Startup(unittest.TestCase):
    def test_empty_audience_refuses_to_start(self):
        here = os.path.dirname(os.path.abspath(__file__))
        for aud in ("", "   "):
            env = dict(os.environ, AUTH_EXPECTED_AUDIENCE=aud)
            r = subprocess.run([sys.executable, "-c", "import verifier"], cwd=here, env=env, capture_output=True, timeout=30)
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
