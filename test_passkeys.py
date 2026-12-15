import hashlib
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from webauthn.helpers import bytes_to_base64url as enc

import app

ORIGIN = "https://example.org"


def digest(value):
    return hashlib.sha256(value).digest()


class PasskeyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in [patch.object(app, "DB_PATH", Path(tmp.name) / "test.db"),
                  patch.dict(os.environ, APP_BASE_URL=ORIGIN)]:
            p.start()
            self.addCleanup(p.stop)
        app.init_db()
        self.db = app.get_db()
        self.addCleanup(self.db.close)
        self.db.execute("INSERT INTO users(id,email,password_hash,name,created_at) VALUES(1,?,?,?,?)",
                        ("owner@example.org", app.pwd_context.hash("example"), "Owner", "2026-01-01"))
        self.db.commit()
        self.client = TestClient(app.app, base_url=ORIGIN, follow_redirects=False)
        self.addCleanup(self.client.close)
        self.page("login")
        self.client.post("/login", data=dict(email="owner@example.org", password="example", csrf_token=self.token))
        self.page("profile")
        self.secret = app.generate_totp_secret()
        self.db.execute("UPDATE users SET mfa_enabled=1,totp_enabled=1,totp_secret=?", (self.secret,))
        self.db.commit()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = os.urandom(32)

    def page(self, name):
        page = self.client.get("/" + name)
        self.assertEqual(page.status_code, 200, page.text[:150])
        self.token = re.search('data-token="([^"]+)"', page.text)[1]

    def post(self, action, data, expected=200):
        r = self.client.post("/passkeys/" + action, json=data,
                             headers={"Origin": ORIGIN, "X-CSRF-Token": self.token})
        self.assertEqual(r.status_code, expected, r.text)
        return r.json()

    def auth(self):
        return dict(label="Phone", password="example", code=app._totp_code(self.secret, int(time.time())//30))

    def credential(self, options, verified=True, origin=ORIGIN):
        create = "user" in options
        client = json.dumps(dict(type="webauthn.create" if create else "webauthn.get",
                                 origin=origin, challenge=options["challenge"])).encode()
        auth = digest(b"example.org") + bytes([1 + 4*verified + 64*create]) + bytes(4)
        response = dict(clientDataJSON=enc(client))
        if create:
            self.handle = options["user"]["id"]
            p = self.key.public_key().public_numbers()
            cose = {1: 2, 3: -7, -1: 1, -2: p.x.to_bytes(32), -3: p.y.to_bytes(32)}
            auth += bytes(16) + len(self.cid).to_bytes(2) + self.cid + cbor2.dumps(cose)
            response.update(attestationObject=enc(cbor2.dumps(dict(fmt="none", attStmt={}, authData=auth))))
        else:
            sig = self.key.sign(auth + digest(client), ec.ECDSA(hashes.SHA256()))
            response.update(signature=enc(sig), authenticatorData=enc(auth), userHandle=self.handle)
        return dict(id=enc(self.cid), rawId=enc(self.cid), type="public-key", response=response)

    def enroll(self):
        self.post("finish", self.credential(self.post("add", self.auth())))
        self.client.get("/logout")
        self.page("login")

    def test_login_replay_and_removal(self):
        self.post("add", dict(password="example"), 403)
        self.enroll()
        assertion = self.credential(self.post("login", {}))
        cookie = self.client.cookies["session"]
        token = self.token
        self.post("finish", assertion)
        self.page("profile")
        self.post("remove", dict(self.auth(), id=1, password="wrong"), 403)
        self.post("remove", dict(self.auth(), id=1))
        self.client.cookies.clear()
        self.token = token
        self.client.cookies.set("session", cookie, domain="example.org", path="/")
        self.post("finish", assertion, 400)
        self.post("finish", self.credential(self.post("login", {})), 400)

    def test_reject_invalid_assertions(self):
        self.enroll()
        self.post("finish", self.credential(self.post("login", {}), verified=False), 400)
        self.post("finish", self.credential(self.post("login", {}), origin="https://other.example.org"), 400)
        self.db.execute("UPDATE users SET is_disabled=1")
        self.db.commit()
        self.post("finish", self.credential(self.post("login", {})), 403)
