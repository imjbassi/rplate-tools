"""Tests for the rplate web app's LAN lock, headers, TLS and Reviver client safety.

    python3 -m unittest discover -s tests -v

No Reviver account, network, Bluetooth adapter or certificate authority is needed.
"""
from __future__ import annotations

import http.client
import json
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app  # noqa: E402
from reviver import Reviver, ReviverError  # noqa: E402
from reviver import api as reviver_api  # noqa: E402

FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class FakeReviver:
    """Just enough of Reviver for the HTTP handlers, with no network."""

    def __init__(self):
        self.logged_in = False
        self.login_calls = 0
        self.preview_args = None

    def login(self, email, password):
        self.login_calls += 1
        if password != "correct horse":
            raise ReviverError("That email or password did not work.", 401)
        self.logged_in = True

    def logout(self):
        self.logged_in = False

    def me(self):
        return {"firstName": "Test", "lastName": "User", "email": "test@example.com"}

    def plates(self):
        return []

    def find_plate(self, serial):
        return {"serial": "S1", "vehicleId": "V1", "companyId": "C1"}

    def customization(self, serial):
        return {"backgroundColor": "REVIVER_BLACK", "bannerId": 7, "logoId": None}

    def preview(self, serial, background, banner_id, logo_id):
        assert isinstance(banner_id, int), f"bannerId reached Reviver as {banner_id!r}"
        self.preview_args = (serial, background, banner_id, logo_id)
        return b"\x89PNG\r\n\x1a\n", "image/png"


class TestServer:
    """http.server on loopback, optionally wrapped in TLS with a throwaway certificate."""

    def __init__(self, lan: bool, tls: bool = False, tmp: Path | None = None):
        self.httpd = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        self.port = self.httpd.server_address[1]
        if tls:
            cert, key = app.ensure_cert("127.0.0.1", tmp)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(cert), str(key))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def reset(lan: bool, port: int, code: str = "abcd1234") -> None:
    app.CFG.update(
        lan=lan, hosts=app.allowed_hosts(port, lan), verbose=False,
        unlock_code=code if lan else None,
        unlock_code_expires=(time.time() + 600) if lan else 0.0,
        sessions={}, unlock_fails=0, unlock_lock_until=0.0, login_fails=[])


def request(port: int, method: str, path: str, body=None, headers=None, host=None, tls: bool = False):
    h = dict(headers or {})
    if host is not None:
        h["Host"] = host
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        body = body.encode("utf-8")
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=15, context=ctx)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    conn.request(method, path, body=body, headers=h)
    r = conn.getresponse()
    data = r.read()
    out_headers = {k.lower(): v for k, v in r.getheaders()}
    conn.close()
    return r.status, out_headers, data


def post_code(port: int, code: str, tls: bool = False):
    return request(port, "POST", "/unlock", body=f"code={code}", headers=FORM, tls=tls)


class LanLockTests(unittest.TestCase):
    def setUp(self):
        self.reviver = FakeReviver()
        app.R = self.reviver
        self.server = TestServer(lan=True)
        self.server.__enter__()
        self.port = self.server.port
        reset(True, self.port)

    def tearDown(self):
        self.server.__exit__(None, None, None)
        app.R = None

    def test_gate_exchanges_a_single_use_code_for_a_secure_session_cookie(self):
        port = self.port
        status, headers, body = request(port, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'action="/unlock"', body)
        self.assertIn(b'name="code"', body)
        self.assertNotIn(b"?key=", body)
        self.assertEqual(headers["content-security-policy"], app.CSP)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertNotIn("set-cookie", headers)

        # API and assets are closed until the code is exchanged.
        status, _, body = request(port, "GET", "/api/session", headers={"X-RPlate": "1"})
        self.assertEqual(status, 401)
        self.assertTrue(json.loads(body)["lockedOut"])
        self.assertEqual(request(port, "GET", "/app.js")[0], 403)

        # A wrong code gives an error page and no cookie.
        status, headers, body = post_code(port, "nope")
        self.assertEqual(status, 401)
        self.assertIn(b"not right", body)
        self.assertNotIn("set-cookie", headers)

        # The code is accepted case-insensitively and with the dash, then used up.
        status, headers, _ = post_code(port, "ABCD-1234")
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], "/")
        cookie = headers["set-cookie"]
        self.assertTrue(cookie.startswith("rplate_session="))
        for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, cookie)
        self.assertNotIn("abcd1234", cookie.lower())
        token = cookie.split(";", 1)[0].split("=", 1)[1]
        self.assertIsNone(app.CFG["unlock_code"])

        # Same code again: refused, and it cannot mint another session.
        status, headers, _ = post_code(port, "abcd1234")
        self.assertIn(status, (401, 403))
        self.assertNotIn("set-cookie", headers)

        # The session cookie opens the page and, with the app header, the API.
        ck = f"rplate_session={token}"
        status, headers, body = request(port, "GET", "/", headers={"Cookie": ck})
        self.assertEqual(status, 200)
        self.assertIn(b"/app.js", body)
        self.assertNotIn(b'action="/unlock"', body)
        self.assertEqual(headers["content-security-policy"], app.CSP)
        self.assertEqual(request(port, "GET", "/api/session", headers={"Cookie": ck})[0], 403)
        status, _, body = request(port, "GET", "/api/session",
                                  headers={"Cookie": ck, "X-RPlate": "1"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"loggedIn": False})

        # An expired session is refused and the gate returns.
        app.CFG["sessions"][token] = time.time() - 1
        status, _, body = request(port, "GET", "/", headers={"Cookie": ck})
        self.assertEqual(status, 200)
        self.assertIn(b'action="/unlock"', body)

    def test_wrong_host_is_refused(self):
        status, _, _ = request(self.port, "GET", "/", host="evil.example")
        self.assertEqual(status, 403)
        status, _, _ = post_code(self.port, "abcd1234")
        self.assertEqual(status, 303)  # the real host still works after the refused one

    def test_unlock_is_throttled(self):
        statuses = [post_code(self.port, "00000000")[0] for _ in range(5)]
        self.assertEqual(statuses, [401, 401, 401, 401, 429])
        status, headers, _ = post_code(self.port, "abcd1234")
        self.assertEqual(status, 429)
        self.assertNotIn("set-cookie", headers)
        self.assertEqual(app.CFG["sessions"], {})
        app.CFG["unlock_lock_until"] = 0.0  # lock elapsed
        status, headers, _ = post_code(self.port, "abcd1234")
        self.assertEqual(status, 303)
        self.assertIn("set-cookie", headers)

    def test_expired_code_is_refused(self):
        app.CFG["unlock_code_expires"] = time.time() - 1
        status, headers, body = post_code(self.port, "abcd1234")
        self.assertEqual(status, 403)
        self.assertIn(b"expired", body)
        self.assertIsNone(app.CFG["unlock_code"])
        self.assertNotIn("set-cookie", headers)

    def test_preview_banner_id_is_sent_as_an_integer(self):
        # Set up a known session directly, then call the API.
        token = "test-session"
        app.CFG["sessions"][token] = time.time() + 60
        ck = {"Cookie": f"rplate_session={token}", "X-RPlate": "1"}
        status, _, body = request(self.port, "POST", "/api/preview",
                                  body={"serial": "S1", "bannerId": "7"}, headers=ck)
        self.assertEqual(status, 200, body)
        self.assertEqual(self.reviver.preview_args, ("S1", "REVIVER_BLACK", 7, None))
        status, _, body = request(self.port, "POST", "/api/preview",
                                  body={"serial": "S1", "bannerId": True}, headers=ck)
        self.assertEqual(status, 400, body)
        self.assertIn(b"bannerId", body)


class TlsTests(unittest.TestCase):
    def test_self_signed_certificate_covers_localhost_and_lan_and_serves_https(self):
        from cryptography import x509

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cert_path, key_path = app.ensure_cert("127.0.0.1", tmp_path)
            self.assertTrue(cert_path.is_file())
            self.assertTrue(key_path.is_file())
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            self.assertEqual(cert.subject, cert.issuer)  # self-signed
            self.assertGreater(cert.not_valid_after_utc.timestamp(), time.time() + 300 * 86400)
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertIn("localhost", san.get_values_for_type(x509.DNSName))
            self.assertIn("127.0.0.1", [str(ip) for ip in san.get_values_for_type(x509.IPAddress)])
            # Reused while valid and covering the same addresses.
            again, _ = app.ensure_cert("127.0.0.1", tmp_path)
            self.assertEqual(again.read_bytes(), cert_path.read_bytes())

            app.R = FakeReviver()
            with TestServer(lan=True, tls=True, tmp=tmp_path) as server:
                reset(True, server.port)
                status, headers, _ = request(server.port, "GET", "/", tls=True)
                self.assertEqual(status, 200)
                status, headers, _ = request(server.port, "POST", "/unlock",
                                             body="code=abcd1234", headers=FORM, tls=True)
                self.assertEqual(status, 303)
                self.assertIn("Secure", headers["set-cookie"])
            app.R = None


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        self.reviver = FakeReviver()
        app.R = self.reviver
        self.server = TestServer(lan=False)
        self.server.__enter__()
        self.port = self.server.port
        reset(False, self.port)

    def tearDown(self):
        self.server.__exit__(None, None, None)
        app.R = None

    def test_app_assets_are_self_hosted_and_csp_has_no_cdn(self):
        status, headers, body = request(self.port, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"/app.js", body)
        self.assertIn(b"through this local app to Reviver", body)
        csp = headers["content-security-policy"]
        self.assertEqual(csp, app.CSP)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("cdnjs", csp)
        self.assertNotIn("unsafe-inline'", csp.split("script-src", 1)[1].split(";", 1)[0])
        status, _, body = request(self.port, "GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn(b"/vendor/leaflet/leaflet.js", body)
        self.assertNotIn(b"cdnjs", body)
        status, _, body = request(self.port, "GET", "/vendor/leaflet/leaflet.js")
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 100_000)
        self.assertIn(b"Leaflet 1.9.4", body)
        self.assertEqual(request(self.port, "GET", "/vendor/leaflet/LICENSE")[0], 200)
        self.assertEqual(request(self.port, "GET", "/../app.py")[0], 404)
        self.assertEqual(request(self.port, "GET", "/", host="evil.example")[0], 403)

    def test_login_throttles_after_ten_failures(self):
        headers = {"X-RPlate": "1"}
        for i in range(10):
            status, _, body = request(self.port, "POST", "/api/login",
                                      body={"email": "a@b.co", "password": "wrong"}, headers=headers)
            self.assertEqual(status, 401, (i, body))
        status, _, _ = request(self.port, "POST", "/api/login",
                               body={"email": "a@b.co", "password": "wrong"}, headers=headers)
        self.assertEqual(status, 429)
        self.assertEqual(self.reviver.login_calls, 10)
        app.CFG["login_fails"].clear()
        status, _, body = request(self.port, "POST", "/api/login",
                                  body={"email": "a@b.co", "password": "correct horse"}, headers=headers)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["loggedIn"])
        self.assertEqual(app.CFG["login_fails"], [])


class ClientSafetyTests(unittest.TestCase):
    def test_base_url_must_be_https(self):
        self.assertEqual(reviver_api._https_base("https://example.test/"), "https://example.test")
        for bad in ("http://example.test", "ftp://example.test", "https://", ""):
            with self.assertRaises(ReviverError):
                reviver_api._https_base(bad)

    def test_non_json_login_response_is_a_clean_502(self):
        class Resp:
            def json(self):
                raise ValueError("not json")

        with self.assertRaises(ReviverError) as cm:
            reviver_api._json_or_error(Resp(), "not JSON")
        self.assertEqual(cm.exception.status, 502)

    def test_customization_compares_numeric_ids_not_strings(self):
        r = Reviver.__new__(Reviver)
        cur = {"backgroundColor": "REVIVER_BLACK", "bannerId": "5", "logoId": "3",
               "customization": {"backgroundCustomizable": True, "bannerCustomizable": True,
                                 "logoCustomizable": True}}
        r.customization = lambda serial: dict(cur)
        r.banners = lambda serial: {"featured": [{"id": 5}, {"id": 6}]}
        r.logos = lambda serial: {"featured": [{"id": 3}, {"id": 4}]}
        calls = []
        r.post = lambda *a, **k: calls.append(a)
        res = r.customize("S", banner_id=5, logo_id=3)
        self.assertEqual(calls, [])
        self.assertEqual(res["changed"], {})
        res = r.customize("S", banner_id=6)
        self.assertEqual(len(calls), 1)
        self.assertEqual(res["changed"]["bannerId"], ("5", 6))
        with self.assertRaises(ReviverError):
            r.plan_customization("S", banner_id=999)
        with self.assertRaises(ReviverError):
            r.plan_customization("S", banner_id="not-a-number")

    def test_int_coercion_rejects_bools_and_fractions(self):
        self.assertEqual(app._int("5", "x"), 5)
        self.assertEqual(app._int(5, "x"), 5)
        for bad in (True, False, "x", None, 1.5, "", []):
            with self.assertRaises(ReviverError):
                app._int(bad, "x")


if __name__ == "__main__":
    unittest.main()
