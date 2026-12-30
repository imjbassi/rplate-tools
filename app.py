#!/usr/bin/env python3
"""
RPLATE web app: the Reviver app's day-to-day features in your browser.

    python3 app.py            # http://localhost:8787, this computer only
    python3 app.py --lan      # https://<lan-ip>:8787, also reachable from your phone
                              # on the same Wi-Fi, behind a one-time code exchange

It runs on your own computer and talks to Reviver's servers with your own login.
Your password is sent to Reviver once and never stored. Uses only the Python
standard library on top of requirements.txt.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import ipaddress
import json
import mimetypes
import os
import secrets
import socket
import ssl
import sys
import threading
import time
import traceback
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import requests

from reviver import NotLoggedIn, Reviver, ReviverError

WEB = Path(__file__).resolve().parent / "web"
TLS_DIR = Path(__file__).resolve().parent / ".rplate-tls"
MAX_BODY = 64 * 1024
SESSION_TTL_S = 12 * 3600
CODE_TTL_S = 30 * 60
UNLOCK_MAX_FAILS = 5
UNLOCK_LOCK_S = 60
LOGIN_WINDOW_S = 5 * 60
LOGIN_MAX_FAILS = 10
CSP = (
    "default-src 'self'; img-src 'self' blob: data: https://tile.openstreetmap.org; "
    "script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
CFG: dict = {
    "lan": False,
    "hosts": set(),
    "verbose": False,
    # LAN mode only. The one-time code is never used as a cookie or put in a URL.
    "unlock_code": None,
    "unlock_code_expires": 0.0,
    "sessions": {},
    "unlock_fails": 0,
    "unlock_lock_until": 0.0,
    "login_fails": [],
    "lock": threading.Lock(),
}
R: Reviver | None = None


# ---------- view models (only what the UI needs) ----------

def overview(serial: str | None) -> dict:
    p = R.find_plate(serial)
    plate = R.plate(p["serial"]) or {}
    veh = R.vehicle(p["vehicleId"]) or {}
    plan = R.service_plan(p["serial"])
    cust = R.customization(p["serial"]) or {}
    banner_text = None
    if cust.get("bannerId"):
        try:
            b = R.banner(cust["bannerId"]) or {}
            banner_text = b.get("text") if b.get("text") is not None else b.get("name")
        except ReviverError:
            pass
    reg = veh.get("activeRegistration") or {}
    vin = veh.get("vin") or plate.get("vin") or ""
    return {
        "plates": R.plates(),
        "plate": {
            "serial": p["serial"], "number": veh.get("plateNumber") or p["plateNumber"],
            "state": veh.get("state") or p["state"], "status": plate.get("plateStatus"),
            "model": plate.get("model"), "battery": plate.get("bb8BatteryPercentage"),
            "batteryStatus": plate.get("batteryStatus"),
            "batteryReplacement": plate.get("batteryReplacement"),
            "lastLte": plate.get("lastLteConnectionTimestamp"),
            "lastBle": plate.get("lastBleConnectionTimestamp"),
            "nextCheckIn": plate.get("nextLtePhoneHome"),
            "imageUpdated": plate.get("lastPlateImageGenerationTime"),
            "firmware": plate.get("firmwareVersionFlashed"), "powerMode": plate.get("powerModeName"),
            "network": plate.get("networkProvider"), "hardware": plate.get("hardwareBuild"),
            "servicePlan": plate.get("servicePlan"), "servicePlanStatus": plate.get("servicePlanStatus"),
        },
        "vehicle": {
            "id": p["vehicleId"], "companyId": p["companyId"], "name": veh.get("name") or p["name"],
            "year": veh.get("year") or p["year"], "make": p["make"] or veh.get("make"),
            "model": veh.get("model") or p["model"], "vinTail": vin[-6:],
            "status": veh.get("vehicleStatus"), "temporary": veh.get("hasTemporaryLicensePlate"),
            "trpExpires": veh.get("trpExpirationDate"), "expires": veh.get("expirationDate"),
            "renewalDate": veh.get("renewalDate"), "suspended": veh.get("registrationSuspended"),
            "autoRenew": veh.get("autoRenew"), "licenseType": reg.get("licenseType"),
            "leased": reg.get("leased"), "insurer": veh.get("insurerName"),
            "insuranceEnds": veh.get("insurancePolicyEndDate"),
            "stolenReported": bool(veh.get("stolenReportDetails") or veh.get("stolenVehicleRequestId")),
        },
        "plan": {"name": plan.get("name"), "messaging": plan.get("messagingEnabled"),
                 "realTime": plan.get("realTimeDataEnabled"),
                 "termMonths": veh.get("servicePlanTermMonths")},
        "look": {
            "background": cust.get("backgroundColor"), "bannerId": cust.get("bannerId"),
            "bannerText": banner_text, "bannerExpiresOn": cust.get("bannerExpiresOn"),
            "logoId": cust.get("logoId"), "flags": cust.get("customization") or {},
        },
    }


def account() -> dict:
    me = R.me() or {}
    return {"firstName": me.get("firstName"), "lastName": me.get("lastName"),
            "email": me.get("email"), "plates": R.plates()}


def location(serial: str | None) -> dict:
    p = R.find_plate(serial)
    loc = R.last_location(p["vehicleId"], p["companyId"]) or {}
    c = loc.get("coordinates") or {}
    plan = R.service_plan(p["serial"])
    return {"realTime": plan.get("realTimeDataEnabled"),
            "point": ({"lat": c.get("latitude"), "lng": c.get("longitude"),
                       "at": loc.get("timestamp") or loc.get("date") or loc.get("lastUpdated"),
                       "speed": loc.get("speed"), "address": loc.get("address")}
                      if c.get("latitude") is not None else None)}


def trips(serial: str | None, days: int) -> dict:
    p = R.find_plate(serial)
    data = R.trips(p["vehicleId"], p["companyId"], days=days, limit=50)
    keep = ("startDate", "endDate", "distance", "maxSpeed", "startAddress", "endAddress",
            "startLatitude", "startLongitude", "endLatitude", "endLongitude")
    data["trips"] = [{k: t.get(k) for k in keep} for t in data["trips"]]
    try:
        data["distanceMeters"] = R.distance_m(p["vehicleId"], days)
    except ReviverError:
        data["distanceMeters"] = None
    return data


# ---------- HTTP plumbing ----------

def gate_page(message: str = "") -> bytes:
    """The small unlock page shown before a LAN session exists. It has no script."""
    note = f'<p class="err" role="alert">{html.escape(message)}</p>' if message else ""
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"light dark\"><title>RPLATE</title><style>"
        "body{margin:0;min-height:100vh;display:grid;place-items:center;"
        "font:16px/1.5 system-ui,sans-serif;background:#f4f4f2;color:#16181d}"
        "@media(prefers-color-scheme:dark){body{background:#111317;color:#eef0f4}}"
        ".card{width:min(92vw,360px);padding:28px;border:1px solid #8884;border-radius:16px;background:Canvas}"
        "h1{font-size:20px;margin:0 0 6px}.fine{opacity:.75;font-size:14px}"
        "input{box-sizing:border-box;width:100%;padding:12px;font:inherit;letter-spacing:.12em;"
        "text-align:center;margin:14px 0;border:1px solid #8886;border-radius:10px;"
        "background:Field;color:FieldText}"
        "button{width:100%;padding:12px;font:inherit;font-weight:600;border:0;border-radius:10px;"
        "background:#1f6feb;color:#fff;cursor:pointer}.err{color:#cf222e;font-size:14px}"
        "</style></head><body><main class=\"card\"><h1>RPLATE</h1>"
        "<p class=\"fine\">Enter the one-time code shown in the terminal where the app is running. "
        "It works once and expires after 30 minutes.</p>"
        f"{note}<form method=\"post\" action=\"/unlock\">"
        "<input name=\"code\" autocomplete=\"one-time-code\" autocapitalize=\"characters\" "
        "spellcheck=\"false\" placeholder=\"XXXX-XXXX\" aria-label=\"One-time code\" required autofocus>"
        "<button type=\"submit\">Unlock</button></form></main></body></html>"
    ).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "rplate-tools"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if CFG["verbose"]:
            super().log_message(fmt, *args)

    # guards
    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in CFG["hosts"]

    def _session_ok(self) -> bool:
        cookie = SimpleCookie(self.headers.get("Cookie") or "")
        token = cookie["rplate_session"].value if "rplate_session" in cookie else ""
        if not token:
            return False
        now = time.time()
        with CFG["lock"]:
            exp = CFG["sessions"].get(token)
            if exp is None:
                return False
            if exp <= now:
                CFG["sessions"].pop(token, None)
                return False
            return True

    def _allowed(self) -> bool:
        if not self._host_ok():
            return False
        return self._session_ok() if CFG["lan"] else True

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # Map tiles need an origin referrer under OpenStreetMap's usage policy.
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json")

    def _gate(self, status: int, message: str = "") -> None:
        self._send(status, gate_page(message), "text/html; charset=utf-8",
                   {"Content-Security-Policy": CSP})

    def _unlock(self) -> None:
        """Exchange the terminal's single-use code for a session cookie. Not rate-limit free."""
        if not self._host_ok():
            return self._send(403, b"Forbidden.", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > 4096:
            return self._send(413, b"Request too large.", "text/plain")
        raw = self.rfile.read(n) if n else b""
        form = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=False)
        supplied = (form.get("code") or [""])[0].lower()
        supplied = "".join(ch for ch in supplied if ch.isalnum())
        now = time.time()
        with CFG["lock"]:
            if now < CFG["unlock_lock_until"]:
                wait = int(CFG["unlock_lock_until"] - now) + 1
                return self._gate(429, f"Too many attempts. Try again in {wait} s.")
            expected = CFG["unlock_code"]
            if not expected:
                return self._gate(403, "This one-time code was already used. Restart the app for a new one.")
            if now > CFG["unlock_code_expires"]:
                CFG["unlock_code"] = None
                return self._gate(403, "The one-time code expired. Restart the app for a new one.")
            if not supplied or not secrets.compare_digest(supplied, expected):
                CFG["unlock_fails"] += 1
                if CFG["unlock_fails"] >= UNLOCK_MAX_FAILS:
                    CFG["unlock_fails"] = 0
                    CFG["unlock_lock_until"] = now + UNLOCK_LOCK_S
                    return self._gate(429, f"Too many attempts. Try again in {UNLOCK_LOCK_S} s.")
                return self._gate(401, "That code is not right.")
            CFG["unlock_code"] = None  # one success only, whichever thread gets here first
            CFG["unlock_fails"] = 0
            token = secrets.token_urlsafe(32)
            CFG["sessions"][token] = now + SESSION_TTL_S
        return self._send(303, b"", "text/plain", {
            "Location": "/",
            "Set-Cookie": (
                f"rplate_session={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_S}"
            ),
        })

    def _body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ReviverError("Bad Content-Length.", 400)
        if n > MAX_BODY:
            raise ReviverError("Request too large.", 413)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            raise ReviverError("Bad JSON.", 400)
        if not isinstance(body, dict):
            raise ReviverError("Bad JSON.", 400)
        return body

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        url = urlsplit(self.path)
        q = {k: v[-1] for k, v in parse_qs(url.query).items()}
        page = method == "GET" and url.path in ("/", "/index.html")

        if CFG["lan"]:
            if not self._host_ok():
                return self._send(403, b"Forbidden.", "text/plain")
            if method == "POST" and url.path == "/unlock":
                return self._unlock()
            if page and not self._session_ok():
                return self._gate(200)
            if not self._allowed():
                if url.path.startswith("/api/"):
                    return self._json(401, {"error": "Locked. Open the page and enter the one-time code.",
                                            "lockedOut": True})
                return self._send(403, b"Locked. Enter the one-time code first.", "text/plain")
        elif not self._allowed():
            return self._send(403, b"Forbidden. Open the app from this computer.", "text/plain")

        if not url.path.startswith("/api/"):
            return self._static(url.path)

        # Every API call must carry this header. Browsers will not let other
        # websites add it without a CORS preflight, which this server never approves.
        if self.headers.get("X-RPlate") != "1":
            return self._json(403, {"error": "Missing app header."})

        route = ROUTES.get((method, url.path))
        if not route:
            return self._json(404, {"error": "Not found."})
        try:
            body = self._body() if method == "POST" else {}
            route(self, q, body)
        except NotLoggedIn as e:
            self._json(401, {"error": str(e), "loggedOut": True})
        except ReviverError as e:
            status = e.status if e.status and 400 <= e.status < 600 else 502
            self._json(status, {"error": str(e)})
        except requests.RequestException:
            self._json(502, {"error": "Could not reach Reviver's servers."})
        except Exception:
            # A surprising answer from Reviver (a non-JSON body, a changed field type) must
            # fail this one request cleanly, not tear down the connection without an answer.
            traceback.print_exc()
            self._json(502, {"error": "Unexpected error while talking to Reviver."})

    def _static(self, path: str) -> None:
        name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        target = (WEB / name).resolve()
        if WEB not in target.parents or not target.is_file():
            return self._send(404, b"Not found", "text/plain")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._send(200, target.read_bytes(), ctype, {
            "Content-Security-Policy": CSP})


def _png(h: Handler, data: bytes, ctype: str) -> None:
    h._send(200, data, ctype if ctype.startswith("image/") else "image/png")


def r_session(h, q, b):
    if not R.logged_in:
        return h._json(200, {"loggedIn": False})
    h._json(200, {"loggedIn": True, **account()})


def r_login(h, q, b):
    now = time.time()
    with CFG["lock"]:
        recent = [t for t in CFG["login_fails"] if now - t < LOGIN_WINDOW_S]
        CFG["login_fails"] = recent
        if len(recent) >= LOGIN_MAX_FAILS:
            return h._json(429, {"error": "Too many sign-in attempts. Wait a few minutes and try again."})
    try:
        R.login((b.get("email") or "").strip(), b.get("password") or "")
    except ReviverError:
        with CFG["lock"]:
            CFG["login_fails"].append(time.time())
        raise
    with CFG["lock"]:
        CFG["login_fails"].clear()
    h._json(200, {"loggedIn": True, **account()})


def r_logout(h, q, b):
    R.logout()
    h._json(200, {"loggedIn": False})


def r_overview(h, q, b):
    h._json(200, overview(q.get("serial")))


def r_plate_image(h, q, b):
    _png(h, *R.plate_image(R.find_plate(q.get("serial"))["vehicleId"]))


def r_banners(h, q, b):
    h._json(200, R.banners(R.find_plate(q.get("serial"))["serial"]))


def r_preview(h, q, b):
    serial = R.find_plate(b.get("serial"))["serial"]
    cur = R.customization(serial) or {}
    bg = {"black": "REVIVER_BLACK", "white": "REVIVER_WHITE"}.get(
        str(b.get("background") or "").lower(), cur.get("backgroundColor"))
    banner = _int(b["bannerId"], "bannerId") if b.get("bannerId") is not None else cur.get("bannerId")
    _png(h, *R.preview(serial, bg, banner, cur.get("logoId")))


def _int(value, name: str) -> int:
    # JSON true is not an id, even though int(True) is 1, and 1.5 is not 1.
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ReviverError(f"Bad or missing '{name}'.", 400)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        raise ReviverError(f"Bad or missing '{name}'.", 400)


def r_customize(h, q, b):
    if b.get("confirm") is not True:
        raise ReviverError("Confirmation required.", 400)
    serial = R.find_plate(b.get("serial"))["serial"]
    banner = _int(b["bannerId"], "bannerId") if b.get("bannerId") is not None else None
    h._json(200, R.customize(serial, b.get("background"), banner))


def r_notifications(h, q, b):
    keep = ("id", "header", "notification", "date", "requiresAttention")
    h._json(200, [{k: n.get(k) for k in keep} for n in R.notifications() if not n.get("hidden")])


def r_location(h, q, b):
    h._json(200, location(q.get("serial")))


def r_trips(h, q, b):
    days = max(1, min(_int(q.get("days") or 30, "days"), 90))
    h._json(200, trips(q.get("serial"), days))


def r_route(h, q, b):
    p = R.find_plate(q.get("serial"))
    h._json(200, R.route(p["vehicleId"], _int(q.get("start"), "start"), _int(q.get("end"), "end")) or [])


ROUTES = {
    ("GET", "/api/session"): r_session,
    ("POST", "/api/login"): r_login,
    ("POST", "/api/logout"): r_logout,
    ("GET", "/api/overview"): r_overview,
    ("GET", "/api/plate-image"): r_plate_image,
    ("GET", "/api/banners"): r_banners,
    ("POST", "/api/preview"): r_preview,
    ("POST", "/api/customize"): r_customize,
    ("GET", "/api/notifications"): r_notifications,
    ("GET", "/api/location"): r_location,
    ("GET", "/api/trips"): r_trips,
    ("GET", "/api/route"): r_route,
}


def lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))  # no packets are sent; picks the outbound interface
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def allowed_hosts(port: int, lan: bool) -> set[str]:
    names = {"localhost", "127.0.0.1", "::1"}
    if lan:
        names |= {lan_ip(), socket.gethostname()}
        try:
            names |= {str(info[4][0]) for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
        except OSError:
            pass
    names = {n.lower() for n in names}
    hosts = set(names) | {f"{n}:{port}" for n in names}
    hosts |= {f"[{n}]:{port}" for n in names if ":" in n}
    return hosts


def _lan_ips(primary_ip: str) -> list[str]:
    ips = {"127.0.0.1", "::1", primary_ip}
    try:
        ips |= {str(info[4][0]) for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        pass
    return sorted(ips)


def ensure_cert(primary_ip: str, out_dir: Path | None = None) -> tuple[Path, Path]:
    """Make a self-signed TLS certificate for localhost and this computer's LAN IPs.

    Reused while it is valid for more than a week and covers every current address. A new
    LAN IP makes a new certificate, which the browser will warn about again.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    out = Path(out_dir) if out_dir is not None else TLS_DIR
    cert_path, key_path = out / "cert.pem", out / "key.pem"
    ips = _lan_ips(primary_ip)
    now = dt.datetime.now(dt.timezone.utc)
    if cert_path.exists() and key_path.exists():
        try:
            old = x509.load_pem_x509_certificate(cert_path.read_bytes())
            san = old.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            covered = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
            if old.not_valid_after_utc > now + dt.timedelta(days=7) and set(ips) <= covered:
                return cert_path, key_path
        except Exception:
            pass
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rplate-tools local")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]),
            critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256()))
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for path, mode in ((key_path, 0o600), (cert_path, 0o644)):
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    return cert_path, key_path


def main() -> None:
    global R
    ap = argparse.ArgumentParser(description="RPLATE web app")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--lan", action="store_true",
                    help="Serve HTTPS on your network so your phone can open it (one-time code).")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    R = Reviver(Path(__file__).resolve().parent)
    CFG["verbose"] = args.verbose
    CFG["lan"] = args.lan
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    CFG["hosts"] = allowed_hosts(args.port, args.lan)

    httpd = ThreadingHTTPServer((host, args.port), Handler)
    if args.lan:
        lan = lan_ip()
        cert, key = ensure_cert(lan)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert), str(key))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        raw_code = secrets.token_hex(4)
        CFG["unlock_code"] = raw_code
        CFG["unlock_code_expires"] = time.time() + CODE_TTL_S
        code = raw_code[:4].upper() + "-" + raw_code[4:].upper()
        local = f"https://localhost:{args.port}/"
        print("RPLATE app on your network over HTTPS (self-signed certificate).\n"
              f"  this computer: {local}\n"
              f"  your phone:    https://{lan}:{args.port}/\n"
              "  1. Open the phone address on the same Wi-Fi and accept the certificate warning\n"
              "     after checking that the address is this computer.\n"
              "  2. Enter this one-time code in the page:\n"
              f"\n       {code}\n\n"
              "  The code is not in the URL, works once and expires after 30 minutes.\n"
              "  The certificate is saved in .rplate-tls/ (gitignored); restart to get a new code.",
              flush=True)
    else:
        local = f"http://localhost:{args.port}/"
        print(f"RPLATE app running at {local}  (Ctrl+C to stop)", flush=True)
    if not args.no_browser:
        webbrowser.open(local)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        sys.exit(0)


if __name__ == "__main__":
    main()
