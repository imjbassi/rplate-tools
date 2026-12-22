#!/usr/bin/env python3
"""
RPLATE web app: the Reviver app's day-to-day features in your browser.

    python3 app.py            # http://localhost:8787, this computer only
    python3 app.py --lan      # also reachable from your phone on the same Wi-Fi,
                              # protected by a one-time passcode link

It runs on your own computer and talks to Reviver's servers with your own login.
Your password is sent to Reviver once and never stored. Uses only the Python
standard library on top of requirements.txt.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import secrets
import socket
import sys
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import requests

from reviver import NotLoggedIn, Reviver, ReviverError

WEB = Path(__file__).resolve().parent / "web"
MAX_BODY = 64 * 1024
CFG: dict = {"passcode": None, "hosts": set(), "verbose": False}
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

class Handler(BaseHTTPRequestHandler):
    server_version = "rplate-tools"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if CFG["verbose"]:
            super().log_message(fmt, *args)

    # guards
    def _allowed(self) -> bool:
        if CFG["passcode"]:
            cookie = SimpleCookie(self.headers.get("Cookie") or "")
            got = cookie["rplate_key"].value if "rplate_key" in cookie else ""
            return secrets.compare_digest(got, CFG["passcode"])
        return (self.headers.get("Host") or "").lower() in CFG["hosts"]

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

        # One-time passcode link for --lan mode sets a cookie, then redirects home.
        if CFG["passcode"] and method == "GET" and url.path == "/" and q.get("key"):
            if secrets.compare_digest(q["key"], CFG["passcode"]):
                self._send(302, b"", "text/plain", {
                    "Location": "/",
                    "Set-Cookie": f"rplate_key={CFG['passcode']}; HttpOnly; SameSite=Strict; Path=/"})
                return

        if not self._allowed():
            self._send(403, b"Forbidden. Open the link printed in the terminal.", "text/plain")
            return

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

    def _static(self, path: str) -> None:
        name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        target = (WEB / name).resolve()
        if WEB not in target.parents or not target.is_file():
            return self._send(404, b"Not found", "text/plain")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._send(200, target.read_bytes(), ctype, {
            "Content-Security-Policy": (
                "default-src 'self'; img-src 'self' blob: data: https://tile.openstreetmap.org; "
                "script-src 'self' https://cdnjs.cloudflare.com; "
                "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
                "connect-src 'self'; frame-ancestors 'none'")})


def _png(h: Handler, data: bytes, ctype: str) -> None:
    h._send(200, data, ctype if ctype.startswith("image/") else "image/png")


def r_session(h, q, b):
    if not R.logged_in:
        return h._json(200, {"loggedIn": False})
    h._json(200, {"loggedIn": True, **account()})


def r_login(h, q, b):
    R.login((b.get("email") or "").strip(), b.get("password") or "")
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
    banner = b.get("bannerId") if b.get("bannerId") is not None else cur.get("bannerId")
    _png(h, *R.preview(serial, bg, banner, cur.get("logoId")))


def _int(value, name: str) -> int:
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


def main() -> None:
    global R
    ap = argparse.ArgumentParser(description="RPLATE web app")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--lan", action="store_true",
                    help="Listen on your network so your phone can open it (passcode protected).")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    R = Reviver(Path(__file__).resolve().parent)
    CFG["verbose"] = args.verbose
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    CFG["hosts"] = {f"localhost:{args.port}", f"127.0.0.1:{args.port}"}
    if args.lan:
        CFG["passcode"] = secrets.token_urlsafe(18)

    httpd = ThreadingHTTPServer((host, args.port), Handler)
    local = f"http://localhost:{args.port}/"
    if args.lan:
        local += f"?key={CFG['passcode']}"
        print(f"RPLATE app on your network. Open this link (it includes a passcode):\n"
              f"  this Mac:   {local}\n"
              f"  your phone: http://{lan_ip()}:{args.port}/?key={CFG['passcode']}", flush=True)
    else:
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
