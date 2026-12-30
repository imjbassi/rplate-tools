"""
Client for YOUR OWN Reviver account, talking to the same backend the official
app and the rconnect web portal use (pr-api.rplate.com).

Auth (recovered from the portal's own code):
  * Login: POST /api/v1/token with HTTP Basic auth (email:password), a DPoP
    proof header, and body {"clientType":"USER","dpopJwk":<our public key>}.
  * Calls: the access token rides in the login cookie, plus a per-request DPoP
    proof (RFC 9449) and X-Requested-With. No Authorization header.
  * Access tokens live about 30 minutes. This client refreshes them on its own.

This client generates its own DPoP key. It only writes plate *display*
personalization (background, banner, logo) and only when the server says the
plate allows it. It never touches registration, stolen status, renewals,
payments or ownership.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import jwt  # PyJWT
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

BASE_URL = os.environ.get("REVIVER_BASE_URL", "https://pr-api.rplate.com").rstrip("/")
TIMEOUT = 25
REFRESH_AFTER = 25 * 60  # access tokens last ~30 min, refresh a little early
DAY_MS = 86_400_000

BACKGROUNDS = {"black": "REVIVER_BLACK", "white": "REVIVER_WHITE"}

PATHS = {
    "login":            "/api/v1/token",
    "refresh":          "/api/v1/token/refresh",
    "me":               "/ua/v1/users/current?roles=true&permissions=true",
    "company":          "/ua/v1/companies/{company_id}",
    "plates":           "/ds/v1/companies/{company_id}/plates?view=rms_web",
    "plate":            "/ds/v1/plates/{serial}?includeBatteryOrder=true",
    "features":         "/ds/v1/plates/{serial}/features",
    "service_plan":     "/ds/v1/plates/{serial}/service-plan",
    "updates":          "/ds/v1/plates/{serial}/updates",
    "customization":    "/ds/v1/plates/{serial}/customization",
    "customize":        "/ds/v1/plates/{serial}/plate-customization",
    "preview":          "/api/v1/pcs/plates/{serial}/customization/preview",
    "banners":          "/ds/v1/plates/{serial}/banners",
    "banner":           "/ds/v1/banner/{banner_id}",
    "logos":            "/ds/v1/plates/{serial}/logos",
    "logo_image":       "/ds/v1/logo/{logo_id}/image",
    "vehicle":          "/ds/v1/vehicles/{vehicle_id}?registrations=true",
    "plate_image":      "/ds/v1/vehicles/{vehicle_id}/plate-images/active",
    "last_location":    "/ds/v1/vehicles/last-locations?companyId={company_id}&vehicleId={vehicle_id}",
    "trips":            "/rs/v1/reports/trips?vehicleId={vehicle_id}&startDate={start}&endDate={end}"
                        "&companyId={company_id}&isPaged=true&maxResults={limit}&offset={offset}",
    "route":            "/rs/v1/reports/polylines?vehicleIds={vehicle_id}&startDate={start}&endDate={end}",
    "distance":         "/rs/v1/reports/distance?vehicleIds={vehicle_id}&startDate={start}&endDate={end}",
    "notifications":    "/ua/v1/users/notifications?formatBody=true",
}


class ReviverError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class NotLoggedIn(ReviverError):
    pass


def _https_base(url: str) -> str:
    """Refuse a non-HTTPS API base: login Basic auth and session tokens must not cross the wire in clear."""
    u = urlsplit(url)
    if u.scheme.lower() != "https" or not u.netloc:
        raise ReviverError(
            "REVIVER_BASE_URL must be an https:// URL; refusing to send credentials or tokens in cleartext.", 500)
    return url.rstrip("/")


def _json_or_error(resp: requests.Response, message: str):
    """resp.json() that turns a non-JSON body (an HTML error page, a proxy notice) into ReviverError."""
    try:
        return resp.json()
    except ValueError:
        raise ReviverError(message, 502)


def _id_int(value, label: str) -> int:
    """A numeric id for a Reviver write. JSON true and 1.5 are not ids."""
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ReviverError(f"{label} must be a number.", 400)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        raise ReviverError(f"{label} must be a number.", 400)


def _optional_id(value):
    """An id from a server response, or None when it is absent or unusable."""
    if value is None:
        return None
    try:
        return _id_int(value, "Id")
    except ReviverError:
        return None


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _now_ms() -> int:
    return int(time.time() * 1000)


def _unwrap(payload):
    """Some endpoints wrap results in {traceId, statusCode, data, messages}."""
    if isinstance(payload, dict) and "traceId" in payload and "data" in payload:
        return payload["data"]
    return payload


def _error_text(resp: requests.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return (resp.text or resp.reason or "").strip()[:300]
    if isinstance(body, dict):
        for m in body.get("messages") or []:
            if isinstance(m, dict) and (m.get("body") or m.get("title")):
                return str(m.get("body") or m.get("title"))
        for k in ("message", "error", "detail"):
            if body.get(k):
                return str(body[k])
    return json.dumps(body)[:300]


class Reviver:
    """One logged-in Reviver account. Safe to share between threads."""

    def __init__(self, state_dir: str | os.PathLike = "."):
        self.base_url = _https_base(BASE_URL)
        d = Path(os.environ.get("REVIVER_STATE_DIR", state_dir))
        self.key_file = Path(os.environ.get("REVIVER_KEY_FILE", d / ".reviver_dpop_key.pem"))
        self.token_file = Path(os.environ.get("REVIVER_TOKEN_FILE", d / ".reviver_token.json"))
        self.cookie_file = Path(os.environ.get("REVIVER_COOKIE_FILE", d / ".reviver_cookies.json"))
        self._lock = threading.RLock()
        self._cache: dict[str, tuple[float, object]] = {}
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": "rplate-tools/1.0"})
        self.key = self._load_or_make_key()
        self._token = self._read_token()
        self._load_cookies()

    # ---------- local state ----------

    @staticmethod
    def _private(path: Path) -> None:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @classmethod
    def _write_private(cls, path: Path, data: bytes) -> None:
        # Create the file owner-only from the start, not readable until a later chmod.
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags, 0o600), "wb") as fh:
            fh.write(data)
        cls._private(path)

    def _load_or_make_key(self):
        if self.key_file.exists():
            return serialization.load_pem_private_key(self.key_file.read_bytes(), password=None)
        key = ec.generate_private_key(ec.SECP256R1())
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        self._write_private(self.key_file, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        return key

    def _read_token(self) -> dict:
        env = os.environ.get("REVIVER_TOKEN")
        if env:
            return {"access": env, "refresh": None, "saved_at": int(time.time())}
        try:
            return json.loads(self.token_file.read_text())
        except (OSError, ValueError):
            return {}

    def _save_token(self, access: str, refresh: str | None) -> None:
        self._token = {"access": access, "refresh": refresh, "saved_at": int(time.time())}
        self._write_private(self.token_file, json.dumps(self._token).encode())

    def _load_cookies(self) -> None:
        try:
            for c in json.loads(self.cookie_file.read_text()):
                self.session.cookies.set(c["name"], c["value"],
                                         domain=c.get("domain") or None, path=c.get("path") or "/")
        except (OSError, ValueError):
            pass

    def _save_cookies(self) -> None:
        jar = [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
               for c in self.session.cookies]
        self._write_private(self.cookie_file, json.dumps(jar).encode())

    @property
    def logged_in(self) -> bool:
        return bool(self._token.get("access"))

    # ---------- DPoP + transport ----------

    def public_jwk(self) -> dict:
        n = self.key.public_key().public_numbers()
        return {"kty": "EC", "crv": "P-256",
                "x": _b64url(n.x.to_bytes(32, "big")), "y": _b64url(n.y.to_bytes(32, "big"))}

    def dpop_proof(self, method: str, url: str, bound_token: str | None = None) -> str:
        u = urlsplit(url)
        payload = {"jti": secrets.token_hex(16), "htm": method.upper(),
                   "htu": f"{u.scheme}://{u.netloc.lower()}{u.path}", "iat": int(time.time())}
        if bound_token:
            payload["ath"] = _b64url(hashlib.sha256(bound_token.encode()).digest())
        return jwt.encode(payload, self.key, algorithm="ES256",
                          headers={"typ": "dpop+jwt", "jwk": self.public_jwk()})

    def login(self, email: str, password: str) -> None:
        if not email or not password:
            raise ReviverError("Email and password are required.", 400)
        url = self.base_url + PATHS["login"]
        basic = base64.b64encode(f"{email}:{password}".encode()).decode()
        with self._lock:
            self.session.cookies.clear()
            resp = self.session.post(url, timeout=TIMEOUT, json={
                "clientType": "USER", "dpopJwk": self.public_jwk()}, headers={
                "Content-Type": "application/json", "Authorization": f"Basic {basic}",
                "DPoP": self.dpop_proof("POST", url), "X-Requested-With": "XMLHttpRequest"})
            if not resp.ok:
                raise ReviverError(_error_text(resp) or "Login failed.", resp.status_code)
            d = _unwrap(_json_or_error(resp, "Login got a response from Reviver that was not JSON. Try again."))
            access = d.get("token") or d.get("access")
            if not access:
                raise ReviverError("Login succeeded but no token came back.", 502)
            self._save_token(access, d.get("refreshToken") or d.get("refresh"))
            self._save_cookies()
            self._cache.clear()

    def refresh(self) -> None:
        with self._lock:
            refresh = self._token.get("refresh")
            if not refresh:
                raise NotLoggedIn("Session expired. Log in again.", 401)
            url = self.base_url + PATHS["refresh"]
            resp = self.session.post(url, json={}, timeout=TIMEOUT, headers={
                "DPoP": self.dpop_proof("POST", url, refresh),
                "X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"})
            if not resp.ok:
                raise NotLoggedIn("Session expired. Log in again.", 401)
            try:
                d = _unwrap(resp.json())
            except ValueError:
                raise NotLoggedIn("Session expired. Log in again.", 401)
            access = d.get("token") or d.get("access")
            if not access:
                raise NotLoggedIn("Session expired. Log in again.", 401)
            self._save_token(access, d.get("refreshToken") or d.get("refresh") or refresh)
            self._save_cookies()

    def logout(self) -> None:
        with self._lock:
            self._token = {}
            self._cache.clear()
            self.session.cookies.clear()
            for f in (self.token_file, self.cookie_file):
                try:
                    f.unlink()
                except FileNotFoundError:
                    pass

    def _request(self, method: str, path: str, body=None, accept: str = "application/json",
                 _retry: bool = True) -> requests.Response:
        if not self.logged_in:
            raise NotLoggedIn("Not logged in.", 401)
        with self._lock:
            if time.time() - self._token.get("saved_at", 0) > REFRESH_AFTER and self._token.get("refresh"):
                self.refresh()
            access = self._token["access"]
        url = self.base_url + path
        headers = {"DPoP": self.dpop_proof(method, url, access),
                   "X-Requested-With": "XMLHttpRequest", "Accept": accept}
        if body is not None:
            headers["Content-Type"] = "application/json"
        resp = self.session.request(method, url, json=body, headers=headers, timeout=TIMEOUT)
        if resp.status_code == 401 and _retry and self._token.get("refresh"):
            self.refresh()
            return self._request(method, path, body, accept, _retry=False)
        if resp.status_code == 401:
            raise NotLoggedIn("Session expired. Log in again.", 401)
        if not resp.ok and resp.status_code != 304:
            raise ReviverError(_error_text(resp) or f"HTTP {resp.status_code}", resp.status_code)
        return resp

    def get(self, path: str):
        resp = self._request("GET", path)
        if resp.status_code == 304 or not resp.content:
            return None
        return _unwrap(_json_or_error(resp, "Reviver returned a response that was not JSON. Try again."))

    def get_bytes(self, path: str) -> tuple[bytes, str]:
        resp = self._request("GET", path, accept="image/*,*/*")
        return resp.content, resp.headers.get("content-type", "application/octet-stream")

    def post(self, path: str, body: dict):
        resp = self._request("POST", path, body)
        try:
            return _unwrap(resp.json()) if resp.content else None
        except ValueError:
            return resp.text

    def _cached(self, key: str, ttl: float, fn):
        hit = self._cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        value = fn()
        self._cache[key] = (time.time(), value)
        return value

    # ---------- account / discovery ----------

    def me(self) -> dict:
        return self._cached("me", 300, lambda: self.get(PATHS["me"]))

    def company(self, company_id: int) -> dict:
        return self.get(PATHS["company"].format(company_id=company_id))

    def plates(self) -> list[dict]:
        """Your plates, discovered from the login. Env vars can pin one plate."""
        def load():
            env_company = os.environ.get("REVIVER_COMPANY_ID", "")
            company_id = env_company if env_company.isdigit() else self.me().get("companyId")
            rows = self.get(PATHS["plates"].format(company_id=company_id)) or []
            out = [{
                "serial": r.get("serialNumber"), "vehicleId": r.get("vehicleId"),
                "companyId": r.get("companyId") or company_id, "plateNumber": r.get("plateNumber"),
                "name": r.get("vehicleName"), "year": r.get("year"), "make": r.get("make"),
                "model": r.get("model"), "state": r.get("state"), "status": r.get("rPlateStatus"),
                "temporary": r.get("hasTemporaryLicensePlate"),
            } for r in rows if r.get("serialNumber")]
            pin = os.environ.get("REVIVER_SERIAL")
            pinned = [p for p in out if pin and p["serial"] == pin]
            return pinned or out
        return self._cached("plates", 300, load)

    def find_plate(self, serial: str | None = None) -> dict:
        plates = self.plates()
        if not plates:
            raise ReviverError("No plates found on this account.", 404)
        if not serial:
            return plates[0]
        for p in plates:
            if p["serial"] == serial:
                return p
        raise ReviverError("That plate is not on this account.", 404)

    # ---------- plate + vehicle (read) ----------

    def plate(self, serial: str) -> dict:
        return self.get(PATHS["plate"].format(serial=serial))

    def vehicle(self, vehicle_id) -> dict:
        return self.get(PATHS["vehicle"].format(vehicle_id=vehicle_id))

    def features(self, serial: str):
        return self.get(PATHS["features"].format(serial=serial))

    def service_plan(self, serial: str) -> dict:
        return self.get(PATHS["service_plan"].format(serial=serial)) or {}

    def updates(self, serial: str):
        return self.get(PATHS["updates"].format(serial=serial))

    def plate_image(self, vehicle_id) -> tuple[bytes, str]:
        return self.get_bytes(PATHS["plate_image"].format(vehicle_id=vehicle_id))

    def notifications(self) -> list[dict]:
        return self.get(PATHS["notifications"]) or []

    def last_location(self, vehicle_id, company_id) -> dict | None:
        rows = self.get(PATHS["last_location"].format(vehicle_id=vehicle_id, company_id=company_id))
        if isinstance(rows, list):
            return rows[0] if rows else None
        return rows or None

    def trips(self, vehicle_id, company_id, days: int = 30, limit: int = 25, offset: int = 0) -> dict:
        end = _now_ms()
        start = end - days * DAY_MS
        data = self.get(PATHS["trips"].format(vehicle_id=vehicle_id, company_id=company_id,
                                              start=start, end=end, limit=limit, offset=offset)) or {}
        trips = data.get("trips") or []
        return {"trips": trips, "totalCount": int(data.get("totalCount") or len(trips)),
                "start": start, "end": end}

    def route(self, vehicle_id, start_ms: int, end_ms: int):
        return self.get(PATHS["route"].format(vehicle_id=vehicle_id, start=start_ms, end=end_ms))

    def distance_m(self, vehicle_id, days: int = 30) -> float:
        end = _now_ms()
        v = self.get(PATHS["distance"].format(vehicle_id=vehicle_id, start=end - days * DAY_MS, end=end))
        return float(v or 0)

    # ---------- customization ----------

    def customization(self, serial: str) -> dict:
        return self.get(PATHS["customization"].format(serial=serial))

    def banners(self, serial: str) -> dict[str, list[dict]]:
        """Banner catalog the server offers THIS plate, grouped by category."""
        def load():
            raw = self.get(PATHS["banners"].format(serial=serial)) or {}
            return {group: [{"id": b["id"], "name": b.get("name"), "text": b.get("text"),
                             "validityDays": b.get("validityDays"), "price": b.get("price")}
                            for b in items if b.get("status", "APPROVED") == "APPROVED"]
                    for group, items in raw.items()}
        return self._cached(f"banners:{serial}", 600, load)

    def banner(self, banner_id: int) -> dict:
        return self.get(PATHS["banner"].format(banner_id=banner_id))

    def logos(self, serial: str) -> dict[str, list[dict]]:
        def load():
            raw = self.get(PATHS["logos"].format(serial=serial)) or {}
            return {group: [{"id": x["id"], "name": x.get("name"), "price": x.get("price")}
                            for x in items] for group, items in raw.items()}
        return self._cached(f"logos:{serial}", 600, load)

    def logo_image(self, logo_id: int) -> tuple[bytes, str]:
        return self.get_bytes(PATHS["logo_image"].format(logo_id=logo_id))

    def preview(self, serial: str, background: str, banner_id, logo_id) -> tuple[bytes, str]:
        """Render a plate image for a proposed look. Does not change the plate.

        The server always renders the light version and ignores `background`.
        A black background is the same image inverted, which is how callers
        should display it."""
        resp = self._request("POST", PATHS["preview"].format(serial=serial),
                             {"background": background, "bannerId": banner_id, "logoId": logo_id},
                             accept="image/*,*/*")
        return resp.content, resp.headers.get("content-type", "image/png")

    def plan_customization(self, serial: str, background: str | None = None,
                           banner_id: int | None = None, logo_id: int | None = None) -> tuple[dict, dict]:
        """Validate a change against what the server allows. Returns (current, new_body)."""
        cur = self.customization(serial)
        if not cur:
            raise ReviverError("Could not read the plate's current customization.", 502)
        flags = cur.get("customization") or {}
        if flags.get("errorMessage"):
            raise ReviverError(str(flags["errorMessage"]), 409)
        body = dict(cur)
        if background is not None:
            bg = BACKGROUNDS.get(str(background).lower(), background)
            if bg not in BACKGROUNDS.values():
                raise ReviverError("Background must be black or white.", 400)
            if bg != cur.get("backgroundColor") and not flags.get("backgroundCustomizable"):
                raise ReviverError("Reviver does not allow background changes on this plate right now.", 403)
            body["backgroundColor"] = bg
        if banner_id is not None:
            banner_num = _id_int(banner_id, "Banner")
            if banner_num != _optional_id(cur.get("bannerId")):
                if not flags.get("bannerCustomizable"):
                    raise ReviverError("Reviver does not allow banner changes on this plate right now.", 403)
                offered = {b["id"] for items in self.banners(serial).values() for b in items}
                if banner_num not in offered:
                    raise ReviverError("That banner is not offered for this plate.", 400)
                body["bannerId"] = banner_num
        if logo_id is not None:
            logo_num = _id_int(logo_id, "Logo")
            if logo_num != _optional_id(cur.get("logoId")):
                if not flags.get("logoCustomizable"):
                    raise ReviverError("Reviver does not allow logos on this plate right now.", 403)
                offered = {x["id"] for items in self.logos(serial).values() for x in items}
                if logo_num not in offered:
                    raise ReviverError("That logo is not offered for this plate.", 400)
                body["logoId"] = logo_num
        return cur, body

    def customize(self, serial: str, background: str | None = None,
                  banner_id: int | None = None, logo_id: int | None = None) -> dict:
        """Publish display personalization to the real plate (same call the portal makes)."""
        cur, body = self.plan_customization(serial, background, banner_id, logo_id)
        changed = {k: (cur.get(k), body.get(k)) for k in ("backgroundColor", "bannerId", "logoId")
                   if cur.get(k) != body.get(k)}
        if not changed:
            return {"changed": {}, "message": "Nothing to change."}
        self.post(PATHS["customize"].format(serial=serial), body)
        return {"changed": changed, "message": "Sent to your plate. It updates on its next sync."}
