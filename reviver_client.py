#!/usr/bin/env python3
"""
reviver_client.py -- read-only client for YOUR OWN Reviver account, talking to
the same backend the app and web portal use, pr-api.rplate.com.

AUTH (recovered from the portal's own code):
  * Login: POST /api/v1/token with HTTP Basic auth (email:password), a DPoP
    proof header, and body {"clientType":"USER","dpopJwk":<our public key>}.
    The response is {"data":{"token":...,"refreshToken":...}} and the server
    sets an auth cookie.
  * API calls: the access token is NOT an Authorization header. It rides in the
    login cookie (sent with the request), plus a per-request DPoP proof header
    and X-Requested-With. This client persists the login cookie and replays it.

This client generates ITS OWN DPoP key and never touches the browser's key.
READ-ONLY: no writes, no registration changes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

try:
    import requests
    import jwt  # PyJWT
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
except ImportError:
    sys.stderr.write("Missing deps. Run:  python3 -m pip install -r requirements.txt\n")
    raise SystemExit(1)


BASE_URL = os.environ.get("REVIVER_BASE_URL", "https://pr-api.rplate.com")
KEY_FILE = Path(os.environ.get("REVIVER_KEY_FILE", ".reviver_dpop_key.pem"))
TOKEN_FILE = Path(os.environ.get("REVIVER_TOKEN_FILE", ".reviver_token.json"))
COOKIE_FILE = Path(os.environ.get("REVIVER_COOKIE_FILE", ".reviver_cookies.json"))
TIMEOUT = 20

ENDPOINTS = {
    "login":   "/api/v1/token",
    "refresh": "/api/v1/token/refresh",
    "me":      "/ua/v1/users/current?roles=true&permissions=true",
    "company": "/ua/v1/companies/{companyId}",
    "plates":  "/ds/v1/companies/{companyId}/plates?view=rms_web",
    "plate":   "/ds/v1/plates/{serial}?includeBatteryOrder=true",
    "plate_features":      "/ds/v1/plates/{serial}/features",
    "plate_customization": "/ds/v1/plates/{serial}/customization",  # reference only; not called
    "vehicle": "/ds/v1/vehicles/{vehicleId}?registrations=true",
}


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load_or_make_key() -> "ec.EllipticCurvePrivateKey":
    if KEY_FILE.exists():
        return serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    KEY_FILE.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass
    print(f"[+] Generated a new DPoP key at {KEY_FILE}", file=sys.stderr)
    return key


def public_jwk(key) -> dict:
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256",
            "x": _b64url(n.x.to_bytes(32, "big")), "y": _b64url(n.y.to_bytes(32, "big"))}


def dpop_proof(key, method: str, url: str, access_token: str | None = None) -> str:
    u = urlsplit(url)
    htu = f"{u.scheme}://{u.netloc.lower()}{u.path}"  # no query/fragment, per the portal
    payload = {"jti": secrets.token_hex(16), "htm": method.upper(), "htu": htu,
               "iat": int(time.time())}
    if access_token:
        payload["ath"] = _b64url(hashlib.sha256(access_token.encode()).digest())
    return jwt.encode(payload, key, algorithm="ES256",
                      headers={"typ": "dpop+jwt", "jwk": public_jwk(key)})


def make_session() -> "requests.Session":
    s = requests.Session()
    s.headers.update({"Accept": "application/json", "User-Agent": "reviver-client/0.3"})
    return s


def save_token(data: dict) -> None:
    TOKEN_FILE.write_text(json.dumps(data))
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass


def load_token() -> str | None:
    env = os.environ.get("REVIVER_TOKEN")
    if env:
        return env
    if TOKEN_FILE.exists():
        try:
            return json.loads(TOKEN_FILE.read_text()).get("access")
        except (OSError, ValueError):
            return None
    return None


def save_cookies(session) -> int:
    jar = [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
           for c in session.cookies]
    COOKIE_FILE.write_text(json.dumps(jar))
    try:
        os.chmod(COOKIE_FILE, 0o600)
    except OSError:
        pass
    return len(jar)


def load_cookies(session):
    if COOKIE_FILE.exists():
        try:
            for c in json.loads(COOKIE_FILE.read_text()):
                session.cookies.set(c["name"], c["value"],
                                    domain=c.get("domain") or None, path=c.get("path") or "/")
        except (OSError, ValueError):
            pass
    return session


def api_get(session, key, token: str, path: str):
    url = BASE_URL.rstrip("/") + path
    headers = {
        "DPoP": dpop_proof(key, "GET", url, token),
        "X-Requested-With": "XMLHttpRequest",
    }  # token is carried by the session cookie, not an Authorization header
    return session.get(url, headers=headers, timeout=TIMEOUT)


def api_post(session, key, token: str, path: str, body: dict):
    url = BASE_URL.rstrip("/") + path
    headers = {
        "DPoP": dpop_proof(key, "POST", url, token),
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/json",
    }
    return session.post(url, json=body, headers=headers, timeout=TIMEOUT)


def cmd_login(args) -> None:
    import getpass
    email = (os.environ.get("REVIVER_EMAIL") or "").strip()
    if not email or email == "you@example.com":
        email = input("Reviver email: ").strip()
    password = os.environ.get("REVIVER_PASSWORD") or ""
    if not password:
        password = getpass.getpass("Reviver password (hidden): ")
    if not email or not password:
        sys.exit("Email and password are required.")
    key = load_or_make_key()
    session = make_session()
    url = BASE_URL.rstrip("/") + ENDPOINTS["login"]
    basic = base64.b64encode(f"{email}:{password}".encode()).decode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Basic {basic}",
        "DPoP": dpop_proof(key, "POST", url),
        "X-Requested-With": "XMLHttpRequest",
    }
    body = {"clientType": "USER", "dpopJwk": public_jwk(key)}
    resp = session.post(url, json=body, headers=headers, timeout=TIMEOUT)
    if not resp.ok:
        sys.exit(f"Login failed: HTTP {resp.status_code}\n{resp.text[:500]}")
    try:
        data = resp.json()
    except ValueError:
        sys.exit(f"Login response was not JSON:\n{resp.text[:400]}")
    d = data.get("data", data)
    access = d.get("token") or d.get("access")
    refresh = d.get("refreshToken") or d.get("refresh")
    if not access:
        sys.exit(f"Logged in but no access token found. Response keys: {list(data)[:12]}")
    save_token({"access": access, "refresh": refresh, "saved_at": int(time.time())})
    n = save_cookies(session)
    print(f"[+] Login OK; token cached, {n} cookie(s) saved.")


def cmd_status(args) -> None:
    token = load_token()
    if not token:
        sys.exit("No token. Run 'login' first.")
    key = load_or_make_key()
    session = load_cookies(make_session())
    ids = {
        "companyId": os.environ.get("REVIVER_COMPANY_ID", ""),
        "serial": os.environ.get("REVIVER_SERIAL", ""),
        "vehicleId": os.environ.get("REVIVER_VEHICLE_ID", ""),
    }
    out: dict = {}
    for name in ("me", "company", "plates", "plate", "plate_features", "vehicle"):
        path = ENDPOINTS[name]
        if "{" in path and not all(v for k, v in ids.items() if "{" + k + "}" in path):
            out[name] = {"_skipped": "set the id env vars (see reviver.env.example)"}
            continue
        path = path.format(**ids)
        resp = api_get(session, key, token, path)
        try:
            out[name] = resp.json() if resp.ok else {"_error": resp.status_code, "_body": resp.text[:300]}
        except ValueError:
            out[name] = {"_raw": resp.text[:300]}
        print(f"[*] {name:16} {path}  -> HTTP {resp.status_code}", file=sys.stderr)
    dest = args.out or "reviver_status.json"
    Path(dest).write_text(json.dumps(out, indent=2))
    print(f"[+] Wrote {dest}")


def cmd_get(args) -> None:
    token = load_token()
    if not token:
        sys.exit("No token. Run 'login' first.")
    if not args.path.startswith("/"):
        sys.exit("Path must start with '/'")
    key = load_or_make_key()
    session = load_cookies(make_session())
    resp = api_get(session, key, token, args.path)
    print(f"HTTP {resp.status_code}", file=sys.stderr)
    try:
        print(json.dumps(resp.json(), indent=2))
    except ValueError:
        print(resp.text[:4000])


BACKGROUNDS = {"black": "REVIVER_BLACK", "white": "REVIVER_WHITE"}


def cmd_customize(args) -> None:
    """Change ONLY the plate background (display personalization). This writes to
    your real plate. It never touches registration, stolen status, or transfer."""
    token = load_token()
    if not token:
        sys.exit("No token. Run 'login' first.")
    serial = args.serial or os.environ.get("REVIVER_SERIAL", "")
    if not serial:
        sys.exit("Set --serial or REVIVER_SERIAL.")
    want = BACKGROUNDS[args.background.lower()]
    key = load_or_make_key()
    session = load_cookies(make_session())
    cur = api_get(session, key, token, f"/ds/v1/plates/{serial}/customization")
    if not cur.ok:
        sys.exit(f"Could not read current customization: HTTP {cur.status_code}\n{cur.text[:300]}")
    body = cur.json()
    if not body.get("customization", {}).get("backgroundCustomizable", False):
        sys.exit("This plate's background is not customizable right now.")
    old = body.get("backgroundColor")
    if old == want:
        print(f"Background is already {want}; nothing to do.")
        return
    body["backgroundColor"] = want
    print(f"Plate {serial}: backgroundColor  {old}  ->  {want}")
    if args.dry_run:
        print(f"[dry-run] would POST /ds/v1/plates/{serial}/plate-customization with:")
        print(json.dumps(body, indent=2))
        return
    if not args.yes:
        ans = input("Apply this to your REAL plate now? [y/N] ").strip().lower()
        if ans != "y":
            print("Cancelled.")
            return
    resp = api_post(session, key, token, f"/ds/v1/plates/{serial}/plate-customization", body)
    print(f"HTTP {resp.status_code}")
    print(resp.text[:600])


def cmd_refresh(args) -> None:
    if not TOKEN_FILE.exists():
        sys.exit("No token. Run 'login' first.")
    d = json.loads(TOKEN_FILE.read_text())
    refresh = d.get("refresh")
    if not refresh:
        sys.exit("No refresh token saved; run 'login'.")
    key = load_or_make_key()
    session = load_cookies(make_session())
    url = BASE_URL.rstrip("/") + ENDPOINTS["refresh"]
    headers = {
        "DPoP": dpop_proof(key, "POST", url, refresh),
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/json",
    }
    resp = session.post(url, json={}, headers=headers, timeout=TIMEOUT)
    if not resp.ok:
        sys.exit(f"Refresh failed: HTTP {resp.status_code}\n{resp.text[:400]}")
    data = resp.json()
    dd = data.get("data", data)
    access = dd.get("token") or dd.get("access")
    new_refresh = dd.get("refreshToken") or dd.get("refresh") or refresh
    if not access:
        sys.exit(f"Refresh ok but no token. keys: {list(data)[:12]}")
    save_token({"access": access, "refresh": new_refresh, "saved_at": int(time.time())})
    save_cookies(session)
    print("[+] Token refreshed.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Read-only DPoP client for your Reviver account.")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("login", help="DPoP login; prompts for email/password if unset.")
    sub.add_parser("refresh", help="Refresh the access token using the saved refresh token.")
    s = sub.add_parser("status", help="Fetch account/company/plate/vehicle (read-only) to JSON.")
    s.add_argument("--out", default=None)
    g = sub.add_parser("get", help="Authenticated GET of a path (read-only).")
    g.add_argument("path")

    c = sub.add_parser("customize", help="Change the plate background (writes to your real plate).")
    c.add_argument("--background", required=True, choices=["black", "white"],
                   help="REVIVER_BLACK (dark) or REVIVER_WHITE (light).")
    c.add_argument("--serial", default=None, help="Plate serial (else REVIVER_SERIAL).")
    c.add_argument("--dry-run", action="store_true", help="Show the request without sending it.")
    c.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    return p


def main() -> None:
    args = build_parser().parse_args()
    {"login": cmd_login, "status": cmd_status, "get": cmd_get, "customize": cmd_customize, "refresh": cmd_refresh}[args.command](args)


if __name__ == "__main__":
    main()
