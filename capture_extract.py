#!/usr/bin/env python3
"""
capture_extract.py -- turn a saved HTTPS capture (HAR) of the Reviver app into
an endpoint summary, for checking the PATHS map in reviver/api.py.

INPUT
  A HAR file exported from your proxy. mitmproxy, Proxyman, and Charles can all
  export HAR (File > Export > HAR, or mitmproxy's HAR dump).

WHAT IT DOES
  Finds every request to the Reviver backend host, works out which call is the
  login, where the auth token sits in the login response, and how the token is
  sent on later calls. It prints an ENDPOINTS / TOKEN_JSON_PATH / AUTH_SCHEME
  summary block. Nothing reads that block; use it as a reference when updating
  PATHS in reviver/api.py by hand.

PRIVACY
  Passwords and the auth token are redacted in all output. Response bodies are
  never printed; they are only scanned in memory to locate the token's JSON key
  path. Treat the HAR file itself as sensitive: it contains your live session.

USAGE
  python3 capture_extract.py reviver.har
  python3 capture_extract.py reviver.har --host pr-api.rplate.com --out captured_endpoints.py
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from urllib.parse import urlsplit

TOKEN_KEY_RE = re.compile(
    r"(access[_-]?token|id[_-]?token|auth[_-]?token|refresh[_-]?token|jwt|session|^token$|bearer)",
    re.I,
)
SECRET_KEY_RE = re.compile(r"(pass|secret|token|otp|pin|authorization|cvv)", re.I)
SIG_HEADER_RE = re.compile(r"(signature|x-timestamp|x-nonce|x-sign|x-api-|x-reviver|x-device|x-app-)", re.I)


def resp_json(entry):
    c = entry.get("response", {}).get("content", {}) or {}
    text = c.get("text")
    if not text:
        return None
    if c.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def req_json(entry):
    pd = entry.get("request", {}).get("postData", {}) or {}
    text = pd.get("text")
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def headers_of(entry, which):
    out = {}
    for h in entry.get(which, {}).get("headers", []) or []:
        out[h.get("name", "")] = h.get("value", "")
    return out


def find_token_paths(obj, path=()):
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and TOKEN_KEY_RE.search(k) and len(v) >= 16:
                found.append((path + (k,), v))
            found.extend(find_token_paths(v, path + (k,)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found.extend(find_token_paths(v, path + (i,)))
    return found


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("<redacted>" if SECRET_KEY_RE.search(k) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, str):
        return "<str>"
    if isinstance(obj, (int, float)):
        return 0
    return None


def slug(path):
    kept = []
    for p in [x for x in path.strip("/").split("/") if x]:
        if (
            p.isdigit()
            or re.fullmatch(r"v\d+", p)
            or re.fullmatch(r"[0-9a-fA-F]{8,}", p)
            or re.fullmatch(r"[0-9a-fA-F-]{16,}", p)
        ):
            continue
        kept.append(re.sub(r"[^0-9a-zA-Z]+", "_", p).strip("_").lower())
    name = "_".join([k for k in kept if k][-2:])
    return name or "root"


def main():
    ap = argparse.ArgumentParser(
        description="Extract reviver_client.py endpoint config from a HAR capture."
    )
    ap.add_argument("har", help="Path to a HAR file exported from your proxy.")
    ap.add_argument("--host", default="pr-api.rplate.com", help="Backend host to keep.")
    ap.add_argument("--with-query", action="store_true", help="Keep query strings on GET paths.")
    ap.add_argument("--out", default=None, help="Also write the summary block to this .py file.")
    args = ap.parse_args()

    try:
        with open(args.har) as fh:
            har = json.load(fh)
        entries = har["log"]["entries"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Could not read HAR: {exc}. Export your capture as HAR and pass that file.")

    host_entries = [
        e
        for e in entries
        if urlsplit(e.get("request", {}).get("url", "")).netloc.lower().endswith(args.host.lower())
    ]
    if not host_entries:
        sys.exit(
            f"No requests to {args.host} in this capture. If the app pins its certificate, "
            "the proxy cannot decrypt its traffic and nothing will appear here."
        )

    # Locate the login request and the auth token in its response.
    login = token_path = token_value = None
    for e in host_entries:
        if e.get("request", {}).get("method", "").upper() != "POST":
            continue
        rj = resp_json(e)
        if not rj:
            continue
        cands = find_token_paths(rj)
        if cands:
            cands.sort(key=lambda c: len(c[1]), reverse=True)
            login, (token_path, token_value) = e, cands[0]
            break

    # Work out how the token is presented on later calls.
    auth_header, auth_scheme = "Authorization", "Bearer"
    if token_value:
        for e in host_entries:
            for name, val in headers_of(e, "request").items():
                if token_value in val and val.strip() != token_value:
                    auth_header, auth_scheme = name, val.split(token_value)[0].strip()
                    break
                if val.strip() == token_value:
                    auth_header, auth_scheme = name, ""
                    break

    sig_headers = sorted(
        {name for e in host_entries for name in headers_of(e, "request") if SIG_HEADER_RE.search(name)}
    )

    # Distinct GET endpoints become the read calls.
    gets = {}
    for e in host_entries:
        req = e.get("request", {})
        if req.get("method", "").upper() != "GET":
            continue
        sp = urlsplit(req.get("url", ""))
        path = sp.path + (("?" + sp.query) if (args.with_query and sp.query) else "")
        base = slug(sp.path)
        name, i = base, 2
        while name in gets and gets[name] != path:
            name, i = f"{base}_{i}", i + 1
        gets[name] = path

    login_path = urlsplit(login["request"]["url"]).path if login else "/TODO_login"

    # ---- human-readable report ----
    print(f"# capture_extract: {len(host_entries)} request(s) to {args.host}\n")
    if login:
        print(f"# login:  POST {login_path}  -> HTTP {login.get('response', {}).get('status')}")
        body = req_json(login)
        if body is not None:
            print(f"# login body fields (values redacted): {json.dumps(redact(body))}")
    else:
        print("# WARNING: no login request with a token found. Fill login in by hand.")
    if token_path is not None:
        print(f"# token found at JSON path: {tuple(token_path)}")
        if any(isinstance(k, int) for k in token_path):
            print("#   note: path has a list index; TOKEN_JSON_PATH below keeps dict keys only.")
    else:
        print("# WARNING: no auth token found in any response body.")
    if sig_headers:
        print(f"# NOTE signature-like headers present (the client must send these too): {', '.join(sig_headers)}")
    print()

    # ---- summary block ----
    lines = ["# ---- reference for PATHS in reviver/api.py (not read by any script) ----", "ENDPOINTS = {"]
    lines.append(f'    "login": ("POST", "{login_path}"),')
    for name, path in sorted(gets.items()):
        lines.append(f'    "{name}": ("GET", "{path}"),')
    lines.append("}")
    tp = tuple(k for k in (token_path or ("token",)) if isinstance(k, str)) or ("token",)
    lines.append(f"TOKEN_JSON_PATH = {tp!r}")
    lines.append(f'AUTH_HEADER = "{auth_header}"')
    lines.append(f'AUTH_SCHEME = "{auth_scheme}"')
    block = "\n".join(lines)
    print(block)

    if args.out:
        with open(args.out, "w") as fh:
            fh.write(block + "\n")
        print(f"\n[+] Wrote {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
