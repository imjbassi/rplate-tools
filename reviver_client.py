#!/usr/bin/env python3
"""
reviver_client.py -- command line for YOUR OWN Reviver account.

The logic lives in reviver/api.py, which the web app (app.py) shares.
Run `python3 reviver_client.py -h` for the command list.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import datetime
from pathlib import Path

try:
    from reviver import BACKGROUNDS, NotLoggedIn, Reviver, ReviverError
except ImportError as e:
    sys.stderr.write(f"Missing deps ({e}). Run:  python3 -m pip install -r requirements.txt\n")
    raise SystemExit(1)


def when(ms) -> str:
    if not ms:
        return "-"
    return datetime.fromtimestamp(int(ms) / 1000).strftime("%Y-%m-%d %H:%M")


def pick_plate(r: Reviver, args) -> dict:
    return r.find_plate(getattr(args, "serial", None))


def cmd_login(r: Reviver, args) -> None:
    email = (os.environ.get("REVIVER_EMAIL") or "").strip()
    if not email or email == "you@example.com":
        email = input("Reviver email: ").strip()
    password = os.environ.get("REVIVER_PASSWORD") or getpass.getpass("Reviver password (hidden): ")
    r.login(email, password)
    print("[+] Logged in. Plates on this account:")
    cmd_plates(r, args)


def cmd_refresh(r: Reviver, args) -> None:
    r.refresh()
    print("[+] Token refreshed.")


def cmd_logout(r: Reviver, args) -> None:
    r.logout()
    print("[+] Local token and cookies removed.")


def cmd_plates(r: Reviver, args) -> None:
    for p in r.plates():
        print(f"  {p['plateNumber'] or '(no number)':10} {p['year']} {p['make']} {p['model']}"
              f"   serial {p['serial']}  vehicle {p['vehicleId']}  {p['status']}")


def cmd_summary(r: Reviver, args) -> None:
    p = pick_plate(r, args)
    plate, veh = r.plate(p["serial"]), r.vehicle(p["vehicleId"])
    plan, cust = r.service_plan(p["serial"]), r.customization(p["serial"])
    print(f"{p['year']} {p['make']} {p['model']}  plate {p['plateNumber']} ({p['state']})")
    print(f"  Plate status     {plate.get('plateStatus')}   model {plate.get('model')}")
    print(f"  Battery          {plate.get('bb8BatteryPercentage')}%  ({plate.get('batteryStatus')})")
    print(f"  Temperature      {plate.get('temperature')}")
    print(f"  Last LTE sync    {when(plate.get('lastLteConnectionTimestamp'))}")
    print(f"  Last BLE sync    {when(plate.get('lastBleConnectionTimestamp'))}")
    print(f"  Firmware         {plate.get('firmwareVersionFlashed')}")
    print(f"  Service plan     {plan.get('name')}  ({plate.get('servicePlanStatus')})")
    print(f"  Temp plate       {veh.get('hasTemporaryLicensePlate')}  expires {when(veh.get('trpExpirationDate'))}")
    print(f"  Background       {cust.get('backgroundColor')}   banner {cust.get('bannerId')}")
    flags = cust.get("customization") or {}
    print("  Customizable     " + (", ".join(k.replace("Customizable", "")
                                            for k, v in flags.items() if v is True) or "nothing"))


def cmd_status(r: Reviver, args) -> None:
    p = pick_plate(r, args)
    out = {
        "me": r.me(), "plates": r.plates(), "plate": r.plate(p["serial"]),
        "vehicle": r.vehicle(p["vehicleId"]), "service_plan": r.service_plan(p["serial"]),
        "customization": r.customization(p["serial"]), "features": r.features(p["serial"]),
    }
    dest = args.out or "reviver_status.json"
    Path(dest).write_text(json.dumps(out, indent=2))
    print(f"[+] Wrote {dest} (contains personal data, keep it private)")


def cmd_notifications(r: Reviver, args) -> None:
    for n in r.notifications()[: args.limit]:
        print(f"{when(n.get('date'))}  {n.get('header')}\n    {n.get('notification')}")


def cmd_location(r: Reviver, args) -> None:
    p = pick_plate(r, args)
    loc = r.last_location(p["vehicleId"], p["companyId"])
    c = (loc or {}).get("coordinates") or {}
    if not c:
        print("No location reported yet.")
        return
    print(f"{c.get('latitude')}, {c.get('longitude')}")
    print(f"https://maps.apple.com/?q={c.get('latitude')},{c.get('longitude')}")


def cmd_trips(r: Reviver, args) -> None:
    p = pick_plate(r, args)
    data = r.trips(p["vehicleId"], p["companyId"], days=args.days)
    print(f"{data['totalCount']} trip(s) in the last {args.days} days")
    for t in data["trips"]:
        miles = (t.get("distance") or 0) / 1609.344
        print(f"  {when(t.get('startDate'))} -> {when(t.get('endDate'))}  {miles:6.1f} mi   "
              f"{t.get('startAddress') or ''}  ->  {t.get('endAddress') or ''}")


def cmd_banners(r: Reviver, args) -> None:
    q = (args.search or "").lower()
    for group, items in r.banners(pick_plate(r, args)["serial"]).items():
        hits = [b for b in items if not q or q in (b["text"] or b["name"] or "").lower()]
        if args.category and args.category.lower() not in group.lower():
            continue
        if hits:
            print(f"== {group}")
            for b in hits:
                print(f"  {b['id']:>8}  {b['text'] or b['name']}")


def cmd_image(r: Reviver, args) -> None:
    data, _ = r.plate_image(pick_plate(r, args)["vehicleId"])
    Path(args.out).write_bytes(data)
    print(f"[+] Saved the plate's current image to {args.out}")


def cmd_preview(r: Reviver, args) -> None:
    p = pick_plate(r, args)
    cur = r.customization(p["serial"])
    bg = BACKGROUNDS.get(args.background, cur.get("backgroundColor"))
    data, _ = r.preview(p["serial"], bg, args.banner or cur.get("bannerId"), cur.get("logoId"))
    Path(args.out).write_bytes(data)
    print(f"[+] Saved a preview to {args.out} (your plate was not changed)")


def cmd_customize(r: Reviver, args) -> None:
    if not (args.background or args.banner):
        sys.exit("Pass --background and/or --banner.")
    p = pick_plate(r, args)
    cur, body = r.plan_customization(p["serial"], args.background, args.banner)
    for k in ("backgroundColor", "bannerId"):
        if cur.get(k) != body.get(k):
            print(f"  {k}: {cur.get(k)} -> {body.get(k)}")
    if all(cur.get(k) == body.get(k) for k in ("backgroundColor", "bannerId")):
        print("Already set that way, nothing to do.")
        return
    if args.dry_run:
        print("[dry-run] not sent.")
        return
    if not args.yes and input("Apply this to your REAL plate now? [y/N] ").strip().lower() != "y":
        print("Cancelled.")
        return
    print(r.customize(p["serial"], args.background, args.banner)["message"])


def cmd_get(r: Reviver, args) -> None:
    if not args.path.startswith("/"):
        sys.exit("Path must start with '/'")
    print(json.dumps(r.get(args.path), indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Command line for your Reviver RPLATE account.")
    p.add_argument("--serial", help="Which plate, if the account has more than one.")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("login", help="Log in (prompts for email and password).")
    sub.add_parser("refresh", help="Refresh the access token.")
    sub.add_parser("logout", help="Delete the local token and cookies.")
    sub.add_parser("plates", help="List plates on the account.")
    sub.add_parser("summary", help="Battery, sync, plan, registration and look at a glance.")
    s = sub.add_parser("status", help="Dump raw account, plate and vehicle JSON to a file.")
    s.add_argument("--out", default=None)
    n = sub.add_parser("notifications", help="Recent notifications.")
    n.add_argument("--limit", type=int, default=20)
    sub.add_parser("location", help="Last reported location.")
    t = sub.add_parser("trips", help="Recent trips.")
    t.add_argument("--days", type=int, default=30)
    b = sub.add_parser("banners", help="Banners Reviver offers this plate.")
    b.add_argument("--search")
    b.add_argument("--category")
    i = sub.add_parser("image", help="Save the plate's current display image.")
    i.add_argument("--out", default="plate.png")
    v = sub.add_parser("preview", help="Render a proposed look without changing the plate.")
    v.add_argument("--background", choices=list(BACKGROUNDS))
    v.add_argument("--banner", type=int)
    v.add_argument("--out", default="preview.png")
    c = sub.add_parser("customize", help="Change background and/or banner on the real plate.")
    c.add_argument("--background", choices=list(BACKGROUNDS))
    c.add_argument("--banner", type=int, help="Banner id from the `banners` command.")
    c.add_argument("--dry-run", action="store_true")
    c.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    g = sub.add_parser("get", help="Authenticated GET of any API path (read-only).")
    g.add_argument("path")
    return p


def main() -> None:
    args = build_parser().parse_args()
    handler = globals()["cmd_" + args.command.replace("-", "_")]
    try:
        handler(Reviver(Path(__file__).resolve().parent), args)
    except NotLoggedIn as e:
        sys.exit(f"{e} Run:  python3 reviver_client.py login")
    except ReviverError as e:
        sys.exit(f"Error ({e.status}): {e}")


if __name__ == "__main__":
    main()
