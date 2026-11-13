#!/usr/bin/env python3
"""
rplate_inspect.py -- passive BLE discovery and read-only GATT inspection
for a Reviver RPLATE digital license plate (or any BLE device you own).

Read-only by design:
  * Never writes to any characteristic or descriptor.
  * Enumerates services / characteristics / descriptors and their properties.
  * Reads values only from a small allowlist of standard, side-effect-free
    Bluetooth SIG characteristics unless you pass --read-all.

Commands:
  scan     one-shot discovery, prints a table and optional JSON
  watch    continuous discovery, prints candidates live as they appear
  inspect  connect read-only to one device and enumerate its GATT

macOS note: grant your terminal Bluetooth permission under
  System Settings > Privacy & Security > Bluetooth.
On macOS the "address" is a Core Bluetooth UUID, not a hardware MAC.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone

try:
    from bleak import BleakScanner, BleakClient
    from bleak.exc import BleakError
except ImportError:
    sys.stderr.write(
        "bleak is not installed. Run:  python3 -m pip install -r requirements.txt\n"
    )
    raise SystemExit(1)


def sig_uuid(short: int) -> str:
    return f"0000{short:04x}-0000-1000-8000-00805f9b34fb"


SAFE_READ_CHARS = {
    sig_uuid(0x2A00): "Device Name",
    sig_uuid(0x2A01): "Appearance",
    sig_uuid(0x2A19): "Battery Level",
    sig_uuid(0x2A23): "System ID",
    sig_uuid(0x2A24): "Model Number",
    sig_uuid(0x2A25): "Serial Number",
    sig_uuid(0x2A26): "Firmware Revision",
    sig_uuid(0x2A27): "Hardware Revision",
    sig_uuid(0x2A28): "Software Revision",
    sig_uuid(0x2A29): "Manufacturer Name",
    sig_uuid(0x2A50): "PnP ID",
}

NAME_HINTS = ("rplate", "reviver")

# Label map only. Being listed here does NOT make a device "known/dismissed";
# that is decided by CONSUMER_VENDORS below. A chip-maker id such as Nordic is
# a positive signal for an embedded device like the plate, so it stays a
# candidate.
COMPANY_IDS = {
    6: "Microsoft",
    76: "Apple",
    89: "Nordic Semiconductor",
    101: "Hewlett-Packard",
    117: "Samsung",
    224: "Google",
    961: "Ember",
}

SERVICE_VENDORS = {
    0xFEAA: "Google Eddystone",
    0xFE9F: "Google",
    0xFEAF: "Nest Labs",
    0xFE78: "Hewlett-Packard Enterprise",
    0xFDF7: "HP",
    0xFD5A: "Samsung",
}

# Consumer brands we can safely dismiss as "not your plate".
CONSUMER_VENDORS = {
    "Apple",
    "Google",
    "Google Eddystone",
    "Samsung",
    "Microsoft",
    "Hewlett-Packard",
    "Hewlett-Packard Enterprise",
    "HP",
    "Nest Labs",
    "Ember",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clock() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _short_uuid(u: str):
    u = u.lower()
    if u.startswith("0000") and u.endswith("-0000-1000-8000-00805f9b34fb"):
        try:
            return int(u[4:8], 16)
        except ValueError:
            return None
    return None


def _classify(entry: dict):
    """Guess a vendor and decide if this is a plate candidate.
    Returns (vendor_string, is_candidate)."""
    seen: list[str] = []
    for cid_str in entry["manufacturer_data"]:
        cid = int(cid_str)
        label = COMPANY_IDS.get(cid, f"company 0x{cid:04x}")
        if label not in seen:
            seen.append(label)
    for u in entry["service_uuids"]:
        short = _short_uuid(u)
        if short is not None and short in SERVICE_VENDORS:
            label = SERVICE_VENDORS[short]
            if label not in seen:
                seen.append(label)

    vendor = ", ".join(seen)
    name = (entry["name"] or "").lower()
    name_hint = any(h in name for h in NAME_HINTS)
    non_consumer = [v for v in seen if v not in CONSUMER_VENDORS]
    candidate = name_hint or len(non_consumer) > 0
    return vendor, candidate


def _decode_value(raw: bytes) -> dict:
    out = {"hex": raw.hex(), "len": len(raw)}
    try:
        text = raw.decode("utf-8")
        if text.isprintable():
            out["text"] = text
    except UnicodeDecodeError:
        pass
    return out


def _entry_from_adv(address, name, adv) -> dict:
    return {
        "address": address,
        "name": name,
        "rssi": adv.rssi,
        "tx_power": adv.tx_power,
        "service_uuids": list(adv.service_uuids),
        "manufacturer_data": {
            str(cid): data.hex() for cid, data in adv.manufacturer_data.items()
        },
        "service_data": {k: v.hex() for k, v in adv.service_data.items()},
    }


async def scan(timeout: float, name_filter: str | None) -> list[dict]:
    print(f"[*] Scanning for {timeout:.0f}s ...", file=sys.stderr)
    found = await BleakScanner.discover(timeout=timeout, return_adv=True)

    results: list[dict] = []
    for address, (device, adv) in found.items():
        name = adv.local_name or device.name or ""
        if name_filter and name_filter.lower() not in name.lower():
            continue
        entry = _entry_from_adv(address, name, adv)
        entry["vendor"], entry["candidate"] = _classify(entry)
        results.append(entry)

    results.sort(key=lambda e: (e["rssi"] is None, -(e["rssi"] or -999)))
    return results


async def watch(name_filter: str | None, show_all: bool, min_rssi: int) -> None:
    seen: set[str] = set()

    def callback(device, adv) -> None:
        name = adv.local_name or device.name or ""
        if name_filter and name_filter.lower() not in name.lower():
            return
        if adv.rssi is not None and adv.rssi < min_rssi:
            return
        entry = _entry_from_adv(device.address, name, adv)
        vendor, candidate = _classify(entry)
        if not (candidate or show_all):
            return
        if device.address in seen:
            return
        seen.add(device.address)
        mark = "   <== CANDIDATE" if candidate else ""
        print(
            f"[{_clock()}] {str(adv.rssi):>4}  {(vendor or '(no adv data)'):24}  "
            f"{device.address}  {name or '(no name)'}{mark}"
        )

    scanner = BleakScanner(detection_callback=callback)
    print(
        "[*] Watching continuously. Candidates print as they appear "
        "(use --all for everything). Ctrl-C to stop.",
        file=sys.stderr,
    )
    await scanner.start()
    try:
        while True:
            await asyncio.sleep(1)
    finally:
        await scanner.stop()


async def inspect(address: str, read_all: bool) -> dict:
    print(f"[*] Connecting to {address} (read-only) ...", file=sys.stderr)
    report: dict = {
        "timestamp": _utc_now(),
        "address": address,
        "connected": False,
        "services": [],
        "values": {},
        "errors": [],
    }

    try:
        async with BleakClient(address) as client:
            report["connected"] = client.is_connected
            for service in client.services:
                svc = {
                    "uuid": service.uuid,
                    "description": service.description,
                    "characteristics": [],
                }
                for char in service.characteristics:
                    entry = {
                        "uuid": char.uuid,
                        "description": char.description,
                        "properties": list(char.properties),
                        "handle": char.handle,
                        "descriptors": [
                            {
                                "uuid": d.uuid,
                                "handle": d.handle,
                                "description": d.description,
                            }
                            for d in char.descriptors
                        ],
                    }
                    svc["characteristics"].append(entry)

                    if "read" in char.properties:
                        allow = read_all or char.uuid.lower() in SAFE_READ_CHARS
                        if allow:
                            try:
                                raw = await client.read_gatt_char(char)
                            except Exception as exc:  # noqa: BLE001
                                report["errors"].append(
                                    {"uuid": char.uuid, "op": "read", "error": str(exc)}
                                )
                            else:
                                report["values"][char.uuid] = {
                                    "name": SAFE_READ_CHARS.get(
                                        char.uuid.lower(), char.description
                                    ),
                                    **_decode_value(bytes(raw)),
                                }
                report["services"].append(svc)
    except BleakError as exc:
        report["errors"].append({"op": "connect", "error": str(exc)})
    except Exception as exc:  # noqa: BLE001
        report["errors"].append({"op": "connect", "error": repr(exc)})

    return report


def print_scan_table(rows: list[dict]) -> None:
    if not rows:
        print("No devices found. Make sure Bluetooth is on and the plate is awake.")
        return
    print(f"{'RSSI':>5}  {'Vendor':24}  {'Address':36}  Name")
    print("-" * 96)
    candidates = 0
    for r in rows:
        flag = ""
        if r.get("candidate"):
            flag = "   <-- candidate"
            candidates += 1
        vendor = r.get("vendor") or "(no adv data)"
        print(
            f"{str(r['rssi']):>5}  {vendor:24}  {r['address']:36}  "
            f"{r['name'] or '(no name)'}{flag}"
        )
    print()
    if candidates == 0:
        print("No unknown-vendor candidates. Every device here is a recognized")
        print("consumer brand, so your RPLATE is most likely not advertising right")
        print("now. Wake it via an app sync, then use 'watch' from beside the car.")
    else:
        print("A candidate above advertises an unrecognized vendor. Stand next to")
        print("the plate, confirm it is the strongest such row, then inspect it.")


def print_report(report: dict) -> None:
    print(f"Device: {report['address']}   connected={report['connected']}")
    for svc in report["services"]:
        print(f"\nService {svc['uuid']}  {svc['description']}")
        for c in svc["characteristics"]:
            props = ",".join(c["properties"]) or "-"
            print(f"  Char {c['uuid']}  [{props}]  {c['description']}")
            val = report["values"].get(c["uuid"])
            if val:
                print(f"        value: {val.get('text') or val.get('hex')}")
            for d in c["descriptors"]:
                print(f"        Desc {d['uuid']}  {d['description']}")
    if report["errors"]:
        print("\nErrors:")
        for e in report["errors"]:
            print(f"  {e}")


def save_json(path: str, data) -> None:
    with open(path, "w") as fh:
        json.dump(data, fh, indent=2)
    print(f"[+] Wrote {path}", file=sys.stderr)


async def main_async(args) -> None:
    if args.command == "scan":
        rows = await scan(args.timeout, args.name)
        print_scan_table(rows)
        if args.json:
            save_json(args.json, {"scanned_at": _utc_now(), "devices": rows})
    elif args.command == "watch":
        await watch(args.name, args.all, args.min_rssi)
    elif args.command == "inspect":
        report = await inspect(args.address, args.read_all)
        print_report(report)
        if args.json:
            save_json(args.json, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only BLE discovery and GATT inspection for your RPLATE."
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="One-shot discovery of nearby BLE devices.")
    s.add_argument("--timeout", type=float, default=8.0, help="Scan seconds (default 8).")
    s.add_argument("--name", default=None, help="Only show names containing this text.")
    s.add_argument("--json", default=None, help="Write results to this JSON file.")

    w = sub.add_parser("watch", help="Continuously print candidates as they appear.")
    w.add_argument("--name", default=None, help="Only show names containing this text.")
    w.add_argument("--all", action="store_true", help="Show every device, not just candidates.")
    w.add_argument("--min-rssi", type=int, default=-90, help="Ignore devices weaker than this dBm (default -90).")

    i = sub.add_parser("inspect", help="Connect read-only and enumerate GATT.")
    i.add_argument("address", help="Device address/UUID from scan or watch output.")
    i.add_argument(
        "--read-all",
        action="store_true",
        help="Read every readable characteristic (still no writes; opt-in).",
    )
    i.add_argument("--json", default=None, help="Write the report to this JSON file.")
    return p


def main() -> None:
    args = build_parser().parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\n[!] Stopped.", file=sys.stderr)


if __name__ == "__main__":
    main()
