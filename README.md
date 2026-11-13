# RPLATE BLE Inspector (read-only)

A small macOS Python tool to discover nearby Bluetooth Low Energy (BLE)
devices, identify your own Reviver RPLATE, and inspect its advertised
services and GATT characteristics. It is **read-only**: it enumerates
structure and reads a few standard, side-effect-free characteristics, and
it never writes anything.

## What it does / does not do

- Does: passive advertisement discovery, GATT service/characteristic/
  descriptor enumeration, logging of UUIDs and supported operations
  (read/write/notify/indicate), and reads of standard Device Information
  fields (manufacturer, model, firmware, serial, battery, etc.).
- Does not: write to any characteristic, pair/bond, attempt authentication,
  modify firmware, or touch registration/renewal data. There is no code
  here for any of that.

## Requirements

- macOS with Bluetooth, Python 3.9+.
- Grant your terminal app Bluetooth permission:
  System Settings > Privacy & Security > Bluetooth > enable Terminal/iTerm.
  (Core Bluetooth will otherwise silently return no devices.)

## Install

    python3 -m venv .venv && source .venv/bin/activate
    python3 -m pip install -r requirements.txt

## Use

Discover nearby devices (8s scan), save a log:

    python3 rplate_inspect.py scan --json scan.json

Likely-RPLATE rows are flagged. On macOS the "address" is a Core Bluetooth
UUID, not a MAC. Confirm the plate by proximity: it is usually the
strongest-RSSI unknown device when you stand next to it.

Inspect that device (connect read-only, enumerate GATT, read safe fields):

    python3 rplate_inspect.py inspect <ADDRESS> --json device.json

Read every readable characteristic of your own device (still no writes):

    python3 rplate_inspect.py inspect <ADDRESS> --read-all --json device.json

## Toward an authorized controller -- what you still need

Inspection tells you the *shape* of the interface (which services and
characteristics exist, and which are readable/writable/notify). It does not
tell you the *protocol* spoken over the writable characteristics, and it
does not grant permission to drive the plate. To build a controller that is
authorized rather than reverse-engineered, you would need:

1. The plate's connection/auth model: whether it uses BLE pairing/bonding
   (Just Works, Passkey, or out-of-band) and whether an application-layer
   auth (tokens issued by Reviver's app/cloud, bound to your account) sits
   on top. Inspection can show whether characteristics require an encrypted
   link, but not the credentials.
2. The command protocol/format for any control characteristics: the byte
   framing, op-codes, and expected responses. This is vendor-proprietary.
3. Official access. The supported path is Reviver's own developer/fleet
   program or API, or a direct request to Reviver for documentation or an
   SDK for your device. That keeps you clear of their terms of service and
   of the laws that govern a registration device.

What inspection legitimately gives you to start that conversation: the
device/firmware identifiers, the service and characteristic UUIDs, and the
advertised capabilities -- all facts about hardware you own, useful when
asking the vendor for authorized integration details.

## Cloud client (pr-api.rplate.com)

BLE is a dead end for a bonded plate, so the practical way to control your own
RPLATE is the private cloud backend the Reviver app uses, `pr-api.rplate.com`,
with your own account. `reviver_client.py` is a **read-only** scaffold for it.
It authenticates, caches a token, and fetches your account, vehicle, and plate
state. It makes no write or registration calls.

Reviver publishes no API docs, so you supply the exact paths and payloads once,
from your own captured traffic. Every spot to edit is marked `# TODO(capture)`.

### 1. Capture the calls (once)

Put your phone's traffic through an HTTPS proxy you run, install its CA on the
phone, then log in and personalize your plate in the app while recording:

- the **login** request and the field in its response that holds the token,
- the **read** requests to `pr-api.rplate.com` for your account, vehicles, and
  plate, with their paths and headers.

Paste those into `ENDPOINTS`, `TOKEN_JSON_PATH`, and `build_login_payload()` in
`reviver_client.py`. If the capture shows signed headers (x-timestamp, x-nonce,
x-signature), add them in `_sign()`. Remove the proxy CA from your phone when
you are done.

### 2. Run it

    python3 -m pip install -r requirements.txt
    cp reviver.env.example reviver.env      # fill in your email/password
    set -a; source reviver.env; set +a
    python3 reviver_client.py login
    python3 reviver_client.py status
    python3 reviver_client.py get /vehicles

### Notes

- Credentials are read from the environment, never hard-coded or printed. The
  cached token file and `reviver.env` are in `.gitignore`.
- This is an undocumented private API for your own account. It may break
  Reviver's Terms of Service and can change without notice. Keep it read-only
  until you are sure what each call does.

### Auto-extract endpoints from a capture

`capture_extract.py` reads a HAR export of your capture and prints the
`ENDPOINTS`, `TOKEN_JSON_PATH`, and `AUTH_SCHEME` block to paste into
`reviver_client.py`. Passwords and the token are redacted, and response bodies
are never printed.

    python3 capture_extract.py reviver.har
    python3 capture_extract.py reviver.har --out captured_endpoints.py

Export the HAR from mitmproxy, Proxyman, or Charles. If the app pins its
certificate, the capture holds no Reviver requests and the tool says so.

## What the capture revealed (pr-api.rplate.com)

The web portal (rconnect.rplate.com) and the mobile app share one backend,
`pr-api.rplate.com`, a plain REST API. Auth is DPoP (RFC 9449): the access
token is an ES256 JWT bound to a key via its `cnf.jkt` claim, so every request
carries a signed `DPoP` proof. A copied token alone will not authenticate.

Read endpoints seen for a consumer account (IDs: company <YOUR_COMPANY_ID>, serial
<YOUR_SERIAL>, vehicle <YOUR_VEHICLE_ID>):

- `POST /api/v1/token` and `/api/v1/token/refresh` -- DPoP login / refresh
- `GET  /ua/v1/users/current?roles=true&permissions=true`
- `GET  /ua/v1/companies/{companyId}`
- `GET  /ds/v1/companies/{companyId}/plates?view=rms_web`
- `GET  /ds/v1/plates/{serial}?includeBatteryOrder=true`
- `GET  /ds/v1/plates/{serial}/features`
- `GET  /ds/v1/plates/{serial}/customization`  (the display; writes would PUT here)
- `GET  /ds/v1/vehicles/{vehicleId}?registrations=true`
- `GET  /ds/v1/vehicles/{vehicleId}/registration-details`

`reviver_client.py` generates its own DPoP key and signs every request. It is
read-only. The one unknown is the exact login body for `/api/v1/token`, marked
`TODO(capture)`. Grab it from the web portal with Chrome DevTools open to the
Network tab while you sign in; there is no certificate pinning in a browser.

### Change the plate background (the one write command)

`customize` changes only the plate background, dark or light, and never touches
registration, stolen status, or transfer. It reads the current customization,
shows the change, and asks before sending. The write is
`POST /ds/v1/plates/<serial>/plate-customization`.

    python3 reviver_client.py customize --background white --dry-run   # preview only
    python3 reviver_client.py customize --background white             # asks, then writes
    python3 reviver_client.py customize --background black             # back to dark

For this plate only the background is editable; banner, logo, and font are
locked by its plan or state, and the command refuses if the backend marks the
background non-customizable.

### Tokens expire (~30 min); refresh instead of re-login

The access token lives about 30 minutes. If a read or write returns 401, run:

    python3 reviver_client.py refresh

That uses the saved refresh token to get a fresh access token without re-entering
your password. Only if refresh itself fails do you need to run `login` again.
