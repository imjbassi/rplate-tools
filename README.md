# rplate-tools

A web app and command line for your own Reviver RPLATE digital license plate.
They do the day-to-day things the Reviver phone app does, from any browser,
using your own Reviver login.

- **Home:** what the plate is showing right now, battery, last sync, firmware,
  registration status, service plan, insurance and the latest alert.
- **Customize:** switch the background between black and white and pick from
  the banners Reviver offers your plate, with a live preview before anything
  is sent. Publishing asks for confirmation first.
- **Location:** last reported position on a map, plus recent trips with routes
  (needs a plan with real-time data and a plate that has reported a drive).
- **Alerts:** your Reviver notifications.
- **Account:** who is signed in, plate hardware details, and sign out.

It works with any number of plates on the account and needs no IDs. Everything
is discovered from your login.

## What it deliberately leaves alone

Reporting a vehicle stolen, registration renewal, payments, plate transfer,
activation and insurance uploads stay in the official app. They involve the
DMV, law enforcement or money. The only writes here are display
personalization (background and banner), and only when Reviver's server says
your plate allows them. The app checks that permission and that the banner is
one Reviver offers your plate before sending anything.

## Install

Python 3.10 or newer.

    python3 -m venv .venv && source .venv/bin/activate
    python3 -m pip install -r requirements.txt

The direct dependencies are pinned to exact versions in `requirements.txt`.

## The web app

    python3 app.py

It opens http://localhost:8787 in your browser. Sign in with your Reviver
email and password. The password goes through this local app to Reviver and is
not saved by it. The session token stays in this folder and refreshes on its
own, so you stay signed in until you press Sign out.

**From your phone:** run `python3 app.py --lan`. It serves HTTPS on your local
network with a self-signed certificate it makes in `.rplate-tls/` (gitignored)
and prints a one-time code in the terminal. On your phone, on the same Wi-Fi,
open the printed `https://<lan-ip>:8787/` address. Check that the address is
your computer, accept the certificate warning, and enter the code.

The code is shown in the terminal only, works once, is never put in a URL, and
expires after 30 minutes. A correct entry sets an `HttpOnly`, `Secure`,
`SameSite=Strict` session cookie for 12 hours; the session token is random and
separate from the code. Five wrong codes lock entry for 60 seconds. Restart the
app for a new code. The certificate covers localhost and the current LAN
addresses; if your address changes, restart so a new certificate is made, and
accept the warning again. A self-signed certificate cannot prove this server's
identity to the browser, so use `--lan` only on a network you trust.

The app runs on your own computer, not on GitHub Pages or any other host.
Reviver's servers only accept your session from a client that holds your
signing key, so a hosted page could not sign in for you.

## The command line

The same features without a browser.

    python3 reviver_client.py login            # asks for email and password
    python3 reviver_client.py summary          # battery, sync, plan, look
    python3 reviver_client.py notifications
    python3 reviver_client.py location
    python3 reviver_client.py trips --days 30
    python3 reviver_client.py banners --search coffee
    python3 reviver_client.py image --out plate.png        # what the plate shows now
    python3 reviver_client.py preview --banner 721 --background white --out preview.png
    python3 reviver_client.py customize --banner 721 --dry-run
    python3 reviver_client.py customize --background white   # asks before sending
    python3 reviver_client.py status                         # raw JSON dump
    python3 reviver_client.py get /ds/v1/plates/<serial>/service-plan
    python3 reviver_client.py logout

Use `--serial <serial>` before the command to pick a plate on accounts with
more than one.

## Files it keeps

All of these are in `.gitignore`. Keep them private.

| File | What it is |
| --- | --- |
| `.reviver_dpop_key.pem` | The signing key your session is bound to |
| `.reviver_token.json` | Access and refresh tokens |
| `.reviver_cookies.json` | Session cookie |
| `reviver_status.json` | Output of `status`, holds personal data |

## How it talks to Reviver

The phone app and the rconnect.rplate.com web portal share one backend,
`pr-api.rplate.com`. Its auth is DPoP (RFC 9449):

- **Login:** `POST /api/v1/token` with HTTP Basic auth, a DPoP proof header and
  the body `{"clientType":"USER","dpopJwk":<public key>}`.
- **Every call:** the access token rides in the session cookie, plus a fresh
  ES256 DPoP proof (`htm`, `htu` without query, `iat`, `jti`, and `ath` = hash
  of the token) and `X-Requested-With`. There is no Authorization header.
- **Tokens:** they last about 30 minutes. `POST /api/v1/token/refresh` with a
  proof bound to the refresh token gets a new one. The client does this on its
  own.

This client makes its own signing key. It never reads the browser's key.

### Endpoints used

| Feature | Call |
| --- | --- |
| Account | `GET /ua/v1/users/current?roles=true&permissions=true` |
| Plates on the account | `GET /ds/v1/companies/{companyId}/plates?view=rms_web` |
| Plate state | `GET /ds/v1/plates/{serial}?includeBatteryOrder=true` |
| Vehicle and registration | `GET /ds/v1/vehicles/{vehicleId}?registrations=true` |
| Service plan | `GET /ds/v1/plates/{serial}/service-plan` |
| Current look and permissions | `GET /ds/v1/plates/{serial}/customization` |
| Banner catalog | `GET /ds/v1/plates/{serial}/banners` |
| Banner details | `GET /ds/v1/banner/{id}` |
| Plate image now | `GET /ds/v1/vehicles/{vehicleId}/plate-images/active` |
| Preview a look | `POST /api/v1/pcs/plates/{serial}/customization/preview` |
| Publish a look | `POST /ds/v1/plates/{serial}/plate-customization` |
| Last location | `GET /ds/v1/vehicles/last-locations?companyId=&vehicleId=` |
| Trips | `GET /rs/v1/reports/trips?vehicleId=&startDate=&endDate=&isPaged=true` |
| Trip route | `GET /rs/v1/reports/polylines?vehicleIds=&startDate=&endDate=` |
| Distance | `GET /rs/v1/reports/distance?vehicleIds=&startDate=&endDate=` |
| Notifications | `GET /ua/v1/users/notifications?formatBody=true` |

Two quirks worth knowing. The preview takes `{"background", "bannerId",
"logoId"}`, but it always renders the light version, so a black background is
shown by inverting that image, the same look the plate produces. Publishing
sends the full customization object back with the changed fields, which is
what the portal does.

## The web app's own safety

- It listens on 127.0.0.1 only, unless you pass `--lan`.
- With `--lan` it listens on all interfaces over HTTPS (TLS 1.2 or newer) with
  the generated self-signed certificate, so the Reviver password and session
  never cross the LAN in plaintext.
- Requests must carry the local host name, which blocks DNS rebinding, and API
  calls must carry a custom header, which other websites cannot add. In `--lan`
  mode the page and every asset need a session cookie obtained by the one-time
  code exchange; the cookie is `HttpOnly`, `Secure` and `SameSite=Strict`.
- The one-time code is single-use, never stored on disk and never placed in a
  URL. Five wrong unlock attempts lock entry for 60 seconds, and ten failed
  sign-ins within five minutes are refused.
- Leaflet 1.9.4 is served from `web/vendor/leaflet/` rather than a CDN, under a
  Content-Security-Policy with `script-src 'self'`. Opening the map still makes
  the browser request map tiles from OpenStreetMap.
- Publishing needs an explicit confirmation flag in the request, on top of the
  confirm dialog.
- Nothing from Reviver is inserted into the page as HTML.

## Tests

    python3 -m unittest discover -s tests -v

No Reviver account, network or Bluetooth adapter is needed. The tests cover the
LAN gate, the single-use code exchange and cookie flags, throttling, certificate
generation and an HTTPS unlock, the CSP and self-hosted Leaflet, sign-in
throttling, HTTPS enforcement for `REVIVER_BASE_URL`, non-JSON login responses,
and numeric id handling. CI runs them on every push and pull request.

`REVIVER_BASE_URL` can point the client at another host, but it must be an
`https://` URL; the client refuses any other scheme rather than sending
credentials or tokens in cleartext.

## Bluetooth inspector

`rplate_inspect.py` is a read-only BLE scanner from the start of this project.
The plate is bonded to the Reviver app and pins its certificate, so Bluetooth
turned out to be a dead end for control. That is why the tools above use the
cloud API. It still works for looking at nearby devices.

    python3 rplate_inspect.py scan --json scan.json
    python3 rplate_inspect.py watch --min-rssi -90
    python3 rplate_inspect.py inspect <ADDRESS> --json device.json

On macOS, give your terminal Bluetooth permission in System Settings > Privacy
& Security > Bluetooth.

`capture_extract.py` pulls endpoints out of a HAR capture with passwords and
tokens redacted. It is what the endpoint map above was first built from.

## License and third-party notices

Copyright (c) 2026 Jaiveer Bassi.

The project code is licensed under the MIT License (see [LICENSE](LICENSE)).
Documentation, figures and data are licensed under Creative Commons Attribution
4.0 International (see [LICENSE-CC-BY-4.0](LICENSE-CC-BY-4.0)). Leaflet 1.9.4
in `web/vendor/leaflet/` is BSD-2-Clause; its license is in
`web/vendor/leaflet/LICENSE`.

## Disclaimer

This is an unofficial tool for your own account and your own plate. It uses a
private API that Reviver does not document, which may change without notice
and may conflict with Reviver's terms of service. Use it at your own risk.
