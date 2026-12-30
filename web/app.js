// RPLATE web app front end. Talks only to the local server (app.py).
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const BG_NAME = { REVIVER_BLACK: "Black", REVIVER_WHITE: "White" };

const state = {
  account: null,
  serial: null,
  overview: null,
  banners: null,
  bannerIndex: new Map(),
  category: "All",
  draft: { background: null, bannerId: null },
  previewUrl: null,
  previewSeq: 0,
  loaded: {},
  map: null,
  mapLayers: [],
};

// ---------- helpers ----------

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

class ApiError extends Error {
  constructor(msg, status, loggedOut) { super(msg); this.status = status; this.loggedOut = loggedOut; }
}

async function api(path, { method = "GET", body, blob = false } = {}) {
  const res = await fetch(path, {
    method,
    headers: { "X-RPlate": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let msg = `Error ${res.status}`, loggedOut = false;
    try { const j = await res.json(); msg = j.error || msg; loggedOut = !!j.loggedOut; } catch {}
    if (loggedOut) showLogin();
    throw new ApiError(msg, res.status, loggedOut);
  }
  return blob ? res.blob() : res.json();
}

const withSerial = (p) => `${p}${p.includes("?") ? "&" : "?"}serial=${encodeURIComponent(state.serial || "")}`;

function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = `toast show${bad ? " bad" : ""}`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.className = "toast"), 3200);
}

function ago(ms) {
  if (!ms) return "–";
  const s = Math.round((Date.now() - Number(ms)) / 1000);
  if (s < 0) return "just now";
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} hr ago`;
  const d = Math.floor(s / 86400);
  return d === 1 ? "yesterday" : `${d} days ago`;
}
const fmtDate = (ms) => (ms ? new Date(Number(ms)).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }) : "–");
const fmtTime = (ms) => (ms ? new Date(Number(ms)).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "–");
const title = (s) => (s ? String(s).toLowerCase().replace(/(^|[\s_])\w/g, (m) => m.toUpperCase()).replace(/_/g, " ") : "–");

function fillDl(el, rows) {
  el.replaceChildren(...rows.filter(Boolean).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "–")]));
}
const pill = (text, tone = "") => h("span", { class: `pill ${tone}` }, text);

function setImg(img, shimmer, blob) {
  const url = URL.createObjectURL(blob);
  const old = img.dataset.url;
  img.onload = () => { img.classList.add("ready"); shimmer.hidden = true; if (old) URL.revokeObjectURL(old); };
  img.dataset.url = url;
  img.src = url;
}

// ---------- auth ----------

function showLogin() {
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#login-form [name=email]").focus();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, btn = f.querySelector("button");
  $("#login-error").textContent = "";
  btn.disabled = true; btn.textContent = "Signing in…";
  try {
    const acct = await api("/api/login", { method: "POST", body: { email: f.email.value, password: f.password.value } });
    f.password.value = "";
    await start(acct);
  } catch (err) {
    $("#login-error").textContent = err.message;
  } finally {
    btn.disabled = false; btn.textContent = "Sign in";
  }
});

$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  location.reload();
});

// ---------- tabs ----------

function openTab(name) {
  $$("#tabs button").forEach((b) => b.dataset.tab === name ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  $$("section[data-panel]").forEach((s) => (s.hidden = s.dataset.panel !== name));
  history.replaceState(null, "", `#${name}`);
  loadTab(name);
  window.scrollTo({ top: 0 });
}
$$("#tabs button").forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tab)));
const TABS = ["home", "customize", "location", "alerts", "account"];
window.addEventListener("hashchange", () => {
  const tab = location.hash.slice(1);
  if (state.overview && TABS.includes(tab)) openTab(tab);
});

async function loadTab(name, force = false) {
  if (state.loaded[name] && !force) return;
  state.loaded[name] = true;
  try {
    if (name === "customize") await loadCustomize();
    if (name === "location") await loadLocation();
    if (name === "alerts") await loadAlerts();
    if (name === "account") renderAccount();
  } catch (err) {
    state.loaded[name] = false;
    if (!err.loggedOut) toast(err.message, true);
  }
}

$("#refresh").addEventListener("click", async () => {
  const btn = $("#refresh");
  btn.classList.add("spin");
  try {
    await loadHome();
    const current = location.hash.slice(1) || "home";
    state.loaded = { [current]: false };
    await loadTab(current, true);
  } catch (err) {
    if (!err.loggedOut) toast(err.message, true);
  } finally {
    btn.classList.remove("spin");
  }
});

// ---------- home ----------

async function loadHome() {
  const ov = await api(withSerial("/api/overview"));
  state.overview = ov;
  state.serial = ov.plate.serial;
  const { plate: p, vehicle: v, plan, look } = ov;

  $("#vehicle-name").textContent = `${v.year ?? ""} ${title(v.make)} ${v.model ?? ""}`.trim();
  $("#vehicle-sub").textContent = [p.number, p.state].filter(Boolean).join(" · ");

  api(withSerial("/api/plate-image"), { blob: true })
    .then((b) => setImg($("#plate-img"), $("#plate-shimmer"), b))
    .catch(() => ($("#plate-caption").textContent = "Could not load the plate image."));
  $("#plate-caption").textContent = `On your plate now${p.imageUpdated ? ` · image updated ${ago(p.imageUpdated)}` : ""}`;

  const batt = p.battery == null ? NaN : Number(p.battery);
  $("#s-battery").textContent = Number.isFinite(batt) ? `${batt}%` : "–";
  const bar = $("#s-battery-bar");
  bar.style.width = `${Number.isFinite(batt) ? Math.max(0, Math.min(100, batt)) : 0}%`;
  bar.style.background = batt < 20 ? "var(--bad)" : batt < 40 ? "var(--warn)" : "var(--good)";
  $("#s-battery-note").textContent = p.batteryReplacement ? "Replacement recommended" : title(p.batteryStatus);

  const lte = Number(p.lastLte) || 0, ble = Number(p.lastBle) || 0;
  const last = Math.max(lte, ble);
  $("#s-sync").textContent = ago(last);
  $("#s-sync-note").textContent = last ? `via ${lte >= ble ? "cellular" : "Bluetooth"}` : "";
  $("#s-status").textContent = title(p.status);
  $("#s-fw").textContent = p.firmware ? `Firmware ${p.firmware}` : "";

  fillDl($("#reg"), [
    ["Plate", v.temporary ? pill("Temporary", "warn") : pill("Permanent", "good")],
    v.temporary && ["Temp plate expires", fmtDate(v.trpExpires)],
    v.expires && ["Expires", fmtDate(v.expires)],
    v.renewalDate && ["Renewal", fmtDate(v.renewalDate)],
    ["Suspended", v.suspended ? pill("Yes", "bad") : "No"],
    v.stolenReported && ["Stolen report", pill("On file", "bad")],
  ]);
  fillDl($("#plan"), [
    ["Plan", plan.name || p.servicePlan || "–"],
    ["Status", p.servicePlanStatus === "Active" || p.servicePlanStatus === "ACTIVE" ? pill("Active", "good") : title(p.servicePlanStatus)],
    ["Real-time data", plan.realTime ? "On" : "Off"],
    ["Messaging", plan.messaging ? "On" : "Off"],
    plan.termMonths && ["Term", `${plan.termMonths} months`],
  ]);
  fillDl($("#ins"), [
    ["Insurer", v.insurer || "–"],
    ["Policy ends", fmtDate(v.insuranceEnds)],
  ]);

  api("/api/notifications").then((list) => {
    const n = list[0];
    $("#latest-alert").replaceChildren(n
      ? h("div", { class: "item" }, h("div", { class: "h" }, n.header, h("time", {}, ago(n.date))), h("div", { class: "b" }, n.notification))
      : "No alerts.");
  }).catch(() => {});

  // Reset the customize draft to what is on the plate.
  state.draft = { background: look.background, bannerId: look.bannerId };
  if (state.loaded.customize) renderCustomize();
}

// ---------- customize ----------

async function loadCustomize() {
  const flags = state.overview.look.flags || {};
  if (flags.bannerCustomizable && !state.banners) {
    $("#banner-list").replaceChildren(h("div", { class: "muted" }, "Loading banners…"));
    state.banners = await api(withSerial("/api/banners"));
    state.bannerIndex = new Map(Object.values(state.banners).flat().map((b) => [b.id, b]));
  }
  renderCustomize();
  refreshPreview();
}

function bannerLabel(id) {
  if (id == null) return "None";
  const b = state.bannerIndex.get(id);
  const text = b ? (b.text || b.name) : (id === state.overview.look.bannerId ? state.overview.look.bannerText : null);
  return text ? text : `Blank`;
}

function renderCustomize() {
  const { look } = state.overview;
  const flags = look.flags || {};

  $$("#bg-seg button").forEach((b) => {
    b.setAttribute("aria-checked", String(b.dataset.bg === state.draft.background));
    b.disabled = !flags.backgroundCustomizable;
  });
  $("#bg-note").textContent = flags.backgroundCustomizable ? "" : "Reviver doesn't allow background changes on this plate right now.";

  const bannerOk = !!flags.bannerCustomizable;
  $("#banner-search").hidden = !bannerOk;
  $("#banner-cats").hidden = !bannerOk;
  $("#banner-note").textContent = bannerOk
    ? `On your plate: ${bannerLabel(look.bannerId)}${look.bannerExpiresOn ? ` · until ${fmtDate(look.bannerExpiresOn)}` : ""}`
    : "Banners unlock once your plate is permanent and your plan allows them.";
  if (!bannerOk) { $("#banner-list").replaceChildren(); $("#banner-count").textContent = ""; }
  else { renderCats(); renderBanners(); }
  renderChanges();
}

function renderCats() {
  const cats = ["All", ...Object.keys(state.banners || {})];
  $("#banner-cats").replaceChildren(...cats.map((c) =>
    h("button", { class: "chip", "aria-pressed": String(c === state.category), onclick: () => { state.category = c; renderCats(); renderBanners(); } }, c)));
}

function renderBanners() {
  const q = $("#banner-search").value.trim().toLowerCase();
  const groups = state.banners || {};
  const seen = new Set();
  let items = [];
  for (const [g, list] of Object.entries(groups)) {
    if (state.category !== "All" && g !== state.category) continue;
    for (const b of list) {
      if (seen.has(b.id)) continue;
      const text = (b.text || b.name || "").toLowerCase();
      if (q && !text.includes(q)) continue;
      seen.add(b.id);
      items.push(b);
    }
  }
  $("#banner-count").textContent = `${items.length} available`;
  const live = state.overview.look.bannerId;
  const shown = items.slice(0, 300);
  $("#banner-list").replaceChildren(...shown.map((b) => h("button", {
    class: "banner", role: "option", "aria-selected": String(b.id === state.draft.bannerId),
    onclick: () => { state.draft.bannerId = b.id; renderBanners(); renderChanges(); refreshPreview(); },
  }, h("span", { class: "t" }, b.text || b.name || "Blank"),
     h("span", { class: "m" }, b.id === live ? "On plate" : b.validityDays ? `${b.validityDays} days` : ""))),
  ...(items.length > shown.length ? [h("div", { class: "fine" }, `Showing ${shown.length} of ${items.length}. Search to narrow it down.`)] : []));
}

$("#banner-search").addEventListener("input", () => renderBanners());
$$("#bg-seg button").forEach((b) => b.addEventListener("click", () => {
  state.draft.background = b.dataset.bg;
  renderCustomize();
  refreshPreview();
}));

function pendingChanges() {
  const { look } = state.overview;
  const out = [];
  if (state.draft.background !== look.background)
    out.push(["Background", BG_NAME[look.background] || look.background, BG_NAME[state.draft.background]]);
  if (state.draft.bannerId !== look.bannerId)
    out.push(["Banner", bannerLabel(look.bannerId), bannerLabel(state.draft.bannerId)]);
  return out;
}

function renderChanges() {
  const ch = pendingChanges();
  $("#publish-bar").hidden = ch.length === 0;
  $("#changes").replaceChildren(...ch.map(([k, a, b], i) =>
    h("span", {}, i ? " · " : "", h("b", {}, `${k}: `), `${a} → ${b}`)));
}

let previewTimer;
function refreshPreview() {
  clearTimeout(previewTimer);
  previewTimer = setTimeout(async () => {
    const seq = ++state.previewSeq;
    $("#preview-img").classList.remove("ready");
    $("#preview-shimmer").hidden = false;
    try {
      const blob = await api("/api/preview", { method: "POST", blob: true, body: {
        serial: state.serial,
        background: BG_NAME[state.draft.background]?.toLowerCase(),
        bannerId: state.draft.bannerId,
      } });
      if (seq === state.previewSeq) {
        // Reviver renders previews light only; the plate's black mode is that image inverted.
        $("#preview-img").classList.toggle("dark", state.draft.background === "REVIVER_BLACK");
        setImg($("#preview-img"), $("#preview-shimmer"), blob);
      }
    } catch (err) {
      if (seq === state.previewSeq) { $("#preview-shimmer").hidden = true; if (!err.loggedOut) toast(`Preview failed: ${err.message}`, true); }
    }
  }, 250);
}

$("#reset").addEventListener("click", () => {
  const { look } = state.overview;
  state.draft = { background: look.background, bannerId: look.bannerId };
  renderCustomize();
  refreshPreview();
});

$("#publish").addEventListener("click", () => {
  const ch = pendingChanges();
  if (!ch.length) return;
  $("#confirm-body").replaceChildren(...ch.map(([k, a, b]) => h("div", {}, h("span", { class: "muted" }, k), h("span", {}, `${a} → `, h("b", {}, b)))));
  $("#confirm").showModal();
});

$("#confirm").addEventListener("close", async () => {
  if ($("#confirm").returnValue !== "ok") return;
  const btn = $("#publish");
  btn.disabled = true; btn.textContent = "Publishing…";
  try {
    const { look } = state.overview;
    const res = await api("/api/customize", { method: "POST", body: {
      serial: state.serial, confirm: true,
      background: state.draft.background !== look.background ? BG_NAME[state.draft.background].toLowerCase() : undefined,
      bannerId: state.draft.bannerId !== look.bannerId ? state.draft.bannerId : undefined,
    } });
    toast(res.message || "Sent to your plate.");
    await loadHome();
    renderCustomize();
  } catch (err) {
    if (!err.loggedOut) toast(err.message, true);
  } finally {
    btn.disabled = false; btn.textContent = "Publish to plate";
  }
});

// ---------- location + trips ----------

function loadLeaflet() {
  if (window.L) return Promise.resolve();
  if (loadLeaflet.p) return loadLeaflet.p;
  loadLeaflet.p = new Promise((resolve, reject) => {
    // Leaflet 1.9.4 is served from this app (web/vendor/leaflet, BSD-2-Clause) rather than
    // a CDN, so the CSP can keep script-src at 'self' and no third party can change the map code.
    document.head.append(h("link", { rel: "stylesheet", href: "/vendor/leaflet/leaflet.css" }));
    const s = h("script", { src: "/vendor/leaflet/leaflet.js" });
    s.onload = resolve;
    s.onerror = () => { loadLeaflet.p = null; reject(new Error("Map library failed to load.")); };
    document.head.append(s);
  });
  return loadLeaflet.p;
}

async function ensureMap() {
  await loadLeaflet();
  $("#map").hidden = false;
  $("#loc-empty").hidden = true;
  if (!state.map) {
    state.map = L.map("map", { zoomControl: true, attributionControl: true });
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19, attribution: "© OpenStreetMap contributors",
    }).addTo(state.map);
  }
  state.mapLayers.forEach((l) => l.remove());
  state.mapLayers = [];
  setTimeout(() => state.map.invalidateSize(), 0);
  return state.map;
}

const accent = () => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#0b63e5";

async function loadLocation() {
  const [loc] = await Promise.all([api(withSerial("/api/location")), loadTrips()]);
  const meta = $("#loc-meta");
  if (!loc.point) {
    $("#map").hidden = true;
    $("#loc-empty").hidden = false;
    $("#loc-empty-text").textContent = loc.realTime
      ? "No location reported yet. It shows up here after the plate reports a drive."
      : "Location needs a plan with real-time data.";
    meta.replaceChildren();
    return;
  }
  const { lat, lng, at, address } = loc.point;
  try {
    const map = await ensureMap();
    const m = L.circleMarker([lat, lng], { radius: 9, color: "#fff", weight: 3, fillColor: accent(), fillOpacity: 1 }).addTo(map);
    state.mapLayers.push(m);
    map.setView([lat, lng], 15);
  } catch (err) {
    $("#loc-empty-text").textContent = err.message;
  }
  meta.replaceChildren(
    h("div", {}, h("div", { style: "font-weight:600" }, address || `${lat.toFixed(5)}, ${lng.toFixed(5)}`),
      h("div", { class: "fine", style: "margin:0" }, at ? `Reported ${ago(at)}` : "Last reported position")),
    h("a", { href: `https://maps.apple.com/?q=${lat},${lng}`, target: "_blank", rel: "noopener" }, "Open in Maps"));
}

$("#trip-days").addEventListener("change", () => loadTrips().catch((e) => toast(e.message, true)));

async function loadTrips() {
  const days = $("#trip-days").value;
  $("#trip-list").replaceChildren(h("div", { class: "muted" }, "Loading trips…"));
  const data = await api(withSerial(`/api/trips?days=${days}`));
  const miles = (m) => (Number(m || 0) / 1609.344).toFixed(1);
  $("#trip-summary").textContent = `${data.totalCount} trip${data.totalCount === 1 ? "" : "s"} in the last ${days} days` +
    (data.distanceMeters ? ` · ${miles(data.distanceMeters)} mi` : "");
  if (!data.trips.length) {
    $("#trip-list").replaceChildren(h("div", { class: "muted", style: "padding:12px 0" }, "No trips in this range."));
    return;
  }
  $("#trip-list").replaceChildren(...data.trips.map((t) => {
    const btn = h("button", { class: "item", "aria-pressed": "false", onclick: () => showTrip(t, btn) },
      h("div", { class: "h" }, `${miles(t.distance)} mi${t.maxSpeed ? ` · top ${Math.round(t.maxSpeed)} mph` : ""}`, h("time", {}, fmtTime(t.startDate))),
      h("div", { class: "b" }, [t.startAddress, t.endAddress].filter(Boolean).join(" → ") || "Address unavailable"));
    return btn;
  }));
}

async function showTrip(t, btn) {
  $$("#trip-list .item").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
  try {
    const map = await ensureMap();
    let paths = [];
    try {
      paths = extractPaths(await api(withSerial(`/api/route?start=${t.startDate}&end=${t.endDate}`)));
    } catch {}
    if (!paths.length && t.startLatitude != null && t.endLatitude != null)
      paths = [[[t.startLatitude, t.startLongitude], [t.endLatitude, t.endLongitude]]];
    if (!paths.length) { toast("No route data for this trip.", true); return; }
    const line = L.polyline(paths, { color: accent(), weight: 5, opacity: .9 }).addTo(map);
    const a = paths[0][0], z = paths.at(-1).at(-1);
    state.mapLayers.push(line,
      L.circleMarker(a, { radius: 7, color: "#fff", weight: 2, fillColor: "#128a43", fillOpacity: 1 }).addTo(map),
      L.circleMarker(z, { radius: 7, color: "#fff", weight: 2, fillColor: "#c62828", fillOpacity: 1 }).addTo(map));
    map.fitBounds(line.getBounds(), { padding: [30, 30] });
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (err) {
    toast(err.message, true);
  }
}

// Route payloads vary, so accept point objects, [lat, lng] pairs or encoded polylines.
function extractPaths(data) {
  const paths = [];
  const isPt = (o) => o && typeof o === "object" && !Array.isArray(o) &&
    (("latitude" in o && "longitude" in o) || ("lat" in o && ("lng" in o || "lon" in o)));
  const toLL = (o) => [Number(o.latitude ?? o.lat), Number(o.longitude ?? o.lng ?? o.lon)];
  (function walk(x) {
    if (Array.isArray(x)) {
      if (x.length > 1 && x.every(isPt)) return paths.push(x.map(toLL));
      if (x.length > 1 && x.every((p) => Array.isArray(p) && p.length >= 2 && typeof p[0] === "number"))
        return paths.push(x.map((p) => [p[0], p[1]]));
      x.forEach(walk);
    } else if (x && typeof x === "object") {
      for (const [k, v] of Object.entries(x)) {
        if (typeof v === "string" && /polyline|points|encoded/i.test(k) && v.length > 4) paths.push(decodePolyline(v));
        else walk(v);
      }
    }
  })(data);
  return paths.filter((p) => p.length > 1 && p.every(([a, b]) => Number.isFinite(a) && Number.isFinite(b)));
}

function decodePolyline(str) {
  let i = 0, lat = 0, lng = 0;
  const out = [];
  while (i < str.length) {
    for (const which of [0, 1]) {
      let shift = 0, result = 0, b;
      do { b = str.charCodeAt(i++) - 63; result |= (b & 0x1f) << shift; shift += 5; } while (b >= 0x20 && i < str.length);
      const d = result & 1 ? ~(result >> 1) : result >> 1;
      if (which === 0) lat += d; else lng += d;
    }
    out.push([lat / 1e5, lng / 1e5]);
  }
  return out;
}

// ---------- alerts ----------

async function loadAlerts() {
  const list = await api("/api/notifications");
  $("#alerts").replaceChildren(...(list.length ? list.map((n) => h("div", { class: "item" },
    h("div", { class: "h" }, h("span", {}, n.requiresAttention ? "⚠︎ " : "", n.header), h("time", { title: fmtTime(n.date) }, ago(n.date))),
    h("div", { class: "b" }, n.notification))) : [h("div", { class: "muted" }, "No notifications.")]));
}

// ---------- account ----------

function renderAccount() {
  const a = state.account || {}, p = state.overview.plate;
  fillDl($("#acct"), [
    ["Name", [a.firstName, a.lastName].filter(Boolean).join(" ") || "–"],
    ["Email", a.email || "–"],
  ]);
  fillDl($("#hw"), [
    ["Serial", p.serial],
    ["Model", p.model],
    ["Firmware", p.firmware],
    p.hardware && ["Hardware", p.hardware],
    p.network && ["Network", p.network],
    p.powerMode && ["Power mode", title(p.powerMode)],
    p.nextCheckIn && ["Next check-in", fmtTime(p.nextCheckIn)],
  ]);
  const plates = state.overview.plates || [];
  $("#plate-pick").hidden = plates.length < 2;
  $("#plate-select").replaceChildren(...plates.map((x) =>
    h("option", { value: x.serial, selected: x.serial === state.serial }, `${x.plateNumber || x.serial} · ${x.year ?? ""} ${x.model ?? ""}`)));
}

$("#plate-select").addEventListener("change", async (e) => {
  state.serial = e.target.value;
  state.banners = null;
  state.loaded = {};
  await loadHome();
  renderAccount();
});

// ---------- boot ----------

async function start(acct) {
  state.account = acct;
  $("#login").hidden = true;
  $("#app").hidden = false;
  await loadHome();
  const tab = location.hash.slice(1);
  openTab(TABS.includes(tab) ? tab : "home");
}

(async () => {
  try {
    const s = await api("/api/session");
    if (!s.loggedIn) return showLogin();
    await start(s);
  } catch (err) {
    if (!err.loggedOut) { showLogin(); $("#login-error").textContent = err.message; }
  }
})();
