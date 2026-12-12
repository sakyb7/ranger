/*
 * Ranger background.
 * Chrome: MV3 service worker (loads common.js with importScripts).
 * Firefox: MV3 background scripts (common.js listed in manifest first).
 */
if (typeof importScripts === "function" && typeof Ranger === "undefined") {
  importScripts("common.js");
}

const { api, isFirefox, KEYS, getSync, getScope, scopeBase } = Ranger;

const DEFAULT_PROXY = { enabled: false, scheme: "http", host: "127.0.0.1", port: 8080, mode: "all", bypass: "" };
const DEFAULT_HEADERS = { enabled: false, list: "", scopeOnly: false };
const DEFAULT_UA = { enabled: false, value: "", scopeOnly: false };

// Resource types understood by both Chrome and Firefox DNR.
// main_frame must be listed explicitly, otherwise it is excluded by default.
const RESOURCE_TYPES = [
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object",
  "xmlhttprequest", "ping", "csp_report", "media", "websocket", "other"
];
const RULE_HEADERS = 1;
const RULE_UA = 2;

/* ================= Proxy ================= */

async function getProxyConfig() {
  return Object.assign({}, DEFAULT_PROXY, await getSync(KEYS.proxy, {}));
}

function parseBypass(text) {
  return String(text || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

function globToRegExp(glob) {
  return new RegExp("^" + glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$", "i");
}

function hostMatches(host, scope) {
  return Ranger.hostInScope(host, scope);
}

// ---- Chrome: proxy.settings (fixed servers or PAC script for scope-only mode)
async function applyProxyChrome(cfg, scope) {
  if (!api.proxy || !api.proxy.settings) return { ok: false, error: "proxy API not available" };
  if (!cfg.enabled) {
    await api.proxy.settings.clear({ scope: "regular" });
    return { ok: true, active: false };
  }
  const bypass = parseBypass(cfg.bypass);
  let value;
  if (cfg.mode === "scope") {
    const bases = scope.map(scopeBase);
    if (!bases.length) {
      await api.proxy.settings.clear({ scope: "regular" });
      return { ok: false, active: false, error: "Scope-only mode selected but the scope list is empty" };
    }
    const pacType = { http: "PROXY", https: "HTTPS", socks4: "SOCKS", socks5: "SOCKS5" }[cfg.scheme] || "PROXY";
    const target = `${pacType} ${cfg.host}:${cfg.port}`;
    const pac = `
      var SCOPE = ${JSON.stringify(bases)};
      var BYPASS = ${JSON.stringify(bypass)};
      function FindProxyForURL(url, host) {
        host = host.toLowerCase();
        for (var b = 0; b < BYPASS.length; b++) {
          if (shExpMatch(host, BYPASS[b])) return "DIRECT";
        }
        for (var i = 0; i < SCOPE.length; i++) {
          if (host === SCOPE[i] || dnsDomainIs(host, "." + SCOPE[i])) return ${JSON.stringify(target)};
        }
        return "DIRECT";
      }`;
    value = { mode: "pac_script", pacScript: { data: pac } };
  } else {
    value = {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: cfg.scheme, host: cfg.host, port: Number(cfg.port) },
        bypassList: bypass
      }
    };
  }
  await api.proxy.settings.set({ value, scope: "regular" });
  const state = await api.proxy.settings.get({});
  if (state.levelOfControl !== "controlled_by_this_extension") {
    return { ok: false, active: false, error: "Another extension or policy controls the proxy (" + state.levelOfControl + ")" };
  }
  return { ok: true, active: true };
}

// ---- Firefox: proxy.onRequest (works without private-browsing permission)
if (isFirefox && api.proxy && api.proxy.onRequest) {
  api.proxy.onRequest.addListener(async (details) => {
    try {
      const cfg = await getProxyConfig();
      if (!cfg.enabled) return { type: "direct" };
      let host = "";
      try { host = new URL(details.url).hostname; } catch (e) { return { type: "direct" }; }
      if (parseBypass(cfg.bypass).some((g) => globToRegExp(g).test(host))) return { type: "direct" };
      if (cfg.mode === "scope" && !hostMatches(host, await getScope())) return { type: "direct" };
      const type = { http: "http", https: "https", socks4: "socks4", socks5: "socks" }[cfg.scheme] || "http";
      const info = { type, host: cfg.host, port: Number(cfg.port) };
      if (type === "socks") info.proxyDNS = true;
      return info;
    } catch (e) {
      return { type: "direct" };
    }
  }, { urls: ["<all_urls>"] });

  api.proxy.onError.addListener((err) => console.warn("[Ranger] proxy error:", err && err.message));
}

async function applyProxy() {
  const cfg = await getProxyConfig();
  const scope = await getScope();
  if (isFirefox) {
    // The onRequest listener reads the config live; just validate here.
    if (cfg.enabled && cfg.mode === "scope" && !scope.length) {
      return { ok: false, active: false, error: "Scope-only mode selected but the scope list is empty" };
    }
    return { ok: true, active: !!cfg.enabled };
  }
  return applyProxyChrome(cfg, scope);
}

/* ================= Headers / User-Agent (declarativeNetRequest) ================= */

const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

// "Name: value" per line. "Name:" with an empty value removes the header.
function parseHeaderLines(text) {
  const out = [];
  const errors = [];
  String(text || "").split(/\r?\n/).forEach((line, i) => {
    line = line.trim();
    if (!line || line.startsWith("#")) return;
    const idx = line.indexOf(":");
    if (idx <= 0) { errors.push(`Line ${i + 1}: expected "Name: value"`); return; }
    const header = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!HEADER_NAME_RE.test(header)) { errors.push(`Line ${i + 1}: invalid header name "${header}"`); return; }
    out.push(value === "" ? { header, operation: "remove" } : { header, operation: "set", value });
  });
  return { headers: out, errors };
}

function buildCondition(scopeOnly, scope) {
  const condition = { resourceTypes: RESOURCE_TYPES };
  if (scopeOnly) {
    const domains = Ranger.uniq(scope.map(scopeBase));
    if (!domains.length) return null;
    condition.requestDomains = domains;
  }
  return condition;
}

async function applyDnr() {
  const dnr = api.declarativeNetRequest;
  if (!dnr) return { ok: false, error: "declarativeNetRequest API not available" };

  const headersCfg = Object.assign({}, DEFAULT_HEADERS, await getSync(KEYS.headers, {}));
  const uaCfg = Object.assign({}, DEFAULT_UA, await getSync(KEYS.userAgent, {}));
  const scope = await getScope();
  const rules = [];
  const errors = [];
  const status = { headers: false, userAgent: false };

  if (headersCfg.enabled) {
    const parsed = parseHeaderLines(headersCfg.list);
    errors.push(...parsed.errors);
    const condition = buildCondition(headersCfg.scopeOnly, scope);
    if (!condition) errors.push("Custom headers: scope-only selected but the scope list is empty");
    else if (parsed.headers.length) {
      rules.push({
        id: RULE_HEADERS, priority: 1,
        action: { type: "modifyHeaders", requestHeaders: parsed.headers },
        condition
      });
    }
  }

  const ua = String(uaCfg.value || "").trim();
  if (uaCfg.enabled && ua) {
    const condition = buildCondition(uaCfg.scopeOnly, scope);
    if (!condition) errors.push("User-Agent: scope-only selected but the scope list is empty");
    else {
      rules.push({
        id: RULE_UA, priority: 2,
        action: { type: "modifyHeaders", requestHeaders: [{ header: "User-Agent", operation: "set", value: ua }] },
        condition
      });
    }
  }

  const existing = await dnr.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  try {
    await dnr.updateDynamicRules({ removeRuleIds, addRules: rules });
  } catch (e) {
    errors.push(String((e && e.message) || e));
    // Leave no half-applied state behind.
    await dnr.updateDynamicRules({ removeRuleIds: [RULE_HEADERS, RULE_UA] }).catch(() => {});
    return { ok: false, errors, status };
  }
  rules.forEach((r) => {
    if (r.id === RULE_HEADERS) status.headers = true;
    if (r.id === RULE_UA) status.userAgent = true;
  });
  return { ok: errors.length === 0, errors, status };
}

async function applyAll() {
  const [proxy, dnr] = await Promise.all([
    applyProxy().catch((e) => ({ ok: false, error: String(e.message || e) })),
    applyDnr().catch((e) => ({ ok: false, errors: [String(e.message || e)] }))
  ]);
  return { ok: proxy.ok && dnr.ok, proxy, dnr };
}

/* ================= Toolbar icon: active features ================= */
// Any control-panel feature on: green border around the toolbar icon, and a green
// badge with how many are on. Driven by storage changes, so it is right even when
// a feature is switched from the Tools or Site Data page, or the popup is closed.

const ACTIVE_GREEN = "#2f9e57";   // same green as the popup's active tiles and badges
const FEATURE_LABELS = { scope: "scope", proxy: "proxy", headers: "headers", userAgent: "User-Agent", deobf: "deobfuscator" };
const INDICATOR_KEYS = [KEYS.scope, KEYS.autoCollect, KEYS.proxy, KEYS.headers, KEYS.userAgent, KEYS.autoDeobf];
const ICON_SIZES = [16, 32];
let baseIcons = null;

async function loadBaseIcons() {
  if (!baseIcons) {
    const loaded = {};
    for (const size of ICON_SIZES) {
      const blob = await (await fetch(api.runtime.getURL(`img/ico/icon${size}.png`))).blob();
      loaded[size] = await createImageBitmap(blob);
    }
    baseIcons = loaded;
  }
  return baseIcons;
}

// The normal icon, shrunk slightly, inside a rounded green frame.
function borderedIcon(img, size) {
  const canvas = new OffscreenCanvas(size, size);
  const g = canvas.getContext("2d");
  const line = size <= 16 ? 2 : 3;
  const pad = line;
  g.drawImage(img, pad, pad, size - 2 * pad, size - 2 * pad);
  g.strokeStyle = ACTIVE_GREEN;
  g.lineWidth = line;
  g.beginPath();
  const o = line / 2;
  if (g.roundRect) g.roundRect(o, o, size - line, size - line, size / 4);
  else g.rect(o, o, size - line, size - line);
  g.stroke();
  return g.getImageData(0, 0, size, size);
}

async function updateActionIndicator() {
  const active = await Ranger.getActiveFeatures();
  const names = Object.keys(FEATURE_LABELS).filter((k) => active[k]);
  const n = names.length;
  if (n) {
    const icons = await loadBaseIcons();
    const imageData = {};
    for (const size of ICON_SIZES) imageData[size] = borderedIcon(icons[size], size);
    await api.action.setIcon({ imageData });
    await api.action.setBadgeBackgroundColor({ color: ACTIVE_GREEN });
    if (api.action.setBadgeTextColor) await api.action.setBadgeTextColor({ color: "#ffffff" });
  } else {
    await api.action.setIcon({ path: { 16: "/img/ico/icon16.png", 32: "/img/ico/icon32.png" } });
  }
  await api.action.setBadgeText({ text: n ? String(n) : "" });
  await api.action.setTitle({ title: n ? `Ranger: ${n} active (${names.map((k) => FEATURE_LABELS[k]).join(", ")})` : "Ranger" });
}

let indicatorTimer = null;
function scheduleIndicator() {
  clearTimeout(indicatorTimer);
  indicatorTimer = setTimeout(() => {
    updateActionIndicator().catch((e) => console.warn("[Ranger] toolbar indicator:", e));
  }, 50);
}

api.storage.onChanged.addListener((changes, area) => {
  if (area === "sync" && INDICATOR_KEYS.some((k) => k in changes)) scheduleIndicator();
});
scheduleIndicator();

/* ================= Fetch helpers (popup uses them; host permission bypasses CORS) ================= */

async function readLimited(response, maxBytes) {
  if (!response.body || !response.body.getReader) {
    const t = await response.text();
    return { text: t.slice(0, maxBytes), size: t.length, truncated: t.length > maxBytes };
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > maxBytes) { truncated = true; chunks.push(value.slice(0, value.length - (size - maxBytes))); reader.cancel().catch(() => {}); break; }
    chunks.push(value);
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.length; }
  return { text: new TextDecoder().decode(buf), size, truncated };
}

async function fetchText(url, maxBytes) {
  if (!Ranger.isHttpUrl(url)) return { url, ok: false, error: "not an http(s) URL" };
  try {
    const r = await fetch(url, { credentials: "omit", cache: "no-store", redirect: "follow" });
    const body = await readLimited(r, maxBytes || 5 * 1024 * 1024);
    return { url, ok: r.ok, status: r.status, contentType: r.headers.get("content-type") || "", ...body };
  } catch (e) {
    return { url, ok: false, error: String(e.message || e) };
  }
}

async function probe(url) {
  if (!Ranger.isHttpUrl(url)) return { url, error: "not an http(s) URL" };
  try {
    const r = await fetch(url, { credentials: "omit", cache: "no-store", redirect: "manual" });
    if (r.type === "opaqueredirect" || (r.status >= 300 && r.status < 400)) {
      return { url, status: r.status || 301, redirect: true, size: 0 };
    }
    const body = await readLimited(r, 512 * 1024);
    return {
      url, status: r.status, size: body.size,
      contentType: r.headers.get("content-type") || "",
      snippet: body.text.slice(0, 120)
    };
  } catch (e) {
    return { url, error: String(e.message || e) };
  }
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return out;
}

/* ================= In-tab JS deobfuscation ================= */

async function deobfuscateTab(tabId, frameId) {
  const target = { tabId, frameIds: [frameId || 0] };
  await api.scripting.insertCSS({ target, files: ["css/custom-seaside-dark.css", "css/jsview.css"] });
  await api.scripting.executeScript({
    target,
    files: ["js/dist/beautify.min.js", "js/dist/highlight.min.js", "js/deobf.js", "js/jsview.js"]
  });
  return { ok: true };
}

/* ================= Multi-tab opener (runs here so it survives the popup closing) ================= */

const MAX_TAB_DELAY = 3000;   // ms (matches the popup slider maximum)
const MAX_TABS = 500;
const tabJob = { running: false, total: 0, opened: 0, failed: 0, delay: 0, stop: false };

async function runTabJob(urls, delay, windowId) {
  Object.assign(tabJob, { running: true, total: urls.length, opened: 0, failed: 0, delay, stop: false });
  try {
    for (let i = 0; i < urls.length; i++) {
      if (tabJob.stop) break;
      if (i > 0 && delay > 0) {
        await new Promise((r) => setTimeout(r, delay));
        if (tabJob.stop) break;
      }
      try {
        const props = { url: urls[i], active: false };
        if (typeof windowId === "number") props.windowId = windowId;
        await api.tabs.create(props);
        tabJob.opened++;
      } catch (e) {
        tabJob.failed++;
      }
    }
  } finally {
    tabJob.running = false;
  }
}

function tabJobStatus() {
  const { running, total, opened, failed, delay, stop } = tabJob;
  return { ok: true, running, total, opened, failed, delay, stopped: stop };
}

/* ================= Messaging ================= */

// Content scripts may only ask for the deobfuscating viewer in their own tab.
const contentHandlers = {
  deobfTab: async (msg, sender) => {
    if (!(await getSync(KEYS.autoDeobf, false))) return { ok: false, error: "disabled" };
    return deobfuscateTab(sender.tab.id, sender.frameId);
  }
};

// Bumped whenever the popup starts relying on a new background message,
// so the popup can tell that the running background is outdated.
const BACKGROUND_API = 4;

const handlers = {
  ping: () => ({ ok: true, api: BACKGROUND_API, version: api.runtime.getManifest().version }),
  openTabs: (msg) => {
    if (tabJob.running) return { ok: false, error: "Already opening tabs. Stop that first." };
    const urls = (Array.isArray(msg.urls) ? msg.urls : []).filter(Ranger.isHttpUrl).slice(0, MAX_TABS);
    if (!urls.length) return { ok: false, error: "No valid http(s) URLs" };
    const delay = Math.min(MAX_TAB_DELAY, Math.max(0, Math.round(Number(msg.delay) || 0)));
    runTabJob(urls, delay, msg.windowId); // not awaited: progress is polled with tabsStatus
    return tabJobStatus();
  },
  stopTabs: () => { tabJob.stop = true; return tabJobStatus(); },
  tabsStatus: () => tabJobStatus(),
  // From the popup: run the viewer on a tab right after the toggle is switched on.
  deobfTab: (msg) => deobfuscateTab(msg.tabId, 0),
  apply: () => applyAll(),
  fetchTexts: (msg) => mapLimit((msg.urls || []).slice(0, 50), 4, (u) => fetchText(u, msg.maxBytes)),
  probe: (msg) => mapLimit((msg.urls || []).slice(0, 40), 4, probe),
  status: async () => ({ isFirefox, proxy: await getProxyConfig() })
};

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only extension pages (popup / tools / data) may drive the background.
  const extOrigin = api.runtime.getURL("");
  if (sender.id !== api.runtime.id || !sender.url) return false;
  const fromExtensionPage = sender.url.startsWith(extOrigin);
  const fromContentScript = !fromExtensionPage && sender.tab && typeof sender.tab.id === "number";
  const table = fromExtensionPage ? handlers : fromContentScript ? contentHandlers : null;
  const handler = table && msg && Object.prototype.hasOwnProperty.call(table, msg.type) && table[msg.type];
  if (!handler) return false;
  Promise.resolve()
    .then(() => handler(msg, sender))
    .then((res) => sendResponse(res), (e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
  return true; // async response (Chrome + Firefox)
});

api.runtime.onInstalled.addListener(() => { applyAll().catch((e) => console.warn("[Ranger] apply failed", e)); });
if (api.runtime.onStartup) {
  api.runtime.onStartup.addListener(() => { applyAll().catch((e) => console.warn("[Ranger] apply failed", e)); });
}
