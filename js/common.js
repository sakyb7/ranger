/*
 * Ranger - shared helpers (loaded in background, content script and pages).
 * Works in Chrome (chrome.*, promise based in MV3) and Firefox (browser.*).
 * Must not touch the DOM at load time: it also runs in the service worker.
 */
(function (root) {
  if (root.Ranger) return;

  const api = root.browser && root.browser.runtime ? root.browser : root.chrome;
  const isFirefox = typeof root.browser !== "undefined" &&
    !!(root.browser.runtime && root.browser.runtime.getBrowserInfo);

  const KEYS = {
    scope: "scope",               // sync: array of domains
    autoCollect: "scopeSetting",  // sync: bool, store data for in-scope sites
    proxy: "proxy",               // sync: proxy config
    headers: "headers",           // sync: custom header config
    userAgent: "userAgent",       // sync: user agent config
    autoDeobf: "autoDeobf",       // sync: bool, deobfuscate raw .js files opened in a tab
    tabsDelay: "tabsDelay",       // sync: ms between tabs in the multi-tab opener
    deobfInput: "_ranger_deobf"   // local: JS handed from popup to tools page
  };

  /* ---------- storage ---------- */
  async function getSync(key, fallback) {
    const obj = await api.storage.sync.get(key);
    return obj[key] === undefined ? fallback : obj[key];
  }
  function setSync(key, value) {
    return api.storage.sync.set({ [key]: value });
  }

  // Older versions stored the scope as a JSON string.
  async function getScope() {
    let s = await getSync(KEYS.scope, []);
    if (typeof s === "string") {
      try { s = JSON.parse(s); } catch (e) { s = []; }
    }
    return Array.isArray(s) ? s.filter((d) => typeof d === "string" && d) : [];
  }
  function saveScope(arr) {
    return setSync(KEYS.scope, [...new Set(arr)]);
  }

  // Control-panel features that are switched on. One rule for the popup tiles,
  // the popup header badges and the toolbar icon, so they always agree.
  async function getActiveFeatures() {
    const [auto, scope, proxy, headers, ua, deobf] = await Promise.all([
      getSync(KEYS.autoCollect, true), getScope(), getSync(KEYS.proxy, {}),
      getSync(KEYS.headers, {}), getSync(KEYS.userAgent, {}), getSync(KEYS.autoDeobf, false)
    ]);
    return {
      scope: !!auto && scope.length > 0,
      proxy: !!(proxy && proxy.enabled),
      headers: !!(headers && headers.enabled),
      userAgent: !!(ua && ua.enabled),
      deobf: !!deobf
    };
  }

  /* ---------- scope ---------- */
  // Accepts "example.com", "*.example.com", "sub.example.com", "localhost", IPv4.
  // Pasted URLs are reduced to their hostname.
  function normalizeDomain(input) {
    let d = String(input || "").trim().toLowerCase();
    if (!d) return "";
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(d)) {
      try { d = new URL(d).hostname; } catch (e) { return ""; }
    }
    d = d.replace(/[/?#].*$/, "").replace(/:\d+$/, "").replace(/\.$/, "");
    if (d.startsWith("www.")) d = d.slice(4);
    return d;
  }
  function isValidDomain(d) {
    return /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(d) ||
      /^\d{1,3}(\.\d{1,3}){3}$/.test(d) || d === "localhost";
  }
  // Base domain of a scope entry, without wildcard prefix.
  function scopeBase(entry) {
    return String(entry).toLowerCase().replace(/^\*\./, "").replace(/^\./, "");
  }
  // Exact match or subdomain match. Never a substring match.
  function hostInScope(host, scope) {
    if (!host) return false;
    host = host.toLowerCase().replace(/\.$/, "");
    return scope.some((entry) => {
      const base = scopeBase(entry);
      return host === base || host.endsWith("." + base);
    });
  }

  /* ---------- misc ---------- */
  function uniq(arr) {
    return [...new Set(arr.filter(Boolean))];
  }
  function isHttpUrl(u) {
    try {
      const p = new URL(u).protocol;
      return p === "http:" || p === "https:";
    } catch (e) {
      return false;
    }
  }
  // Loopback / private / link-local / local-only hostnames and IP literals.
  // new URL() already normalises tricks like http://2130706433/ or http://0x7f.1/ to 127.0.0.1.
  function isPrivateHost(hostname) {
    const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h) return false;
    if (h === "localhost" || /\.(?:localhost|local|internal|lan|home\.arpa|intranet|corp)$/.test(h)) return true;
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (v4) {
      const [a, b] = [Number(v4[1]), Number(v4[2])];
      return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    if (h.includes(":")) {
      if (h === "::" || h === "::1") return true;
      if (/^f[cd][0-9a-f]{0,2}:/.test(h) || /^fe[89ab][0-9a-f]?:/.test(h)) return true;   // fc00::/7, fe80::/10
      const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
      if (mapped) return isPrivateHost(mapped[1]);
      const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
      if (mappedHex) {
        const n = (parseInt(mappedHex[1], 16) << 16 >>> 0) + parseInt(mappedHex[2], 16);
        return isPrivateHost([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
      }
    }
    return false;
  }

  // Page-supplied URLs (icons, script src) may only point into a private network when the
  // analysed page is itself on one. Returns {allowed, blocked}.
  function filterPageTargets(urls, pageHost) {
    if (isPrivateHost(pageHost)) return { allowed: urls.slice(), blocked: [] };
    const allowed = [];
    const blocked = [];
    for (const u of urls) {
      let host = "";
      try { host = new URL(u).hostname; } catch (e) { blocked.push(u); continue; }
      (isPrivateHost(host) ? blocked : allowed).push(u);
    }
    return { allowed, blocked };
  }

  // True when the document is a raw JavaScript file rendered by the browser.
  function isJsContentType(contentType, pathname) {
    const t = String(contentType || "").toLowerCase();
    if (/^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/.test(t)) return true;
    return t === "text/plain" && /\.m?js$/i.test(pathname || "");
  }

  function sendMessage(msg) {
    return api.runtime.sendMessage(msg);
  }

  root.Ranger = {
    api, isFirefox, KEYS,
    getSync, setSync, getScope, saveScope, getActiveFeatures,
    normalizeDomain, isValidDomain, scopeBase, hostInScope,
    uniq, isHttpUrl, isJsContentType, isPrivateHost, filterPageTargets, sendMessage
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
