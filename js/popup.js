/*
 * Ranger popup.
 */
(() => {
  const { api, isFirefox, KEYS, getSync, setSync, getScope, saveScope, normalizeDomain, isValidDomain, hostInScope, isHttpUrl, uniq } = Ranger;
  const { el, clear, icon, safeLink, toast, copyText, confirmButton, formatBytes } = RangerUI;
  const { extractEndpoints, extractSecrets } = RangerExtract;
  const $ = (id) => document.getElementById(id);

  const MAX_RENDER = 2000; // rows per list, keeps the popup responsive

  const state = {
    tab: null,
    url: null,          // URL object of the active tab (http/https only)
    page: null,         // data collected from the page
    hasHostAccess: false,
    endpoints: new Map(),   // endpoint -> Set(sources)
    secrets: [],
    sinks: [],              // DOM sink / postMessage findings
    sinkFiles: new Map(),   // analysed file name -> code (for "open in deobfuscator")
    sinkErrors: [],
    sinkShowMedium: false,
    scannedExternal: false
  };

  /* ================================================================
   * Page collector - injected into the tab with scripting.executeScript.
   * Must be self-contained (it is serialized).
   * ================================================================ */
  function collectPage() {
    const uniqArr = (a) => [...new Set(a.filter(Boolean))];
    const MAX_JS = 4 * 1024 * 1024;

    const links = uniqArr([
      ...Array.from(document.querySelectorAll("a[href], area[href]"), (a) => a.href),
      ...Array.from(document.querySelectorAll("form[action]"), (f) => f.action),
      ...Array.from(document.querySelectorAll("iframe[src], frame[src]"), (f) => f.src)
    ]);
    const jsLinks = uniqArr(Array.from(document.scripts, (s) => s.src));

    const ct = String(document.contentType || "").toLowerCase();
    const isJsFile = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/.test(ct) ||
      (ct === "text/plain" && /\.m?js$/i.test(location.pathname));

    const inline = [];
    const inlineIsJs = [];   // false for JSON / templates / import maps (still scanned for secrets)
    const JS_TYPE = /^(?:|module|text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript|application\/x-javascript|text\/x-javascript|text\/jscript|text\/livescript)$/i;
    let size = 0;
    const rawPre = isJsFile ? document.querySelector("body > pre") : null;
    if (rawPre) {
      // A .js file opened directly: analyse the file itself.
      const t = rawPre.textContent.slice(0, MAX_JS);
      inline.push(t);
      inlineIsJs.push(true);
      size = t.length;
    }
    for (const s of document.scripts) {
      if (s.src) continue;
      const t = s.textContent;
      if (!t || !t.trim()) continue;
      if (size + t.length > MAX_JS) break;
      size += t.length;
      inline.push(t);
      inlineIsJs.push(JS_TYPE.test((s.getAttribute("type") || "").trim()));
    }

    const inputs = Array.from(document.querySelectorAll("input, textarea, select"), (i) => {
      const type = (i.type || i.tagName).toLowerCase();
      return {
        tag: i.tagName.toLowerCase(),
        type,
        name: i.name || "",
        id: i.id || "",
        // Only hidden values: never read what the user typed into visible fields.
        value: type === "hidden" ? String(i.value || "").slice(0, 500) : "",
        form: i.form ? (i.form.getAttribute("action") || "(self)") + " [" + (i.form.method || "get").toUpperCase() + "]" : ""
      };
    }).slice(0, 2000);

    const comments = [];
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
    while (walker.nextNode() && comments.length < 500) {
      const c = walker.currentNode.nodeValue.trim();
      if (c) comments.push(c.slice(0, 1000));
    }

    // Inline event handlers (onclick=...) and javascript: URLs, for the DOM sink analysis.
    const handlers = [];
    try {
      const snap = document.evaluate('//@*[starts-with(name(), "on")]', document, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
      for (let i = 0; i < snap.snapshotLength && handlers.length < 400; i++) {
        const at = snap.snapshotItem(i);
        if (at.value && at.value.trim()) handlers.push({ where: `<${at.ownerElement.tagName.toLowerCase()} ${at.name}>`, code: at.value.slice(0, 5000) });
      }
    } catch (e) { /* XPath unavailable */ }
    for (const a of document.querySelectorAll('a[href^="javascript:" i], iframe[src^="javascript:" i]')) {
      if (handlers.length >= 450) break;
      let c = (a.getAttribute("href") || a.getAttribute("src") || "").replace(/^\s*javascript:/i, "");
      try { c = decodeURIComponent(c); } catch (e) { /* keep raw */ }
      if (c.trim()) handlers.push({ where: `<${a.tagName.toLowerCase()} javascript: URL>`, code: c.slice(0, 5000) });
    }

    const meta = (n) => {
      const m = document.querySelector(`meta[name="${n}" i], meta[http-equiv="${n}" i]`);
      return m ? m.content : "";
    };

    return {
      url: location.href,
      title: document.title,
      generator: meta("generator"),
      // Icons declared by the page (real files, unlike the browser's re-encoded tab favicon).
      iconLinks: uniqArr(Array.from(document.querySelectorAll('link[rel~="icon" i], link[rel="shortcut icon" i], link[rel~="apple-touch-icon" i]'), (l) => l.href)).slice(0, 6),
      isJsFile,
      csp: meta("content-security-policy"),
      links, jsLinks,
      inlineJs: inline,
      inlineIsJs,
      inlineCount: inline.length,
      inputs,
      inlineHandlers: handlers,
      comments: uniqArr(comments)
    };
  }

  /* ================================================================
   * Init
   * ================================================================ */
  async function init() {
    document.querySelectorAll('[data-bs-tooltip="tooltip"]').forEach((t) => new bootstrap.Tooltip(t, { trigger: "hover" }));
    $("menuReload").addEventListener("click", (e) => { e.preventDefault(); location.reload(); });
    $("aboutBox").textContent = `Ranger v${api.runtime.getManifest().version} · ${isFirefox ? "Firefox" : "Chromium"}`;

    // Pop-out mode: index.html?tabId=N analyses that tab in a full-size browser tab.
    const popTabId = Number(new URLSearchParams(location.search).get("tabId"));
    let tab = null;
    if (popTabId) {
      document.body.classList.add("poppedOut");
      try { tab = await api.tabs.get(popTabId); } catch (e) { tab = null; }
    } else {
      [tab] = await api.tabs.query({ active: true, currentWindow: true });
    }
    state.tab = tab;
    $("popOut").addEventListener("click", async (e) => {
      e.preventDefault();
      if (!state.tab) return;
      await api.tabs.create({ url: api.runtime.getURL("index.html?tabId=" + state.tab.id) });
      if (!popTabId) window.close();
    });
    if (popTabId) $("popOut").classList.add("d-none");
    if (tab && tab.url && isHttpUrl(tab.url)) state.url = new URL(tab.url);

    await checkPermissions();
    checkBackground();
    initScope();
    initProxy();
    initHeaders();
    initUserAgent();
    initTabOpener();
    initCookies();
    initDeobfuscate();
    refreshActiveBadges();

    renderOverview();
    await analysePage();
  }

  /* ---------- host permission (Firefox may not grant it at install) ---------- */
  async function checkPermissions() {
    try {
      state.hasHostAccess = await api.permissions.contains({ origins: ["<all_urls>"] });
    } catch (e) {
      state.hasHostAccess = true;
    }
    $("permBanner").classList.toggle("d-none", state.hasHostAccess);
    $("permGrant").onclick = () => {
      // Must be called synchronously from the click for Firefox.
      api.permissions.request({ origins: ["<all_urls>"] }).then((granted) => {
        if (granted) location.reload();
        else toast("Permission not granted");
      });
    };
  }

  // The popup is re-read from disk on every open, but the background keeps
  // running old code until the extension is reloaded. Detect that.
  const REQUIRED_BACKGROUND_API = 4;
  async function checkBackground() {
    let pong = null;
    try { pong = await Ranger.sendMessage({ type: "ping" }); } catch (e) { pong = null; }
    const stale = !pong || !(pong.api >= REQUIRED_BACKGROUND_API);
    $("staleBanner").classList.toggle("d-none", !stale);
    $("staleReload").onclick = () => api.runtime.reload();
  }

  function needHostAccess() {
    if (state.hasHostAccess) return true;
    toast("Grant site access first (banner at the top)");
    return false;
  }

  /* ================================================================
   * Overview
   * ================================================================ */
  const HIDDEN_PATHS = [
    [".git/HEAD", ".git"], [".git/config", ".git/config"], [".gitignore", ".gitignore"],
    [".svn/entries", ".svn"], [".svn/wc.db", ".svn/wc.db"], [".hg/requires", ".hg"],
    [".bzr/README", ".bzr"], [".env", ".env"], [".DS_Store", ".DS_Store"],
    ["robots.txt", "robots.txt"], ["sitemap.xml", "sitemap.xml"],
    [".well-known/security.txt", "security.txt"], ["crossdomain.xml", "crossdomain.xml"],
    ["server-status", "server-status"]
  ];

  // Best real favicon URL: icon declared by the page, else the browser's tab favicon
  // (if it is a real URL, Firefox gives a re-encoded data: URL), else /favicon.ico.
  function faviconUrl() {
    const declared = ((state.page && state.page.iconLinks) || []).find(isHttpUrl);
    if (declared) return declared;
    if (isHttpUrl(state.tab.favIconUrl)) return state.tab.favIconUrl;
    return state.url.origin + "/favicon.ico";
  }

  function favImg(src) {
    const img = el("img", { height: "42", width: "42", class: "radius10 mt-1 favImg", alt: "", src });
    img.addEventListener("error", () => { img.src = "img/ico/icon48.png"; }, { once: true });
    return img;
  }

  async function renderOverview() {
    const box = clear($("overview"));
    if (!state.url) {
      box.append(el("div", { class: "empty" }, "Ranger works on http(s) pages. This tab: ", (state.tab && state.tab.url) || "unknown"));
      return;
    }
    const host = state.url.hostname;
    const scope = await getScope();
    const inScope = hostInScope(host, scope);
    const fav = state.tab.favIconUrl;
    const favOk = fav && (isHttpUrl(fav) || fav.startsWith("data:image/"));

    const scopeBadge = inScope
      ? el("span", { class: "badge bg-success ms-2" }, "in scope")
      : el("button", { class: "badge bg-secondary border-0 ms-2", title: "Add this domain to scope", onclick: async () => {
          await addScopeDomain(host);
          renderOverview();
        } }, "+ scope");

    box.append(
      el("div", { class: "d-flex" },
        el("div", { class: "flex-shrink-0" },
          favImg(favOk ? fav : faviconUrl())),
        el("div", { class: "flex-grow-1 ms-3 overflow-hidden" },
          el("div", { class: "text-truncate" }, safeLink(state.url.origin, host), scopeBadge),
          el("div", { class: "favRow mt-1" },
            el("div", { class: "input-group input-group-sm favicon flex-nowrap" },
              el("button", { class: "btn btn-outline-secondary text-light", type: "button", title: "Copy favicon URL",
                onclick: () => copyText($("favUrlField").value, "Favicon URL") }, icon("clipboard-fill")),
              el("input", { type: "text", class: "form-control", id: "favUrlField", readonly: true, title: "Favicon URL",
                value: faviconUrl(), onfocus: (e) => e.target.select() })),
            el("button", { class: "btn btn-sm btn-outline-warning radius10 favHashBtn", id: "favHashBtn",
              title: "Compute the favicon hash used by Shodan (http.favicon.hash) and FOFA (icon_hash)",
              onclick: (e) => computeFaviconHashes(e.currentTarget) }, icon("fingerprint"), " Favicon hash"))
        )
      ),
      el("div", { id: "favHashResults" })
    );

    const chips = el("div", { class: "hiddenDir mt-2" });
    const chipEls = {};
    for (const [path, label] of HIDDEN_PATHS) {
      const url = state.url.origin + "/" + path;
      const chip = el("a", { href: url, target: "_blank", rel: "noopener noreferrer", title: url }, label);
      chipEls[path] = chip;
      chips.append(chip);
    }
    const probeBtn = el("button", { class: "btn btn-sm btn-outline-warning radius10 probeBtn", title: "Request each path and show the HTTP status" }, icon("broadcast"), " Probe");
    probeBtn.addEventListener("click", () => probeHidden(chipEls, probeBtn));
    chips.append(probeBtn);
    box.append(chips);
  }

  /* ---------- favicon hash (Shodan / FOFA) ---------- */
  async function computeFaviconHashes(btn) {
    const box = clear($("favHashResults"));
    const fav = state.tab.favIconUrl || "";
    const candidates = [];   // {label, url?, base64?}
    const add = (label, url, force) => {
      if ((!force && candidates.length >= 5) || candidates.some((c) => c.url === url || c.dataUrl === url)) return;
      if (isHttpUrl(url)) candidates.push({ label, url });
      else {
        const b64 = RangerFavicon.base64FromDataUrl(url);
        if (b64) candidates.push({ label, base64: b64, dataUrl: url });
      }
    };
    // 1. icons declared in the page, 2. the browser's tab favicon when it is a real URL
    //    (Firefox hands out a re-encoded data: URL, whose hash would be wrong),
    // 3. /favicon.ico - always included, it is what Shodan indexes most often.
    const declared = (state.page && state.page.iconLinks) || [];
    declared.forEach((u, i) => add(declared.length > 1 ? `page icon ${i + 1}` : "page icon", u));
    if (isHttpUrl(fav)) add("tab favicon", fav);
    add("/favicon.ico", state.url.origin + "/favicon.ico", true);

    const { blocked } = Ranger.filterPageTargets(candidates.filter((c) => c.url).map((c) => c.url), state.url.hostname);
    candidates.forEach((c) => { if (c.url && blocked.includes(c.url)) c.blocked = true; });
    const toFetch = candidates.filter((c) => c.url && !c.blocked);
    if (toFetch.length && !needHostAccess()) return;
    btn.disabled = true;
    box.append(el("div", { class: "empty" }, "Fetching favicon…"));
    // Downloaded directly from the popup (no dependency on the background script).
    const fetched = await Promise.all(toFetch.map((c) => RangerFavicon.fetchIcon(c.url)));
    btn.disabled = false;
    clear(box);

    const seen = new Set();
    for (const c of candidates) {
      let b64 = c.base64;
      let meta = "inline data: icon declared by the page";
      if (c.url) {
        const r = fetched.find((f) => f.url === c.url);
        const fail = (why) => box.append(el("div", { class: "favHashRow miss font12", title: c.url },
          el("b", {}, c.label), " · ", why, el("div", { class: "font11 text-truncate" }, c.url)));
        if (c.blocked) { fail("skipped: points into a private network, but this page is public"); continue; }
        if (!r || r.error) { fail("request failed: " + ((r && r.error) || "unknown error")); continue; }
        if (!r.ok) { fail("HTTP " + r.status); continue; }
        if (!r.size) { fail("empty response"); continue; }
        if (/^text\/html/i.test(r.contentType || "")) { fail("returned an HTML page, not an image (HTTP " + r.status + ")"); continue; }
        b64 = r.base64;
        meta = `HTTP ${r.status} · ${formatBytes(r.size)}${r.contentType ? " · " + r.contentType : ""}`;
      }
      const hash = RangerFavicon.hashFromBase64(b64);
      const links = RangerFavicon.searchLinks(hash);
      const dup = seen.has(hash);
      seen.add(hash);
      box.append(el("div", { class: "favHashRow" },
        el("div", { class: "d-flex align-items-center gap-2" },
          el("code", { class: "favHash" }, String(hash)),
          el("button", { class: "btn btn-link btn-sm p-0 text-light", title: "Copy hash", onclick: () => copyText(String(hash), "Favicon hash") }, icon("clipboard")),
          el("a", { class: "btn btn-sm yellowBtn radius10 py-0 px-2", href: links.shodan, target: "_blank", rel: "noopener noreferrer", title: links.shodanQuery }, "Shodan"),
          el("a", { class: "btn btn-sm btn-light radius10 py-0 px-2", href: links.fofa, target: "_blank", rel: "noopener noreferrer", title: links.fofaQuery }, "FOFA"),
          el("button", { class: "btn btn-link btn-sm p-0 text-light font11", title: "Copy Shodan query", onclick: () => copyText(links.shodanQuery, "Shodan query") }, "copy query")),
        el("div", { class: "font11 text-secondary text-truncate", title: c.url || "" }, c.label + " · " + meta + (dup ? " · same as above" : ""))
      ));
    }
  }

  async function probeHidden(chipEls, btn) {
    if (!needHostAccess()) return;
    btn.disabled = true;
    btn.textContent = "Probing…";
    const origin = state.url.origin;
    const baselineUrl = origin + "/ranger-" + Math.random().toString(36).slice(2, 10);
    const urls = [baselineUrl, ...HIDDEN_PATHS.map(([p]) => origin + "/" + p)];
    const res = await Ranger.sendMessage({ type: "probe", urls });
    btn.disabled = false;
    btn.textContent = "Probe";
    if (!Array.isArray(res)) { toast("Probe failed: " + ((res && res.error) || "unknown error")); return; }

    const base = res[0] || {};
    let found = 0;
    HIDDEN_PATHS.forEach(([path], i) => {
      const r = res[i + 1];
      const chip = chipEls[path];
      chip.querySelectorAll(".st").forEach((n) => n.remove());
      chip.classList.remove("hit", "miss");
      if (!r || r.error) {
        chip.append(el("span", { class: "st" }, " ✕"));
        chip.title = (r && r.error) || "error";
        chip.classList.add("miss");
        return;
      }
      // A 200 that looks exactly like the random-path response is a soft 404.
      const soft404 = base.status === r.status && base.size && Math.abs(base.size - r.size) <= Math.max(32, base.size * 0.05);
      const hit = r.status >= 200 && r.status < 300 && !soft404 && r.size > 0;
      if (hit) found++;
      chip.classList.add(hit ? "hit" : "miss");
      chip.append(el("span", { class: "st" }, " " + r.status));
      chip.title = `${r.url}\nHTTP ${r.status}${r.redirect ? " (redirect)" : ""} · ${formatBytes(r.size || 0)}${r.contentType ? " · " + r.contentType : ""}${soft404 ? "\nLooks like a soft 404" : ""}${r.snippet ? "\n\n" + r.snippet : ""}`;
    });
    toast(found ? `${found} path(s) look interesting` : "Nothing interesting found");
  }

  /* ================================================================
   * Page analysis
   * ================================================================ */
  async function analysePage() {
    const panes = ["links", "jsLinks", "inputs", "comments", "endpoints", "secrets"];
    if (!state.url) {
      panes.forEach((p) => { clear($(p)).append(el("div", { class: "empty" }, "Not available on this page.")); });
      return;
    }
    try {
      const results = await api.scripting.executeScript({ target: { tabId: state.tab.id }, func: collectPage });
      state.page = results && results[0] && results[0].result;
      if (!state.page) throw new Error("no result");
    } catch (e) {
      const msg = "Cannot read this page: " + ((e && e.message) || e) + ". Restricted pages (web stores, browser pages) cannot be analysed; otherwise try reloading the tab.";
      panes.forEach((p) => { clear($(p)).append(el("div", { class: "empty" }, msg)); });
      return;
    }
    const p = state.page;
    if ($("favUrlField")) $("favUrlField").value = faviconUrl();
    renderList($("links"), p.links, { kind: "link", label: "Links", countId: "cnt-links", markExternal: true });
    renderList($("jsLinks"), p.jsLinks, { kind: "link", label: "JS links", countId: "cnt-jsLinks", markExternal: true });
    setCount("cnt-js", p.inlineCount);
    renderInputs(p.inputs);
    renderList($("comments"), p.comments, { kind: "text", label: "Comments", countId: "cnt-comments" });

    const js = p.inlineJs.join("\n;\n");
    extractEndpoints(js).forEach((e) => addEndpoint(e, "inline"));
    state.secrets = extractSecrets(js, "inline").concat(p.comments.length ? extractSecrets(p.comments.join("\n"), "comments") : []);
    renderEndpoints();
    renderSecrets();
    const inlineFiles = p.inlineJs.map((code, i) => ({ name: p.isJsFile ? state.url.href : `inline script #${i + 1}`, code }))
      .filter((f, i) => !p.inlineIsJs || p.inlineIsJs[i] !== false)
      .concat((p.inlineHandlers || []).map((h) => ({ name: "inline handler " + h.where, code: "(function (event) {\n" + h.code + "\n})" })));
    runSinks(inlineFiles);
    $("scanStatus").textContent = `Inline scripts only (${p.inlineCount}). ${p.jsLinks.length} external JS file(s) can be scanned.`;
    $("scanExternal").addEventListener("click", scanExternal);

    // Beautify/highlight lazily: it can be slow on large pages.
    let jsRendered = false;
    $("tab-js").addEventListener("shown.bs.tab", () => {
      if (jsRendered) return;
      jsRendered = true;
      renderJs(js);
    });
    $("copyJs").addEventListener("click", () => copyText($("jsCode").textContent || js, "JavaScript"));
  }

  function setCount(id, n) {
    const node = $(id);
    if (node) node.textContent = n ? String(n) : "";
  }

  function isExternal(u) {
    try { return new URL(u).hostname !== state.url.hostname; } catch (e) { return false; }
  }

  // Generic filterable list with a copy button.
  function renderList(container, items, opts) {
    clear(container);
    setCount(opts.countId, items.length);
    if (!items.length) {
      container.append(el("div", { class: "empty" }, "No " + opts.label.toLowerCase() + " found."));
      return;
    }
    const list = el("div", { class: "rows" });
    const filter = el("input", { class: "form-control form-control-sm listFilter", placeholder: `Filter ${items.length} ${opts.label.toLowerCase()}…` });
    const draw = () => {
      const q = filter.value.toLowerCase();
      const shown = q ? items.filter((i) => i.toLowerCase().includes(q)) : items;
      clear(list);
      shown.slice(0, MAX_RENDER).forEach((item) => {
        if (opts.kind === "link") {
          list.append(el("div", { class: "lnk" + (opts.markExternal && isExternal(item) ? " ext" : "") }, safeLink(item)));
        } else {
          list.append(el("div", { class: "lnk txt" }, item));
        }
      });
      if (shown.length > MAX_RENDER) list.append(el("div", { class: "empty" }, `… ${shown.length - MAX_RENDER} more (use Copy to get all)`));
      return shown;
    };
    filter.addEventListener("input", draw);
    const copyBtn = el("button", { class: "btn yellowBtn btn-sm radius10 px-4" }, "Copy");
    copyBtn.addEventListener("click", () => {
      const q = filter.value.toLowerCase();
      const shown = q ? items.filter((i) => i.toLowerCase().includes(q)) : items;
      copyText(shown.join("\n"), opts.label);
    });
    container.append(filter, list, el("div", { class: "sticky-bottom pt-1 gradientGrey text-center" }, copyBtn));
    draw();
  }

  function renderInputs(inputs) {
    const box = clear($("inputs"));
    setCount("cnt-inputs", inputs.length);
    if (!inputs.length) { box.append(el("div", { class: "empty" }, "No input fields found.")); return; }
    const sorted = inputs.slice().sort((a, b) => (b.type === "hidden") - (a.type === "hidden") || a.name.localeCompare(b.name));
    sorted.forEach((i) => {
      box.append(el("div", { class: "lnk txt inputRow" + (i.type === "hidden" ? " hiddenInput" : "") },
        el("span", { class: "badge text-bg-secondary me-1" }, i.type),
        el("b", {}, i.name || "(no name)"),
        i.id ? el("span", { class: "text-secondary" }, " #" + i.id) : null,
        i.value ? el("span", {}, " = ", el("code", {}, i.value)) : null,
        i.form ? el("div", { class: "font11 text-secondary" }, "form → " + i.form) : null
      ));
    });
    const lines = sorted.map((i) => `${i.type}\t${i.name}\t${i.id}\t${i.value}`);
    const copyBtn = el("button", { class: "btn yellowBtn btn-sm radius10 px-4", onclick: () => copyText(lines.join("\n"), "Inputs") }, "Copy");
    box.append(el("div", { class: "sticky-bottom pt-1 gradientGrey text-center" }, copyBtn));
  }

  function renderJs(js) {
    const code = $("jsCode").querySelector("code");
    if (!js.trim()) { code.textContent = "// No inline JavaScript on this page."; return; }
    let out = js;
    try {
      if (js.length < 1.5 * 1024 * 1024 && typeof js_beautify === "function") out = js_beautify(js, { indent_size: 2 });
    } catch (e) { /* show raw */ }
    code.textContent = out;
    try {
      if (out.length < 300 * 1024 && window.hljs) hljs.highlightElement(code);
    } catch (e) { /* plain text is fine */ }
  }

  /* ---------- endpoints & secrets ---------- */
  function addEndpoint(e, source) {
    if (!state.endpoints.has(e)) state.endpoints.set(e, new Set());
    state.endpoints.get(e).add(source);
  }

  function resolveEndpoint(e) {
    try {
      if (/^(?:[a-z]+:)?\/\//i.test(e) || e.startsWith("/") || e.startsWith("./") || e.startsWith("../")) {
        return new URL(e, state.url.href).href;
      }
    } catch (err) { /* ignore */ }
    return null;
  }

  function renderEndpoints() {
    const all = [...state.endpoints.keys()].sort();
    const box = $("endpoints");
    clear(box);
    setCount("cnt-endpoints", all.length);
    if (!all.length) { box.append(el("div", { class: "empty" }, "No endpoints found.")); return; }
    const list = el("div", { class: "rows" });
    const filter = el("input", { class: "form-control form-control-sm listFilter", placeholder: `Filter ${all.length} endpoints…` });
    const current = () => {
      const q = filter.value.toLowerCase();
      return q ? all.filter((e) => e.toLowerCase().includes(q)) : all;
    };
    const draw = () => {
      clear(list);
      const shown = current();
      shown.slice(0, MAX_RENDER).forEach((e) => {
        const resolved = resolveEndpoint(e);
        const sources = [...state.endpoints.get(e)];
        list.append(el("div", { class: "lnk", title: "Found in: " + sources.join(", ") },
          resolved ? safeLink(resolved, e) : el("span", {}, e),
          sources.some((s) => s !== "inline") ? el("span", { class: "srcTag" }, sources.length > 1 ? sources.length + " files" : shortName(sources[0])) : null));
      });
      if (shown.length > MAX_RENDER) list.append(el("div", { class: "empty" }, `… ${shown.length - MAX_RENDER} more`));
    };
    filter.addEventListener("input", draw);
    const copyBtn = el("button", { class: "btn yellowBtn btn-sm radius10 px-4", onclick: () => copyText(current().join("\n"), "Endpoints") }, "Copy");
    const copyAbs = el("button", { class: "btn btn-light btn-sm radius10 px-3 ms-1", title: "Copy as absolute URLs where possible",
      onclick: () => copyText(current().map((e) => resolveEndpoint(e) || e).join("\n"), "URLs") }, "Copy as URLs");
    box.append(filter, list, el("div", { class: "sticky-bottom pt-1 gradientGrey text-center" }, copyBtn, copyAbs));
    draw();
  }

  function shortName(u) {
    try { return new URL(u).pathname.split("/").pop() || u; } catch (e) { return u; }
  }

  function renderSecrets() {
    const box = clear($("secrets"));
    const list = state.secrets;
    setCount("cnt-secrets", list.length);
    if (!list.length) { box.append(el("div", { class: "empty" }, "No secrets detected.")); return; }
    list.slice(0, 500).forEach((s) => {
      box.append(el("div", { class: "secret sev-" + s.severity },
        el("div", { class: "d-flex align-items-center" },
          el("span", { class: "badge me-2 sevBadge" }, s.severity),
          el("b", { class: "flex-grow-1" }, s.type),
          el("button", { class: "btn btn-link btn-sm p-0 text-light", title: "Copy value", onclick: () => copyText(s.value, s.type) }, icon("clipboard"))),
        el("div", { class: "mono secretVal" }, s.value),
        el("div", { class: "font11 text-secondary mono text-truncate", title: s.context }, s.context),
        el("div", { class: "font11 text-secondary" }, "source: ", s.source === "inline" || s.source === "comments" ? s.source : safeLink(s.source, shortName(s.source)))
      ));
    });
    const copyBtn = el("button", { class: "btn yellowBtn btn-sm radius10 px-4",
      onclick: () => copyText(list.map((s) => `[${s.severity}] ${s.type}: ${s.value}  (${s.source})`).join("\n"), "Secrets") }, "Copy all");
    box.append(el("div", { class: "sticky-bottom pt-1 gradientGrey text-center" }, copyBtn));
  }

  async function scanExternal() {
    if (!state.page || state.scannedExternal) return;
    if (!needHostAccess()) return;
    const target = Ranger.filterPageTargets(state.page.jsLinks.filter(isHttpUrl), state.url.hostname);
    const urls = target.allowed;
    if (target.blocked.length) {
      state.sinkErrors.push(`Skipped ${target.blocked.length} script(s) on private-network addresses (this page is public): ${target.blocked.slice(0, 3).join(", ")}${target.blocked.length > 3 ? ", …" : ""}`);
    }
    if (!urls.length) { toast(target.blocked.length ? "All external scripts point into a private network: skipped" : "No external JS files on this page"); renderSinks(); return; }
    const btn = $("scanExternal");
    btn.disabled = true;
    $("scanStatus").textContent = `Downloading ${Math.min(urls.length, 50)} JS file(s)…`;
    const res = await Ranger.sendMessage({ type: "fetchTexts", urls, maxBytes: 10 * 1024 * 1024 });
    btn.disabled = false;
    if (!Array.isArray(res)) { $("scanStatus").textContent = "Scan failed: " + ((res && res.error) || "unknown"); return; }
    state.scannedExternal = true;
    let ok = 0;
    let failed = 0;
    let bytes = 0;
    for (const r of res) {
      if (!r || !r.text) { failed++; continue; }
      ok++;
      bytes += r.size || 0;
      extractEndpoints(r.text).forEach((e) => addEndpoint(e, r.url));
      state.secrets.push(...extractSecrets(r.text, r.url));
    }
    res.filter((r) => r && r.truncated).forEach((r) => state.sinkErrors.push(`${shortName(r.url)}: larger than 10 MB, only the first 10 MB was analysed`));
    runSinks(res.filter((r) => r && r.text).map((r) => ({ name: r.url, code: r.text })));
    const order = { high: 0, medium: 1, info: 2 };
    state.secrets.sort((a, b) => order[a.severity] - order[b.severity]);
    renderEndpoints();
    renderSecrets();
    $("scanStatus").textContent = `Inline + ${ok} external file(s) (${formatBytes(bytes)})${failed ? `, ${failed} failed` : ""}${urls.length > 50 ? ", first 50 only" : ""}.`;
    btn.replaceChildren(icon("check2"), " Scanned");
    btn.disabled = true;
  }

  /* ---------- DOM sinks & postMessage (static analysis in a Web Worker) ---------- */
  let sinkWorker = null;
  let sinkJobs = 0;
  let sinkPending = 0;

  function runSinks(files) {
    files = files.filter((f) => f.code && f.code.trim());
    if (!files.length) { renderSinks(); return; }
    files.forEach((f) => state.sinkFiles.set(f.name, f.code));
    if (!sinkWorker) {
      try {
        sinkWorker = new Worker("js/sinks-worker.js");
      } catch (e) {
        state.sinkErrors.push("Could not start the analysis worker: " + e.message);
        renderSinks();
        return;
      }
      sinkWorker.onmessage = (ev) => {
        const m = ev.data || {};
        if (m.done) {
          sinkPending--;
          for (const r of m.results) {
            state.sinks.push(...r.findings);
            if (r.error) state.sinkErrors.push(`${shortName(r.file)}: ${r.error}`);
          }
          renderSinks();
        } else if (typeof m.progress === "number") {
          renderSinks(`Analysing ${m.progress + 1} / ${m.total}: ${shortName(m.name)}…`);
        }
      };
      sinkWorker.onerror = (e) => { sinkPending = 0; state.sinkErrors.push("Analysis worker error: " + (e.message || "unknown")); renderSinks(); };
    }
    sinkPending++;
    sinkWorker.postMessage({ id: ++sinkJobs, files });
    renderSinks("Analysing…");
  }

  const { describeFinding, mergeMessageFindings, groupFindings } = RangerSinkView;

  function sinkCard(g) {
    const f = g.first;
    const lines = [...new Set(g.items.map((i) => i.line))];
    const where = `${shortName(g.file)} · line ${lines.slice(0, 5).join(", ")}${lines.length > 5 ? ` (+${lines.length - 5} more)` : ""}`;
    const copy = () => copyText(`${g.text}\n${g.why}\n${g.file} line ${lines.join(", ")}\n${f.code || f.snippet}`, "Finding");
    return el("div", { class: "sinkItem sev-" + g.severity },
      el("div", { class: "sinkTop" },
        el("div", { class: "sinkText" }, g.text, g.items.length > 1 ? el("span", { class: "sinkTimes" }, ` ×${g.items.length}`) : null),
        el("button", { class: "sinkBtn", title: "Copy this finding", onclick: copy }, icon("clipboard")),
        el("button", { class: "sinkBtn", title: "Open the file in the deobfuscator", onclick: () => openInDeobfuscator(g.file) }, icon("braces"))),
      el("div", { class: "mono sinkCode", title: f.snippet }, f.code || f.snippet),
      el("div", { class: "sinkMeta", title: g.why },
        isHttpUrl(g.file) ? safeLink(g.file, where) : el("span", {}, where),
        el("span", { class: "sinkWhy" }, " · " + g.why)));
  }

  function renderSinks(progressText) {
    const box = clear($("sinks"));
    const merged = mergeMessageFindings(state.sinks);
    const likely = groupFindings(merged.filter((f) => f.severity === "high"));
    const review = groupFindings(merged.filter((f) => f.severity !== "high"));
    const all = likely.concat(review);
    const copyAll = () => copyText(all.map((g) => `[${g.severity === "high" ? "LIKELY" : "REVIEW"}] ${g.text}\n    ${g.why}\n    ${g.file} line ${[...new Set(g.items.map((i) => i.line))].join(", ")}\n    ${g.first.code || g.first.snippet}`).join("\n\n"), "Findings");
    setCount("cnt-sinks", likely.length);

    const busy = progressText || sinkPending;
    const summary = busy ? (progressText || "Analysing scripts…")
      : likely.length ? `⚠ ${likely.length} likely issue${likely.length > 1 ? "s" : ""}${review.length ? ` · ${review.length} to review` : ""}`
      : review.length ? `No likely issues · ${review.length} place${review.length > 1 ? "s" : ""} to review`
      : `✓ Nothing risky found${state.scannedExternal ? "" : " in inline scripts"}`;
    box.append(el("div", { class: "sinkSummary " + (likely.length ? "bad" : "ok") },
      el("span", { class: "flex-grow-1" }, summary),
      all.length ? el("button", { class: "sinkBtn", title: "Copy all findings", onclick: copyAll }, icon("clipboard")) : null,
      el("span", { class: "sinkInfo", title: "Static analysis of the page's JavaScript.\n\nLikely = data an attacker controls (URL, referrer, window.name, storage, messages from other windows) reaches code that inserts HTML, runs JavaScript or navigates.\nTo review = risky code where the data source is unknown.\n\nThese are leads to verify in the browser, not confirmed bugs." }, icon("info-circle"))));
    state.sinkErrors.forEach((e) => box.append(el("div", { class: "font11 text-warning mb-1" }, e)));

    if (!state.scannedExternal && !busy) {
      box.append(el("div", { class: "sinkHint" }, 'External .js files not checked yet: click "Scan JS files".'));
    }

    if (likely.length) {
      box.append(el("div", { class: "sinkSection" }, "Likely vulnerable"));
      likely.forEach((g) => box.append(sinkCard(g)));
    }
    if (review.length) {
      box.append(el("button", { class: "sinkSection sinkToggle", onclick: () => { state.sinkShowMedium = !state.sinkShowMedium; renderSinks(); } },
        icon(state.sinkShowMedium ? "chevron-down" : "chevron-right"), ` Worth reviewing (${review.length})`));
      if (state.sinkShowMedium) review.forEach((g) => box.append(sinkCard(g)));
    }

  }

  async function openInDeobfuscator(file) {
    const js = state.sinkFiles.get(file) || "";
    await api.storage.local.set({ [KEYS.deobfInput]: { js, source: file, ts: Date.now() } });
    await api.tabs.create({ url: api.runtime.getURL("tools.html#deobfuscate") });
  }

  /* ================================================================
   * Scope
   * ================================================================ */
  async function addScopeDomain(raw) {
    const d = normalizeDomain(raw);
    if (!isValidDomain(d)) { toast("Please enter a valid domain"); return false; }
    const scope = await getScope();
    if (scope.includes(d)) { toast("Domain already in scope"); return false; }
    if (scope.length >= 50) { toast("Maximum 50 scope entries"); return false; }
    await saveScope([d, ...scope]);
    toast(d + " added to scope");
    await onScopeChanged();
    return true;
  }

  async function onScopeChanged() {
    await renderScopeList();
    refreshActiveBadges();
    // Scope-only proxy / header rules depend on the scope list.
    const res = await Ranger.sendMessage({ type: "apply" });
    if (res && !res.ok) console.warn("[Ranger] apply:", res);
  }

  async function renderScopeList() {
    const box = clear($("scopeList"));
    const scope = await getScope();
    if (!scope.length) { box.append(el("div", { class: "text-secondary" }, "No domains in scope.")); return; }
    scope.forEach((d) => {
      const base = Ranger.scopeBase(d);
      box.append(el("div", { class: "btn-group mb-1 me-1", role: "group" },
        el("a", { href: "https://" + base, target: "_blank", rel: "noopener noreferrer", class: "btn btn-sm yellowBtn scopePillL" }, d),
        el("button", { type: "button", class: "btn btn-sm yellowBtn scopePillR", title: "Remove " + d, onclick: async () => {
          await saveScope((await getScope()).filter((x) => x !== d));
          toast(d + " removed");
          await onScopeChanged();
        } }, icon("x"))
      ));
    });
  }

  async function initScope() {
    $("autoCollect").checked = await getSync(KEYS.autoCollect, true);
    $("autoCollect").addEventListener("change", async (e) => {
      await setSync(KEYS.autoCollect, e.target.checked);
      toast("Auto-collect " + (e.target.checked ? "on" : "off"));
      refreshActiveBadges();
    });
    $("scopeAdd").addEventListener("click", async () => {
      if (await addScopeDomain($("scopeInput").value)) $("scopeInput").value = "";
    });
    $("scopeInput").addEventListener("keydown", (e) => { if (e.key === "Enter") $("scopeAdd").click(); });
    $("scopeCurrent").addEventListener("click", () => {
      if (!state.url) { toast("Current tab is not a web page"); return; }
      $("scopeInput").value = normalizeDomain(state.url.hostname);
    });
    confirmButton($("scopeClear"), "Click again to clear", async () => {
      await saveScope([]);
      toast("Scope cleared");
      await onScopeChanged();
    });
    renderScopeList();
  }

  /* ================================================================
   * Proxy / headers / user agent
   * ================================================================ */
  function showStatus(node, ok, text) {
    clear(node).append(el("span", { class: ok ? "text-success" : "text-warning" }, text));
  }

  async function applyAndReport() {
    const res = await Ranger.sendMessage({ type: "apply" });
    refreshActiveBadges();
    return res || { ok: false, proxy: {}, dnr: { errors: ["no response from background"] } };
  }

  async function refreshActiveBadges() {
    const [p, h, u, d, auto, scope] = await Promise.all([getSync(KEYS.proxy, {}), getSync(KEYS.headers, {}), getSync(KEYS.userAgent, {}),
      getSync(KEYS.autoDeobf, false), getSync(KEYS.autoCollect, true), getScope()]);
    // Green border on the control-panel tile of every feature that is switched on.
    const tiles = { scopeTile: auto && scope.length > 0, proxyTile: !!p.enabled, headersTile: !!h.enabled, uaTile: !!u.enabled, deobfTile: !!d };
    for (const [id, on] of Object.entries(tiles)) {
      const t = $(id);
      if (t) t.classList.toggle("tileOn", on);
    }
    const box = clear($("activeBadges"));
    if (tiles.scopeTile) box.append(el("span", { class: "badge activeBadge", title: scope.length + " domain(s) in scope" }, "scope"));
    if (p.enabled) box.append(el("span", { class: "badge activeBadge" }, "proxy"));
    if (h.enabled) box.append(el("span", { class: "badge activeBadge" }, "headers"));
    if (u.enabled) box.append(el("span", { class: "badge activeBadge" }, "UA"));
    if (d) box.append(el("span", { class: "badge activeBadge" }, "deobf"));
  }

  async function initProxy() {
    const cfg = Object.assign({ enabled: false, scheme: "http", host: "127.0.0.1", port: 8080, mode: "all", bypass: "" }, await getSync(KEYS.proxy, {}));
    $("proxyEnabled").checked = !!cfg.enabled;
    $("proxyScheme").value = cfg.scheme;
    $("proxyHost").value = cfg.host;
    $("proxyPort").value = cfg.port;
    $("proxyMode").value = cfg.mode;
    $("proxyBypass").value = cfg.bypass;
    showStatus($("proxyStatus"), true, cfg.enabled ? `Active: ${cfg.scheme}://${cfg.host}:${cfg.port} (${cfg.mode === "scope" ? "scope only" : "all traffic"})` : "Proxy is off.");

    $("proxyBurp").addEventListener("click", () => {
      $("proxyScheme").value = "http";
      $("proxyHost").value = "127.0.0.1";
      $("proxyPort").value = 8080;
    });

    const save = async () => {
      const host = $("proxyHost").value.trim();
      const port = parseInt($("proxyPort").value, 10);
      const enabled = $("proxyEnabled").checked;
      if (enabled && (!/^[a-zA-Z0-9.\-:[\]]+$/.test(host) || !(port > 0 && port < 65536))) {
        showStatus($("proxyStatus"), false, "Enter a valid host and port.");
        $("proxyEnabled").checked = false;
        return;
      }
      const next = { enabled, scheme: $("proxyScheme").value, host, port, mode: $("proxyMode").value, bypass: $("proxyBypass").value.trim() };
      await setSync(KEYS.proxy, next);
      const res = await applyAndReport();
      if (res.proxy && res.proxy.ok) {
        showStatus($("proxyStatus"), true, next.enabled ? `Active: ${next.scheme}://${host}:${port} (${next.mode === "scope" ? "scope only" : "all traffic"})` : "Proxy is off.");
        toast(next.enabled ? "Proxy enabled" : "Proxy disabled");
      } else {
        showStatus($("proxyStatus"), false, "Error: " + ((res.proxy && res.proxy.error) || "unknown"));
      }
    };
    $("proxySave").addEventListener("click", save);
    $("proxyEnabled").addEventListener("change", save);
  }

  function dnrMessage(res, key, onText) {
    const errs = (res.dnr && res.dnr.errors) || [];
    if (errs.length) return [false, errs.join(" · ")];
    return [true, res.dnr && res.dnr.status && res.dnr.status[key] ? onText : "Off."];
  }

  async function initHeaders() {
    const cfg = Object.assign({ enabled: false, list: "", scopeOnly: false }, await getSync(KEYS.headers, {}));
    $("headersEnabled").checked = !!cfg.enabled;
    $("headersList").value = cfg.list;
    $("headersScope").checked = !!cfg.scopeOnly;
    showStatus($("headersStatus"), true, cfg.enabled ? "Active." : "Off.");

    const save = async () => {
      await setSync(KEYS.headers, { enabled: $("headersEnabled").checked, list: $("headersList").value, scopeOnly: $("headersScope").checked });
      const res = await applyAndReport();
      const [ok, text] = dnrMessage(res, "headers", "Active.");
      showStatus($("headersStatus"), ok, text);
      if (ok) toast("Headers saved");
    };
    $("headersSave").addEventListener("click", save);
    $("headersEnabled").addEventListener("change", save);
  }

  const UA_PRESETS = [
    ["Custom", ""],
    ["Chrome · Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"],
    ["Firefox · Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0"],
    ["Safari · macOS", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"],
    ["Safari · iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"],
    ["Chrome · Android", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36"],
    ["Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"],
    ["Bingbot", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"],
    ["curl", "curl/8.5.0"]
  ];

  async function initUserAgent() {
    const sel = $("uaPreset");
    UA_PRESETS.forEach(([name, value], i) => sel.append(el("option", { value: String(i) }, name)));
    const cfg = Object.assign({ enabled: false, value: "", scopeOnly: false }, await getSync(KEYS.userAgent, {}));
    $("uaEnabled").checked = !!cfg.enabled;
    $("uaValue").value = cfg.value;
    $("uaScope").checked = !!cfg.scopeOnly;
    const idx = UA_PRESETS.findIndex(([, v]) => v && v === cfg.value);
    sel.value = String(idx > 0 ? idx : 0);
    showStatus($("uaStatus"), true, cfg.enabled ? "Active." : "Off.");

    sel.addEventListener("change", () => {
      const v = UA_PRESETS[Number(sel.value)][1];
      if (v) $("uaValue").value = v;
    });
    $("uaValue").addEventListener("input", () => { sel.value = "0"; });

    const save = async () => {
      const value = $("uaValue").value.replace(/[\r\n]+/g, " ").trim();
      if ($("uaEnabled").checked && !value) {
        showStatus($("uaStatus"), false, "Enter a User-Agent first.");
        $("uaEnabled").checked = false;
        return;
      }
      await setSync(KEYS.userAgent, { enabled: $("uaEnabled").checked, value, scopeOnly: $("uaScope").checked });
      const res = await applyAndReport();
      const [ok, text] = dnrMessage(res, "userAgent", "Active.");
      showStatus($("uaStatus"), ok, text);
      if (ok) toast("User-Agent saved");
    };
    $("uaSave").addEventListener("click", save);
    $("uaEnabled").addEventListener("change", save);
  }

  /* ================================================================
   * Multi-tab opener
   * ================================================================ */
  function formatDelay(ms) {
    return ms >= 1000 ? (ms / 1000).toFixed(ms % 1000 ? 1 : 0) + " s" : ms + " ms";
  }

  function initTabOpener() {
    let armedCount = 0;
    let poll = null;
    const status = $("tabsStatus");
    const slider = $("tabsDelay");

    const showDelay = () => { $("tabsDelayValue").textContent = formatDelay(Number(slider.value)); };
    getSync(KEYS.tabsDelay, 0).then((v) => { slider.value = String(v); showDelay(); });
    slider.addEventListener("input", showDelay);
    slider.addEventListener("change", () => setSync(KEYS.tabsDelay, Number(slider.value)));

    const setRunning = (running) => {
      $("tabsOpen").classList.toggle("d-none", running);
      $("tabsStop").classList.toggle("d-none", !running);
      $("tabsFromPage").disabled = running;
    };

    // Progress is read from the background job, so it is right even after reopening the popup.
    const refresh = async () => {
      let s;
      try { s = await Ranger.sendMessage({ type: "tabsStatus" }); } catch (e) { s = null; }
      if (!s || !s.ok) { clearInterval(poll); poll = null; setRunning(false); return; }
      setRunning(s.running);
      if (s.running) {
        status.textContent = `Opening tabs: ${s.opened} / ${s.total}, ${formatDelay(s.delay)} apart. You can close this popup.`;
      } else {
        if (s.total) {
          status.textContent = `${s.stopped ? "Stopped" : "Done"}: opened ${s.opened} of ${s.total} tab(s)${s.failed ? `, ${s.failed} failed` : ""}.`;
        }
        clearInterval(poll);
        poll = null;
      }
    };
    const startPolling = () => {
      if (!poll) poll = setInterval(refresh, 400);
      refresh();
    };
    // A job started earlier may still be running (or just finished): show it.
    Ranger.sendMessage({ type: "tabsStatus" }).then((s) => {
      if (s && s.running) startPolling();
      else if (s && s.total) refresh();
    }).catch(() => {});

    $("tabsFromPage").addEventListener("click", () => {
      if (!state.page) { toast("No page data"); return; }
      $("tabsList").value = state.page.links.filter(isHttpUrl).join("\n");
    });
    $("tabsList").addEventListener("input", () => { armedCount = 0; });

    $("tabsOpen").addEventListener("click", async () => {
      const urls = uniq($("tabsList").value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((l) => {
        if (!/^[a-z][a-z0-9+.-]*:/i.test(l)) l = "https://" + l;
        return l;
      }).filter(isHttpUrl));
      if (!urls.length) { status.textContent = "No valid http(s) URLs."; return; }
      const delay = Number(slider.value);
      if (urls.length > 15 && armedCount !== urls.length) {
        armedCount = urls.length;
        const total = delay ? ` over about ${formatDelay(delay * (urls.length - 1))}` : "";
        status.textContent = `This opens ${urls.length} tabs${total}. Click Open again to confirm.`;
        return;
      }
      armedCount = 0;
      const res = await Ranger.sendMessage({ type: "openTabs", urls, delay, windowId: state.tab ? state.tab.windowId : undefined }).catch((e) => ({ ok: false, error: e.message }));
      if (!res || !res.ok) { status.textContent = "Could not open tabs: " + ((res && res.error) || "no response from background (reload Ranger)"); return; }
      startPolling();
    });

    $("tabsStop").addEventListener("click", async () => {
      await Ranger.sendMessage({ type: "stopTabs" }).catch(() => {});
      refresh();
    });
  }

  /* ================================================================
   * Cookie editor
   * ================================================================ */
  const cookieState = { storeId: undefined, list: [], editing: null, loaded: false };

  async function cookieStoreId() {
    try {
      if (isFirefox && state.tab.cookieStoreId) return state.tab.cookieStoreId;
      const stores = await api.cookies.getAllCookieStores();
      const s = stores.find((st) => st.tabIds && st.tabIds.includes(state.tab.id));
      return s ? s.id : undefined;
    } catch (e) {
      return undefined;
    }
  }

  async function getCookies() {
    const q = { url: state.url.href };
    if (cookieState.storeId) q.storeId = cookieState.storeId;
    try {
      return await api.cookies.getAll(q);
    } catch (e) {
      // Firefox with first-party isolation requires firstPartyDomain.
      if (/firstPartyDomain/i.test(String(e.message))) {
        q.firstPartyDomain = null;
        return api.cookies.getAll(q);
      }
      throw e;
    }
  }

  function cookieUrl(domain, path, secure) {
    const host = (domain || state.url.hostname).replace(/^\./, "");
    const scheme = secure || state.url.protocol === "https:" ? "https:" : "http:";
    return `${scheme}//${host}${path || "/"}`;
  }

  function extraKeys(c) {
    const o = {};
    if (cookieState.storeId) o.storeId = cookieState.storeId;
    if (c && c.firstPartyDomain !== undefined) o.firstPartyDomain = c.firstPartyDomain;
    if (c && c.partitionKey) o.partitionKey = c.partitionKey;
    return o;
  }

  function removeCookie(c) {
    return api.cookies.remove({ url: cookieUrl(c.domain, c.path, c.secure), name: c.name, ...extraKeys(c) });
  }

  function setCookie(d, original) {
    const details = {
      url: cookieUrl(d.domain, d.path, d.secure),
      name: d.name,
      value: d.value,
      path: d.path || "/",
      secure: !!d.secure,
      httpOnly: !!d.httpOnly,
      ...extraKeys(original)
    };
    if (d.domain) details.domain = d.domain;            // empty = host-only cookie
    if (d.sameSite && d.sameSite !== "unspecified") details.sameSite = d.sameSite;
    if (d.expirationDate) details.expirationDate = d.expirationDate;
    return api.cookies.set(details);
  }

  async function loadCookies() {
    const listBox = clear($("cookieList"));
    if (!state.url) { listBox.append(el("div", { class: "empty" }, "Not a web page.")); return; }
    if (!state.hasHostAccess) { listBox.append(el("div", { class: "empty" }, "Grant site access to edit cookies.")); return; }
    try {
      cookieState.list = (await getCookies()).sort((a, b) => a.name.localeCompare(b.name));
    } catch (e) {
      listBox.append(el("div", { class: "empty" }, "Cannot read cookies: " + e.message));
      return;
    }
    drawCookies();
  }

  function drawCookies() {
    const listBox = clear($("cookieList"));
    const q = $("cookieFilter").value.toLowerCase();
    const list = cookieState.list.filter((c) => !q || c.name.toLowerCase().includes(q) || c.value.toLowerCase().includes(q));
    setCount("cnt-cookies", cookieState.list.length);
    if (!list.length) { listBox.append(el("div", { class: "empty" }, cookieState.list.length ? "No match." : "No cookies for this site.")); return; }
    list.forEach((c) => {
      const flags = [
        c.secure ? "Secure" : null,
        c.httpOnly ? "HttpOnly" : null,
        c.sameSite && c.sameSite !== "unspecified" ? "SameSite=" + c.sameSite : null,
        c.session ? "session" : "exp " + new Date(c.expirationDate * 1000).toISOString().slice(0, 10)
      ].filter(Boolean);
      listBox.append(el("div", { class: "cookieRow" },
        el("div", { class: "d-flex align-items-center" },
          el("b", { class: "text-truncate flex-grow-1", title: c.name }, c.name),
          el("button", { class: "btn btn-link btn-sm p-0 ms-2 text-light", title: "Copy value", onclick: () => copyText(c.value, "Cookie value") }, icon("clipboard")),
          el("button", { class: "btn btn-link btn-sm p-0 ms-2 text-light", title: "Edit", onclick: () => openCookieForm(c) }, icon("pencil")),
          el("button", { class: "btn btn-link btn-sm p-0 ms-2 text-danger", title: "Delete", onclick: async () => {
            try { await removeCookie(c); toast("Deleted " + c.name); } catch (e) { toast("Delete failed: " + e.message); }
            loadCookies();
          } }, icon("trash"))),
        el("div", { class: "mono cookieVal", title: c.value }, c.value || "(empty)"),
        el("div", { class: "font11 text-secondary" }, (c.hostOnly ? c.domain + " (host-only)" : c.domain) + " " + c.path + " · " + flags.join(" · "))
      ));
    });
  }

  function toLocalInput(epochSec) {
    if (!epochSec) return "";
    const d = new Date(epochSec * 1000);
    const off = d.getTimezoneOffset() * 60000;
    return new Date(d.getTime() - off).toISOString().slice(0, 16);
  }

  function openCookieForm(c) {
    cookieState.editing = c || null;
    $("cookieForm").classList.remove("d-none");
    $("ckName").value = c ? c.name : "";
    $("ckValue").value = c ? c.value : "";
    $("ckDomain").value = c && !c.hostOnly ? c.domain : "";
    $("ckPath").value = c ? c.path : "/";
    $("ckSecure").checked = c ? c.secure : state.url && state.url.protocol === "https:";
    $("ckHttpOnly").checked = c ? c.httpOnly : false;
    $("ckSameSite").value = c && c.sameSite && c.sameSite !== "unspecified" ? c.sameSite : "";
    $("ckExpires").value = c && !c.session ? toLocalInput(c.expirationDate) : "";
    $("ckName").focus();
  }

  function closeCookieForm() {
    cookieState.editing = null;
    $("cookieForm").classList.add("d-none");
  }

  async function saveCookieForm(e) {
    e.preventDefault();
    const name = $("ckName").value.trim();
    if (!name) { toast("Cookie name is required"); return; }
    const exp = $("ckExpires").value;
    const d = {
      name,
      value: $("ckValue").value,
      domain: $("ckDomain").value.trim(),
      path: $("ckPath").value.trim() || "/",
      secure: $("ckSecure").checked,
      httpOnly: $("ckHttpOnly").checked,
      sameSite: $("ckSameSite").value,
      expirationDate: exp ? Math.floor(new Date(exp).getTime() / 1000) : undefined
    };
    if (d.sameSite === "no_restriction" && !d.secure) { toast("SameSite=None requires Secure"); return; }
    const orig = cookieState.editing;
    try {
      const res = await setCookie(d, orig);
      if (!res) throw new Error((api.runtime.lastError && api.runtime.lastError.message) || "browser rejected the cookie");
      // Renamed / moved: remove the old one.
      if (orig) {
        const origDomain = orig.hostOnly ? "" : orig.domain;
        if (orig.name !== d.name || origDomain !== d.domain || orig.path !== d.path) await removeCookie(orig);
      }
      toast("Cookie saved");
      closeCookieForm();
      loadCookies();
    } catch (err) {
      toast("Save failed: " + err.message);
    }
  }

  function initCookies() {
    cookieStoreId().then((id) => { cookieState.storeId = id; });
    $("offcanvasCookie").addEventListener("show.bs.offcanvas", () => { loadCookies(); });
    $("cookieFilter").addEventListener("input", drawCookies);
    $("cookieNew").addEventListener("click", () => openCookieForm(null));
    $("ckCancel").addEventListener("click", closeCookieForm);
    $("cookieForm").addEventListener("submit", saveCookieForm);
    $("cookieCopyHeader").addEventListener("click", () => {
      copyText(cookieState.list.map((c) => `${c.name}=${c.value}`).join("; "), "Cookie header");
    });
    $("cookieExport").addEventListener("click", () => {
      copyText(JSON.stringify(cookieState.list, null, 2), "Cookies JSON");
    });
    $("cookieImport").addEventListener("click", () => $("cookieImportBox").classList.toggle("d-none"));
    $("cookieImportApply").addEventListener("click", async () => {
      let arr;
      try {
        arr = JSON.parse($("cookieImportText").value);
        if (!Array.isArray(arr)) arr = [arr];
      } catch (e) {
        toast("Invalid JSON");
        return;
      }
      let ok = 0;
      let fail = 0;
      for (const c of arr) {
        if (!c || typeof c.name !== "string") { fail++; continue; }
        try {
          const res = await setCookie({
            name: c.name,
            value: String(c.value ?? ""),
            domain: c.hostOnly ? "" : (c.domain || ""),
            path: c.path || "/",
            secure: !!c.secure,
            httpOnly: !!c.httpOnly,
            sameSite: c.sameSite,
            expirationDate: c.session ? undefined : c.expirationDate
          }, null);
          if (res) ok++; else fail++;
        } catch (e) { fail++; }
      }
      toast(`Imported ${ok} cookie(s)${fail ? `, ${fail} failed` : ""}`);
      $("cookieImportBox").classList.add("d-none");
      loadCookies();
    });
    confirmButton($("cookieDeleteAll"), "Confirm?", async () => {
      let n = 0;
      for (const c of cookieState.list) {
        try { await removeCookie(c); n++; } catch (e) { /* continue */ }
      }
      toast(`Deleted ${n} cookie(s)`);
      loadCookies();
    });
  }

  /* ================================================================
   * Deobfuscate: hand the page JS to the tools page
   * ================================================================ */
  function initDeobfuscate() {
    const open = async () => {
      const js = state.page ? state.page.inlineJs.join("\n;\n") : "";
      await api.storage.local.set({ [KEYS.deobfInput]: { js, source: state.url ? state.url.href : "", ts: Date.now() } });
      await api.tabs.create({ url: api.runtime.getURL("tools.html#deobfuscate") });
    };
    $("deobfBtn2").addEventListener("click", open);

    $("deobfOpenTool").addEventListener("click", open);

    // Control-panel panel: auto-deobfuscate raw .js files opened in a tab.
    const isJsTab = () => !!(state.page && state.page.isJsFile);
    const paint = (on) => {
      $("deobfEnabled").checked = on;
      showStatus($("deobfStatus"), true, on
        ? "Active: .js files opened in a tab are deobfuscated automatically."
        : "Off: .js files are shown as the browser displays them.");
      $("deobfNow").disabled = !isJsTab();
      $("deobfNow").title = isJsTab() ? "" : "The current tab is not a .js file";
    };
    getSync(KEYS.autoDeobf, false).then(paint);
    $("offcanvasDeobf").addEventListener("show.bs.offcanvas", () => getSync(KEYS.autoDeobf, false).then(paint));

    const runOnTab = async () => {
      const res = await Ranger.sendMessage({ type: "deobfTab", tabId: state.tab.id });
      if (!res || !res.ok) showStatus($("deobfStatus"), false, "Could not deobfuscate this tab: " + ((res && res.error) || "unknown"));
      else toast("Tab deobfuscated");
    };

    $("deobfEnabled").addEventListener("change", async (e) => {
      const on = e.target.checked;
      await setSync(KEYS.autoDeobf, on);
      paint(on);
      refreshActiveBadges();
      toast("Auto-deobfuscate " + (on ? "enabled" : "disabled"));
      // Already viewing a JS file: convert it right away.
      if (on && isJsTab()) await runOnTab();
    });
    $("deobfNow").addEventListener("click", runOnTab);
  }

  init().catch((e) => {
    console.error("[Ranger] popup init failed", e);
    toast("Error: " + e.message);
  });
})();
