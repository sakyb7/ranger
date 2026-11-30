/*
 * Ranger - saved site data page, with a JS scan per site
 * (endpoints, secrets and DOM sinks in the site's collected JS files).
 */
(() => {
  const { api, isHttpUrl } = Ranger;
  const { el, clear, icon, safeLink, toast, copyText, download, confirmButton, formatBytes } = RangerUI;
  const { extractEndpoints, extractSecrets } = RangerExtract;
  const { describeFinding, mergeMessageFindings, groupFindings } = RangerSinkView;
  const $ = (id) => document.getElementById(id);

  const SCAN_PREFIX = "_scan:";   // storage.local key for a site's last scan result
  const MAX_FILES = 5000;         // JS files per scan (same as the most auto-collect stores per site)
  const BATCH = 50;               // files per background download request
  const MAX_ENDPOINTS = 5000;
  const MAX_SECRETS = 1000;
  const MAX_SINKS = 1500;

  let sites = {};                 // host -> {links, jsLinks, firstSeen, lastSeen}
  let scans = {};                 // host -> saved scan result
  const running = new Map();      // host -> progress text while a scan runs
  const stopRequested = new Set(); // hosts whose scan should stop after the current batch
  const openSites = new Set();    // expanded accordion items survive re-renders
  const activeTab = {};           // host -> "endpoints" | "secrets" | "sinks"
  let hasHostAccess = true;

  const shortName = (u) => { try { return new URL(u).pathname.split("/").pop() || u; } catch (e) { return u; } };

  // Site entries are the keys whose value looks like {links: [], jsLinks: []};
  // internal keys start with "_".
  async function loadSites() {
    const all = await api.storage.local.get(null);
    sites = {};
    scans = {};
    for (const [key, v] of Object.entries(all || {})) {
      if (key.startsWith(SCAN_PREFIX)) { scans[key.slice(SCAN_PREFIX.length)] = v; continue; }
      if (key.startsWith("_") || !v || typeof v !== "object") continue;
      if (!Array.isArray(v.links) && !Array.isArray(v.jsLinks)) continue;
      sites[key] = {
        links: Array.isArray(v.links) ? v.links : [],
        jsLinks: Array.isArray(v.jsLinks) ? v.jsLinks : [],
        firstSeen: v.firstSeen,
        lastSeen: v.lastSeen
      };
    }
  }

  /* ================= DOM sink worker (shared by all scans on this page) ================= */
  let worker = null;
  let jobSeq = 0;
  const jobs = new Map(); // id -> {resolve, onProgress}

  function analyseSinks(files, onProgress) {
    return new Promise((resolve) => {
      if (!files.length) { resolve([]); return; }
      if (!worker) {
        worker = new Worker("js/sinks-worker.js");
        worker.onmessage = (ev) => {
          const m = ev.data || {};
          const job = jobs.get(m.id);
          if (!job) return;
          if (m.done) { jobs.delete(m.id); job.resolve(m.results); }
          else if (typeof m.progress === "number") job.onProgress(m.progress, m.total, m.name);
        };
        worker.onerror = (e) => {
          jobs.forEach((j) => j.resolve([{ file: "", findings: [], error: "analysis worker error: " + (e.message || "unknown") }]));
          jobs.clear();
          worker = null;
        };
      }
      const id = ++jobSeq;
      jobs.set(id, { resolve, onProgress });
      worker.postMessage({ id, files });
    });
  }

  /* ================= scanning ================= */
  // Files are processed in batches (download -> analyse -> drop the code), so memory stays
  // small however many files a site has. Only the findings are kept.
  async function scanSite(host) {
    // Collected script URLs come from the site's pages: keep them out of the private network
    // unless the site itself is on one.
    const target = Ranger.filterPageTargets([...new Set(sites[host].jsLinks.filter(isHttpUrl))], host);
    const allUrls = target.allowed;
    const urls = allUrls.slice(0, MAX_FILES);
    if (!urls.length) { toast(target.blocked.length ? "All collected scripts point into a private network: skipped" : "No JS files collected for " + host); return; }
    stopRequested.delete(host);
    const setProgress = (t) => { running.set(host, t); updateProgress(host); };
    const batches = Math.ceil(urls.length / BATCH);
    // Redraw once so the button becomes "Stop" and the header shows "scanning…".
    running.set(host, `Starting scan of ${urls.length} files…`);
    render();

    const endpointMap = new Map();
    const secrets = [];
    const sinks = [];
    const errors = target.blocked.length
      ? [`Skipped ${target.blocked.length} script(s) on private-network addresses (this site is public): ${target.blocked.slice(0, 3).join(", ")}${target.blocked.length > 3 ? ", …" : ""}`]
      : [];
    const failed = [];
    let files = 0;
    let bytes = 0;
    let done = 0;

    for (let i = 0; i < urls.length; i += BATCH) {
      if (stopRequested.has(host)) break;
      const batchNo = i / BATCH + 1;
      const label = `Batch ${batchNo} / ${batches} · ${done} of ${urls.length} files done`;

      // 1. download (background fetch: host permission bypasses CORS, no cookies sent)
      setProgress(`${label} · downloading…`);
      let res;
      try { res = await Ranger.sendMessage({ type: "fetchTexts", urls: urls.slice(i, i + BATCH), maxBytes: 10 * 1024 * 1024 }); } catch (e) { res = null; }
      if (!Array.isArray(res)) {
        errors.push("Download failed: " + ((res && res.error) || "no response from background (reload Ranger)"));
        break;
      }
      let ok = res.filter((r) => r && r.text);
      res.filter((r) => !r || !r.text).forEach((r) => failed.push({ url: r ? r.url : "", why: r ? (r.error || "HTTP " + r.status) : "no response" }));
      ok.filter((r) => r.truncated).forEach((r) => errors.push(`${shortName(r.url)}: larger than 10 MB, only the first 10 MB was analysed`));

      // 2. endpoints + secrets
      setProgress(`${label} · extracting endpoints and secrets…`);
      await new Promise((r) => setTimeout(r, 0));
      for (const r of ok) {
        files++;
        bytes += r.size || 0;
        for (const e of extractEndpoints(r.text)) {
          if (!endpointMap.has(e)) endpointMap.set(e, new Set());
          const src = endpointMap.get(e);
          if (src.size < 5) src.add(r.url);
        }
        if (secrets.length < MAX_SECRETS) secrets.push(...extractSecrets(r.text, r.url));
      }

      // 3. DOM sinks (Web Worker)
      const results = await analyseSinks(ok.map((r) => ({ name: r.url, code: r.text })),
        (j, total, name) => setProgress(`${label} · analysing DOM sinks ${j + 1} / ${total}: ${shortName(name)}…`));
      ok = null; // drop this batch's code before the next download
      for (const r of results) {
        // keep what the view needs; drop the long context snippet to save memory and storage
        for (const f of r.findings) sinks.push(Object.assign({}, f, { snippet: (f.snippet || "").slice(0, 300) }));
        if (r.error) errors.push(`${shortName(r.file)}: ${r.error}`);
      }
      done = Math.min(i + BATCH, urls.length);
    }

    const stopped = stopRequested.has(host);
    stopRequested.delete(host);
    const order = { high: 0, medium: 1, info: 2 };
    const sortSev = (a, b) => order[a.severity] - order[b.severity];
    const scan = {
      ts: Date.now(),
      files,
      bytes,
      planned: urls.length,
      done,
      stopped,
      skipped: Math.max(0, allUrls.length - urls.length),
      failed: failed.slice(0, 200),
      failedCount: failed.length,
      errors: errors.slice(0, 100),
      endpoints: [...endpointMap.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(0, MAX_ENDPOINTS)
        .map(([e, src]) => ({ e, src: [...src] })),
      endpointCount: endpointMap.size,
      secrets: secrets.sort(sortSev).slice(0, MAX_SECRETS),
      // most important findings first, so caps never drop a likely issue in favour of a review item
      sinks: sinks.sort(sortSev).slice(0, MAX_SINKS),
      sinkCount: sinks.length
    };
    scans[host] = scan;
    running.delete(host);
    try {
      await api.storage.local.set({ [SCAN_PREFIX + host]: scan });
    } catch (e) {
      toast("Scan done, but the result is too large to save: " + e.message);
    }
    const likely = groupFindings(mergeMessageFindings(scan.sinks.filter((f) => f.severity === "high")));
    toast(`${host}: ${stopped ? "stopped, partial results · " : ""}${scan.endpoints.length} endpoints · ${scan.secrets.length} secrets · ${likely.length} likely DOM issue(s)`);
    render();
  }

  // Firefox may not grant <all_urls> at install: ask from the click (must be synchronous there).
  function startScan(host) {
    if (running.has(host)) return;
    if (hasHostAccess) { scanSite(host); return; }
    api.permissions.request({ origins: ["<all_urls>"] }).then((granted) => {
      if (!granted) { toast("Site access is needed to download JS files"); return; }
      hasHostAccess = true;
      scanSite(host);
    });
  }

  /* ================= rendering ================= */
  function listBlock(title, items, filename) {
    const ta = el("textarea", { class: "dataTextarea", readonly: true });
    ta.value = items.join("\n");
    return el("div", { class: "col-md-6 mb-3" },
      el("div", { class: "mb-1" }, el("b", {}, title), el("span", { class: "text-secondary" }, ` (${items.length})`)),
      ta,
      el("button", { class: "btn yellowBtn btn-sm px-4 radius10", onclick: () => copyText(ta.value, title) }, "Copy"),
      el("button", { class: "btn btn-light btn-sm px-3 radius10 ms-2", onclick: () => download(filename, ta.value, "text/plain") }, "Download")
    );
  }

  function resolveEndpoint(e, host) {
    try {
      if (/^(?:[a-z]+:)?\/\//i.test(e) || e.startsWith("/")) return new URL(e, "https://" + host + "/").href;
    } catch (err) { /* ignore */ }
    return null;
  }

  function endpointsView(host, scan) {
    const box = el("div", { class: "scanList" });
    if (!scan.endpoints.length) { box.append(el("div", { class: "empty" }, "No endpoints found.")); return box; }
    scan.endpoints.slice(0, 2000).forEach(({ e, src }) => {
      const url = resolveEndpoint(e, host);
      box.append(el("div", { class: "lnk", title: "Found in: " + src.join(", ") },
        url ? safeLink(url, e) : el("span", {}, e),
        el("span", { class: "srcTag" }, src.length > 1 ? src.length + " files" : shortName(src[0]))));
    });
    if (scan.endpoints.length > 2000) box.append(el("div", { class: "empty" }, `… ${scan.endpoints.length - 2000} more (use Copy / Download)`));
    const text = scan.endpoints.map((x) => x.e).join("\n");
    const abs = scan.endpoints.map((x) => resolveEndpoint(x.e, host) || x.e).join("\n");
    return el("div", {},
      el("div", { class: "scanActions" },
        el("button", { class: "btn yellowBtn btn-sm radius10 px-3", onclick: () => copyText(text, "Endpoints") }, "Copy"),
        el("button", { class: "btn btn-light btn-sm radius10 px-3", onclick: () => copyText(abs, "URLs") }, "Copy as URLs"),
        el("button", { class: "btn btn-light btn-sm radius10 px-3", onclick: () => download(host + "-endpoints.txt", text, "text/plain") }, "Download")),
      box);
  }

  function secretsView(host, scan) {
    const box = el("div", { class: "scanList" });
    if (!scan.secrets.length) { box.append(el("div", { class: "empty" }, "No secrets detected.")); return box; }
    scan.secrets.forEach((s) => {
      box.append(el("div", { class: "secret sev-" + s.severity },
        el("div", { class: "d-flex align-items-center" },
          el("span", { class: "badge me-2 sevBadge" }, s.severity),
          el("b", { class: "flex-grow-1" }, s.type),
          el("button", { class: "sinkBtn", title: "Copy value", onclick: () => copyText(s.value, s.type) }, icon("clipboard"))),
        el("div", { class: "mono secretVal" }, s.value),
        el("div", { class: "font11 text-secondary" }, "source: ", safeLink(s.source, shortName(s.source)))));
    });
    const text = scan.secrets.map((s) => `[${s.severity}] ${s.type}: ${s.value}  (${s.source})`).join("\n");
    return el("div", {},
      el("div", { class: "scanActions" },
        el("button", { class: "btn yellowBtn btn-sm radius10 px-3", onclick: () => copyText(text, "Secrets") }, "Copy all")),
      box);
  }

  function sinkCard(g) {
    const f = g.first;
    const lines = [...new Set(g.items.map((i) => i.line))];
    const where = `${shortName(g.file)} · line ${lines.slice(0, 5).join(", ")}${lines.length > 5 ? ` (+${lines.length - 5} more)` : ""}`;
    return el("div", { class: "sinkItem sev-" + g.severity },
      el("div", { class: "sinkTop" },
        el("div", { class: "sinkText" }, g.text, g.items.length > 1 ? el("span", { class: "sinkTimes" }, ` ×${g.items.length}`) : null),
        el("button", { class: "sinkBtn", title: "Copy this finding",
          onclick: () => copyText(`${g.text}\n${g.why}\n${g.file} line ${lines.join(", ")}\n${f.code || f.snippet}`, "Finding") }, icon("clipboard"))),
      el("div", { class: "mono sinkCode", title: f.snippet }, f.code || f.snippet),
      el("div", { class: "sinkMeta", title: g.why },
        isHttpUrl(g.file) ? safeLink(g.file, where) : el("span", {}, where),
        el("span", { class: "sinkWhy" }, " · " + g.why)));
  }

  function sinksView(host, scan) {
    const merged = mergeMessageFindings(scan.sinks);
    const likely = groupFindings(merged.filter((f) => f.severity === "high"));
    const review = groupFindings(merged.filter((f) => f.severity !== "high"));
    const box = el("div", { class: "scanList" });
    box.append(el("div", { class: "sinkSummary " + (likely.length ? "bad" : "ok") },
      el("span", { class: "flex-grow-1" }, likely.length
        ? `⚠ ${likely.length} likely issue${likely.length > 1 ? "s" : ""}${review.length ? ` · ${review.length} to review` : ""}`
        : review.length ? `No likely issues · ${review.length} place${review.length > 1 ? "s" : ""} to review` : "✓ Nothing risky found")));
    if (likely.length) {
      box.append(el("div", { class: "sinkSection" }, "Likely vulnerable"));
      likely.forEach((g) => box.append(sinkCard(g)));
    }
    if (review.length) {
      const wrap = el("div", { class: "d-none" });
      review.forEach((g) => wrap.append(sinkCard(g)));
      const toggle = el("button", { class: "sinkSection sinkToggle" }, icon("chevron-right"), ` Worth reviewing (${review.length})`);
      toggle.addEventListener("click", () => {
        const open = wrap.classList.toggle("d-none") === false;
        toggle.replaceChildren(icon(open ? "chevron-down" : "chevron-right"), ` Worth reviewing (${review.length})`);
      });
      box.append(toggle, wrap);
    }
    const all = likely.concat(review);
    const text = all.map((g) => `[${g.severity === "high" ? "LIKELY" : "REVIEW"}] ${g.text}\n    ${g.why}\n    ${g.file} line ${[...new Set(g.items.map((i) => i.line))].join(", ")}\n    ${g.first.code || g.first.snippet}`).join("\n\n");
    return el("div", {},
      all.length ? el("div", { class: "scanActions" },
        el("button", { class: "btn yellowBtn btn-sm radius10 px-3", onclick: () => copyText(text, "DOM sink findings") }, "Copy all")) : null,
      box);
  }

  function markdownReport(host, scan) {
    const merged = mergeMessageFindings(scan.sinks);
    const groups = groupFindings(merged);
    const lines = [
      `# Ranger JS scan: ${host}`,
      "",
      `Scanned ${new Date(scan.ts).toLocaleString()} · ${scan.files} JS file(s) · ${formatBytes(scan.bytes)}${scan.failed.length ? ` · ${scan.failed.length} failed` : ""}`,
      "",
      "## DOM sinks",
      ...(groups.length ? groups.map((g) => `- **[${g.severity === "high" ? "LIKELY" : "REVIEW"}] ${g.text}**  \n  ${g.why}  \n  \`${(g.first.code || "").replace(/`/g, "'")}\`  \n  ${g.file} line ${[...new Set(g.items.map((i) => i.line))].join(", ")}`) : ["None found."]),
      "",
      `## Secrets (${scan.secrets.length})`,
      ...(scan.secrets.length ? scan.secrets.map((s) => `- [${s.severity}] ${s.type}: \`${s.value}\` (${s.source})`) : ["None found."]),
      "",
      `## Endpoints (${scan.endpoints.length})`,
      ...scan.endpoints.map((x) => `- ${x.e}`)
    ];
    if (scan.failed.length) lines.push("", "## Files that could not be downloaded", ...scan.failed.map((f) => `- ${f.url}: ${f.why}`));
    return lines.join("\n");
  }

  function scanSection(host) {
    const s = sites[host];
    const scan = scans[host];
    const jsCount = new Set(s.jsLinks.filter(isHttpUrl)).size;
    const busy = running.has(host);

    const btn = busy
      ? el("button", { class: "btn btn-danger radius10 px-4", disabled: stopRequested.has(host) },
          icon("stop-circle"), stopRequested.has(host) ? " Stopping…" : " Stop")
      : el("button", { class: "btn yellowBtn radius10 px-4", disabled: !jsCount },
          icon("search"), scan ? ` Re-scan ${Math.min(jsCount, MAX_FILES)} JS file${jsCount === 1 ? "" : "s"}` : ` Scan ${Math.min(jsCount, MAX_FILES)} JS file${jsCount === 1 ? "" : "s"}`);
    btn.addEventListener("click", () => {
      if (busy) {
        stopRequested.add(host);
        btn.disabled = true;
        btn.replaceChildren(icon("stop-circle"), " Stopping…");
        updateProgress(host);
      } else {
        startScan(host);
      }
    });

    const head = el("div", { class: "scanHead" },
      el("div", {}, el("b", {}, "JS scan"),
        el("span", { class: "text-secondary small ms-2" }, "endpoints, secrets and DOM sinks in this site's JS files")),
      el("div", { class: "ms-auto d-flex gap-2 align-items-center" },
        scan && !busy ? el("button", { class: "btn btn-light btn-sm radius10 px-3", title: "Download a Markdown report of this scan",
          onclick: () => download(`ranger-${host}-js-scan.md`, markdownReport(host, scan), "text/markdown") }, icon("file-earmark-text"), " Report") : null,
        btn));

    const section = el("div", { class: "scanBox" }, head);
    section.append(el("div", { class: "scanProgress small text-warning", id: "progress-" + cssId(host) }, busy ? running.get(host) : ""));
    if (!jsCount) section.append(el("div", { class: "small text-secondary" }, "No JS links collected for this site yet."));
    if (jsCount > MAX_FILES) section.append(el("div", { class: "small text-secondary" }, `Only the first ${MAX_FILES} of ${jsCount} JS files are scanned.`));
    if (!scan || busy) return section;

    const failedCount = scan.failedCount || scan.failed.length;
    section.append(el("div", { class: "small text-secondary mb-2" },
      `Last scan ${new Date(scan.ts).toLocaleString()} · ${scan.files} file(s) · ${formatBytes(scan.bytes)}` +
      (failedCount ? ` · ${failedCount} could not be downloaded` : "")));
    if (scan.stopped) {
      section.append(el("div", { class: "small text-warning mb-2" },
        `Stopped after ${scan.done} of ${scan.planned} files: these are partial results. Re-scan to check every file.`));
    }
    const capped = [];
    if (scan.endpointCount > scan.endpoints.length) capped.push(`${scan.endpoints.length} of ${scan.endpointCount} endpoints`);
    if (scan.sinkCount > scan.sinks.length) capped.push(`the ${scan.sinks.length} most important of ${scan.sinkCount} DOM sink hits`);
    if (capped.length) section.append(el("div", { class: "small text-secondary mb-2" }, "Saved " + capped.join(" and ") + "."));
    if (scan.failed.length) {
      const det = el("details", { class: "small text-secondary mb-2" }, el("summary", {}, "Files that could not be downloaded"));
      scan.failed.forEach((f) => det.append(el("div", { class: "text-truncate" }, f.why + " · ", safeLink(f.url, f.url))));
      section.append(det);
    }
    scan.errors.forEach((e) => section.append(el("div", { class: "small text-warning" }, e)));

    const merged = mergeMessageFindings(scan.sinks);
    const likelyCount = groupFindings(merged.filter((f) => f.severity === "high")).length;
    const tabs = [
      ["endpoints", "Endpoints", scan.endpoints.length],
      ["secrets", "Secrets", scan.secrets.length],
      ["sinks", "DOM Sinks", likelyCount]
    ];
    const current = activeTab[host] || (likelyCount ? "sinks" : "endpoints");
    const bar = el("div", { class: "tabBar scanTabs" });
    const body = el("div", {});
    const show = (key) => {
      activeTab[host] = key;
      bar.querySelectorAll(".uiBtn").forEach((b) => b.classList.toggle("active", b.dataset.key === key));
      body.replaceChildren(key === "endpoints" ? endpointsView(host, scan) : key === "secrets" ? secretsView(host, scan) : sinksView(host, scan));
    };
    tabs.forEach(([key, label, n]) => {
      bar.append(el("button", { class: "uiBtn", dataset: { key }, onclick: () => show(key) }, label, " ", el("span", { class: "cnt" }, n ? String(n) : "")));
    });
    section.append(bar, body);
    show(current);
    return section;
  }

  const cssId = (host) => host.replace(/[^a-z0-9_-]/gi, "_");

  function updateProgress(host) {
    const node = document.getElementById("progress-" + cssId(host));
    if (node) node.textContent = running.get(host) || "";
    else render();
  }

  function render() {
    const box = clear($("accordionSiteData"));
    const q = $("search").value.trim().toLowerCase();
    const hosts = Object.keys(sites).sort((a, b) => (sites[b].lastSeen || 0) - (sites[a].lastSeen || 0) || a.localeCompare(b));
    let shown = 0;

    hosts.forEach((host) => {
      const s = sites[host];
      let links = s.links;
      let jsLinks = s.jsLinks;
      if (q && !host.toLowerCase().includes(q)) {
        links = links.filter((l) => l.toLowerCase().includes(q));
        jsLinks = jsLinks.filter((l) => l.toLowerCase().includes(q));
        if (!links.length && !jsLinks.length) return;
      }
      shown++;
      const id = "site-" + cssId(host);
      const delBtn = el("button", { class: "btn btn-danger px-5 py-1 radius10" }, "Delete");
      confirmButton(delBtn, "Click again to delete", async () => {
        await api.storage.local.remove([host, SCAN_PREFIX + host]);
        delete sites[host];
        delete scans[host];
        toast(host + " deleted");
        render();
      });

      const scan = scans[host];
      const likely = scan ? groupFindings(mergeMessageFindings(scan.sinks.filter((f) => f.severity === "high"))).length : 0;
      const isOpen = openSites.has(host) || !!q;
      const collapse = el("div", { id, class: "accordion-collapse collapse" + (isOpen ? " show" : "") },
        el("hr"),
        el("div", { class: "accordion-body pt-2" },
          el("div", { class: "mb-2" },
            safeLink("https://" + host),
            s.lastSeen ? el("span", { class: "ms-3 small text-secondary" }, "last seen " + new Date(s.lastSeen).toLocaleString()) : null),
          scanSection(host),
          el("div", { class: "row align-items-start text-center mt-3" },
            listBlock("Links", links, host + "-links.txt"),
            listBlock("JS Links", jsLinks, host + "-jslinks.txt")),
          el("div", { class: "text-center" }, delBtn)));
      collapse.addEventListener("shown.bs.collapse", () => openSites.add(host));
      collapse.addEventListener("hidden.bs.collapse", () => openSites.delete(host));

      box.append(el("div", { class: "accordion-item accordion-color radius10 mt-3 px-3 py-2" },
        el("h2", { class: "accordion-header" },
          el("button", { class: "accordion-button accordion-color radius10 px-3 py-2" + (isOpen ? "" : " collapsed"), type: "button",
            "data-bs-toggle": "collapse", "data-bs-target": "#" + id, "aria-expanded": String(isOpen) },
            host,
            el("span", { class: "ms-3 small text-secondary" }, `${s.links.length} links · ${s.jsLinks.length} JS links`),
            running.has(host) ? el("span", { class: "badge bg-warning text-dark ms-2" }, "scanning…") : null,
            scan && !running.has(host) ? el("span", { class: "badge ms-2 " + (likely ? "bg-danger" : "bg-success") },
              likely ? `${likely} likely DOM issue${likely > 1 ? "s" : ""}` : "scanned") : null)),
        collapse));
    });

    if (!shown) {
      box.append(el("div", { class: "text-center text-secondary p-4" },
        Object.keys(sites).length ? "No match." : "No data yet. Add domains to the scope in the popup and browse them with auto-collect on."));
    }
    const totalLinks = Object.values(sites).reduce((n, s) => n + s.links.length + s.jsLinks.length, 0);
    $("summary").textContent = `${Object.keys(sites).length} site(s) · ${totalLinks} URLs`;
  }

  $("search").addEventListener("input", render);
  $("exportAll").addEventListener("click", () => {
    const date = new Date().toISOString().slice(0, 10);
    const out = {};
    for (const [host, s] of Object.entries(sites)) out[host] = Object.assign({}, s, scans[host] ? { jsScan: scans[host] } : {});
    download(`ranger-site-data-${date}.json`, JSON.stringify(out, null, 2));
  });
  confirmButton($("clearAll"), "Click again to clear everything", async () => {
    await api.storage.local.remove(Object.keys(sites).concat(Object.keys(scans).map((h) => SCAN_PREFIX + h)));
    sites = {};
    scans = {};
    toast("All site data cleared");
    render();
  });

  api.permissions.contains({ origins: ["<all_urls>"] }).then((v) => { hasHostAccess = v; }).catch(() => {});
  loadSites().then(render);
})();
