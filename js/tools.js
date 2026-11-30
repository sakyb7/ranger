/*
 * Ranger - tools page: encoder/decoder and JS deobfuscator.
 * Nothing here uses eval: extension CSP forbids it and it would run untrusted code.
 */
(() => {
  const { api, KEYS } = Ranger;
  const { el, toast, copyText } = RangerUI;
  const { extractEndpoints, extractSecrets } = RangerExtract;
  const $ = (id) => document.getElementById(id);

  /* ================= Encoder / decoder ================= */
  const utf8 = new TextEncoder();
  const fromUtf8 = new TextDecoder("utf-8", { fatal: false });

  const b64encode = (s) => {
    let bin = "";
    utf8.encode(s).forEach((b) => { bin += String.fromCharCode(b); });
    return btoa(bin);
  };
  const b64decode = (s) => {
    s = s.trim().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    return fromUtf8.decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  };
  const hexEncode = (s) => Array.from(utf8.encode(s), (b) => b.toString(16).padStart(2, "0")).join("");
  const hexDecode = (s) => {
    const clean = s.replace(/0x|\\x|[\s:,-]/gi, "");
    if (!/^[0-9a-f]*$/i.test(clean) || clean.length % 2) throw new Error("not valid hex");
    return fromUtf8.decode(Uint8Array.from(clean.match(/../g) || [], (h) => parseInt(h, 16)));
  };
  const htmlEncode = (s) => s.replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`);
  const htmlDecode = (s) => new DOMParser().parseFromString("<!doctype html><body>" + s.replace(/</g, "&lt;"), "text/html").body.textContent;
  const unicodeEscape = (s) => Array.from(s, (ch) => {
    const cp = ch.codePointAt(0);
    if (cp < 128 && cp >= 32) return ch;
    return cp > 0xffff ? `\\u{${cp.toString(16)}}` : "\\u" + cp.toString(16).padStart(4, "0");
  }).join("");
  const unicodeUnescape = (s) => s.replace(/\\u\{([0-9a-f]+)\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi,
    (m, a, b, c) => String.fromCodePoint(parseInt(a || b || c, 16)));
  const rot13 = (s) => s.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });

  function jwtDecode(s) {
    const parts = s.trim().split(".");
    if (parts.length < 2) throw new Error("not a JWT (expected header.payload.signature)");
    const header = JSON.parse(b64decode(parts[0]));
    const payload = JSON.parse(b64decode(parts[1]));
    const notes = [];
    for (const k of ["iat", "nbf", "exp"]) {
      if (typeof payload[k] === "number") notes.push(`${k}: ${new Date(payload[k] * 1000).toISOString()}`);
    }
    if (typeof payload.exp === "number") notes.push(payload.exp * 1000 < Date.now() ? "status: EXPIRED" : "status: not expired");
    if (header.alg && String(header.alg).toLowerCase() === "none") notes.push("WARNING: alg is none");
    return "// header\n" + JSON.stringify(header, null, 2) +
      "\n\n// payload\n" + JSON.stringify(payload, null, 2) +
      (notes.length ? "\n\n// " + notes.join("\n// ") : "") +
      "\n\n// signature (not verified)\n" + (parts[2] || "");
  }

  async function digest(algo, s) {
    const buf = await crypto.subtle.digest(algo, utf8.encode(s));
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  const OPS = [
    ["Base64 encode", b64encode],
    ["Base64 decode", b64decode],
    ["URL encode", encodeURIComponent],
    ["URL decode", (s) => decodeURIComponent(s.replace(/\+/g, " "))],
    ["URL encode all", (s) => Array.from(utf8.encode(s), (b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join("")],
    ["HTML encode", htmlEncode],
    ["HTML decode", htmlDecode],
    ["Hex encode", hexEncode],
    ["Hex decode", hexDecode],
    ["Unicode escape", unicodeEscape],
    ["Unicode unescape", unicodeUnescape],
    ["JWT decode", jwtDecode],
    ["ROT13", rot13],
    ["SHA-1", (s) => digest("SHA-1", s)],
    ["SHA-256", (s) => digest("SHA-256", s)],
    ["SHA-512", (s) => digest("SHA-512", s)]
  ];

  OPS.forEach(([name, fn]) => {
    $("decButtons").append(el("button", { class: "btn btn-light btn-sm radius10 px-3", onclick: async () => {
      try {
        $("decOut").value = await fn($("decIn").value);
      } catch (e) {
        $("decOut").value = "";
        toast(name + " failed: " + e.message);
      }
    } }, name));
  });
  $("decSwap").addEventListener("click", () => { $("decIn").value = $("decOut").value; $("decOut").value = ""; });
  $("decCopy").addEventListener("click", () => copyText($("decOut").value, "Output"));

  /* ================= Deobfuscator ================= */

  const { unpack, unescapeStrings, decodeAtob, joinConcat, hexToDecimal, beautify } = RangerDeobf;

  let lastOutput = "";
  let lastOutputInput = null;   // the input that produced lastOutput
  function showOutput(code, status) {
    lastOutput = code;
    lastOutputInput = $("jsIn").value;
    const out = $("jsOut");
    out.className = "javascript";
    delete out.dataset.highlighted; // highlight.js 11 skips elements it already highlighted
    out.textContent = code;
    if (code.length < 400 * 1024 && window.hljs) {
      try { hljs.highlightElement(out); } catch (e) { /* plain */ }
    }
    $("jsStatus").textContent = status || "";
  }

  const input = () => $("jsIn").value;

  $("jsBeautify").addEventListener("click", () => showOutput(beautify(input()), "Beautified."));
  $("jsUnpack").addEventListener("click", () => {
    const r = unpack(input());
    showOutput(r.n ? beautify(r.code) : r.code, r.n ? `Unpacked ${r.n} layer(s).` : "No packer signature found.");
  });
  $("jsUnescape").addEventListener("click", () => {
    const r = unescapeStrings(input());
    showOutput(r.code, `Unescaped ${r.n} sequence(s).`);
  });
  $("jsAtob").addEventListener("click", () => {
    const r = decodeAtob(input());
    showOutput(r.code, `Decoded ${r.n} atob() call(s).`);
  });
  $("jsConcat").addEventListener("click", () => {
    const r = joinConcat(input());
    showOutput(r.code, `Joined ${r.n} concatenation(s).`);
  });
  $("jsHex").addEventListener("click", () => {
    const r = hexToDecimal(input());
    showOutput(r.code, `Converted ${r.n} hex literal(s).`);
  });
  $("jsAuto").addEventListener("click", () => {
    const r = RangerDeobf.auto(input());
    showOutput(r.code, "Auto: " + r.steps.join(", ") + ".");
  });
  $("jsFind").addEventListener("click", () => {
    // Use the deobfuscated output only while it still belongs to the current input.
    const src = lastOutput && lastOutputInput === input() ? lastOutput : input();
    const endpoints = extractEndpoints(src);
    const secrets = extractSecrets(src, "input");
    const sinks = RangerSinks.analyze(src, "input");
    const order = { high: 0, medium: 1, info: 2 };
    sinks.findings.sort((a, b) => order[a.severity] - order[b.severity]);
    const lines = [
      `// ${endpoints.length} endpoint(s)`,
      ...endpoints,
      "",
      `// ${secrets.length} possible secret(s)`,
      ...secrets.map((s) => `[${s.severity}] ${s.type}: ${s.value}`),
      "",
      `// ${sinks.findings.length} DOM sink / postMessage finding(s)${sinks.error ? "  (" + sinks.error + ")" : ""}`,
      ...sinks.findings.map((f) => `[${f.severity}] ${f.title}  (line ${f.line}:${f.col})\n      ${f.snippet}`)
    ];
    lastOutput = lines.join("\n");
    lastOutputInput = null;     // extraction results are not code to analyse again
    $("jsOut").className = "";
    $("jsOut").textContent = lastOutput;
    $("jsStatus").textContent = "Extraction results (run on the current output, or the input if there is none).";
  });
  $("jsSwap").addEventListener("click", () => { if (lastOutput) $("jsIn").value = lastOutput; });
  $("jsCopy").addEventListener("click", () => copyText(lastOutput, "Output"));

  /* ================= Favicon hash ================= */
  function showFavHash(b64, sourceText) {
    const box = $("favResult");
    box.replaceChildren();
    const hash = RangerFavicon.hashFromBase64(b64);
    const links = RangerFavicon.searchLinks(hash);
    box.append(el("div", { class: "favHashRow p-3" },
      el("div", { class: "d-flex flex-wrap align-items-center gap-2" },
        el("code", { class: "favHash fs-5" }, String(hash)),
        el("button", { class: "btn btn-sm btn-light radius10 px-3", onclick: () => copyText(String(hash), "Hash") }, "Copy hash"),
        el("a", { class: "btn btn-sm yellowBtn radius10 px-3", href: links.shodan, target: "_blank", rel: "noopener noreferrer" }, "Search Shodan"),
        el("a", { class: "btn btn-sm btn-light radius10 px-3", href: links.fofa, target: "_blank", rel: "noopener noreferrer" }, "Search FOFA")),
      el("div", { class: "mt-2 small" },
        el("div", {}, "Shodan: ", el("code", {}, links.shodanQuery)),
        el("div", {}, "FOFA: ", el("code", {}, links.fofaQuery)),
        el("div", { class: "text-secondary" }, sourceText))));
  }

  $("favFetch").addEventListener("click", async () => {
    let url = $("favUrl").value.trim();
    if (!url) return;
    if (!/^https?:\/\//i.test(url)) url = "https://" + url;
    let parsed;
    try { parsed = new URL(url); } catch (e) { toast("Invalid URL"); return; }
    if (parsed.pathname === "/" && !parsed.search) url = parsed.origin + "/favicon.ico";
    $("favFetch").disabled = true;
    const r = await RangerFavicon.fetchIcon(url);
    $("favFetch").disabled = false;
    if (r.error || !r.ok || !r.size) { toast("Fetch failed: " + (r.error || (r.ok ? "empty response" : "HTTP " + r.status))); return; }
    if (/^text\/html/i.test(r.contentType || "")) { toast("That URL returned an HTML page, not an image"); return; }
    showFavHash(r.base64, `${r.finalUrl || url} · HTTP ${r.status} · ${r.size} bytes${r.contentType ? " · " + r.contentType : ""}`);
  });
  $("favFile").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const bytes = new Uint8Array(await f.arrayBuffer());
    showFavHash(RangerFavicon.bytesToBase64(bytes), `${f.name} · ${bytes.length} bytes`);
    e.target.value = "";
  });
  $("favFromB64").addEventListener("click", () => {
    const b64 = $("favB64").value.replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || !b64) { toast("Not valid base64"); return; }
    showFavHash(b64, "pasted base64");
  });

  /* ================= Hash navigation + popup hand-off ================= */
  function selectTabFromHash() {
    const name = location.hash.replace("#", "");
    const btn = $("tab-" + name);
    if (btn) bootstrap.Tab.getOrCreateInstance(btn).show();
  }
  window.addEventListener("hashchange", selectTabFromHash);
  selectTabFromHash();

  (async () => {
    const obj = await api.storage.local.get(KEYS.deobfInput);
    const data = obj[KEYS.deobfInput];
    if (!data) return;
    await api.storage.local.remove(KEYS.deobfInput);
    if (Date.now() - (data.ts || 0) > 10 * 60 * 1000) return;
    $("jsIn").value = data.js || "";
    $("deobfSource").textContent = data.source
      ? `Inline JavaScript from ${data.source} (${(data.js || "").length} chars)` + (data.js ? "" : ": the page has no inline scripts")
      : "";
    bootstrap.Tab.getOrCreateInstance($("tab-deobfuscate")).show();
  })();
})();
