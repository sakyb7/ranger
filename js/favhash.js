/*
 * Ranger - favicon hash (Shodan / FOFA style).
 *
 * Shodan: mmh3.hash(codecs.encode(favicon_bytes, "base64"))
 *   - base64 with a "\n" after every 76 characters and at the end
 *     (Python base64.encodebytes format)
 *   - MurmurHash3 x86 32-bit, seed 0, as a signed integer
 * FOFA's icon_hash uses the same value.
 */
(function (root) {
  if (root.RangerFavicon) return;

  // MurmurHash3 x86_32 over a byte array; returns a signed 32-bit integer like Python's mmh3.hash.
  function mmh3(bytes, seed) {
    const c1 = 0xcc9e2d51;
    const c2 = 0x1b873593;
    const len = bytes.length;
    const blocks = len & ~3;
    let h = (seed || 0) | 0;
    let k;
    for (let i = 0; i < blocks; i += 4) {
      k = bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24);
      k = Math.imul(k, c1);
      k = (k << 15) | (k >>> 17);
      k = Math.imul(k, c2);
      h ^= k;
      h = (h << 13) | (h >>> 19);
      h = (Math.imul(h, 5) + 0xe6546b64) | 0;
    }
    k = 0;
    switch (len & 3) {
      case 3: k ^= bytes[blocks + 2] << 16; // falls through
      case 2: k ^= bytes[blocks + 1] << 8;  // falls through
      case 1:
        k ^= bytes[blocks];
        k = Math.imul(k, c1);
        k = (k << 15) | (k >>> 17);
        k = Math.imul(k, c2);
        h ^= k;
    }
    h ^= len;
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return h | 0;
  }

  // Python base64.encodebytes layout: 76-char lines, each ending with "\n".
  function encodebytesLayout(b64) {
    if (!b64) return "";
    return b64.match(/.{1,76}/g).join("\n") + "\n";
  }

  function bytesToBase64(bytes) {
    let bin = "";
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(bin);
  }

  // b64: plain base64 of the favicon bytes (no line breaks).
  function hashFromBase64(b64) {
    const text = encodebytesLayout(String(b64 || "").replace(/\s+/g, ""));
    const ascii = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) ascii[i] = text.charCodeAt(i);
    return mmh3(ascii, 0);
  }

  function hashFromBytes(bytes) {
    return hashFromBase64(bytesToBase64(bytes));
  }

  // "data:image/png;base64,AAAA" -> "AAAA" (null for non-base64 data URLs)
  function base64FromDataUrl(url) {
    const m = /^data:[^,]*;base64,(.*)$/is.exec(String(url || ""));
    return m ? m[1] : null;
  }

  // Download an icon from an extension page (popup / tools). The extension's
  // host permission lets it read cross-origin responses; no cookies are sent.
  async function fetchIcon(url, maxBytes) {
    try {
      const r = await fetch(url, { credentials: "omit", cache: "no-store", redirect: "follow" });
      const bytes = new Uint8Array(await r.arrayBuffer());
      const limit = maxBytes || 2 * 1024 * 1024;
      if (bytes.length > limit) return { url, ok: false, status: r.status, error: "file too large" };
      return {
        url, finalUrl: r.url, ok: r.ok, status: r.status, size: bytes.length,
        contentType: r.headers.get("content-type") || "", base64: bytesToBase64(bytes)
      };
    } catch (e) {
      return { url, ok: false, error: String((e && e.message) || e) };
    }
  }

  function searchLinks(hash) {
    const shodanQuery = `http.favicon.hash:${hash}`;
    const fofaQuery = `icon_hash="${hash}"`;
    return {
      shodanQuery,
      fofaQuery,
      shodan: "https://www.shodan.io/search?query=" + encodeURIComponent(shodanQuery),
      fofa: "https://fofa.info/result?qbase64=" + encodeURIComponent(btoa(fofaQuery))
    };
  }

  root.RangerFavicon = { mmh3, encodebytesLayout, bytesToBase64, hashFromBase64, hashFromBytes, base64FromDataUrl, fetchIcon, searchLinks };
})(typeof globalThis !== "undefined" ? globalThis : self);
