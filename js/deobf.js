/*
 * Ranger - JavaScript deobfuscation helpers (shared by tools page and the
 * in-tab JS viewer). Pure string transforms: nothing is ever evaluated.
 */
(function (root) {
  if (root.RangerDeobf) return;

  // Dean Edwards packer: eval(function(p,a,c,k,e,d){...}('payload',62,123,'a|b|c'.split('|'),0,{}))
  const PACKER_RE = /\}\s*\(\s*(['"])((?:\\[\s\S]|(?!\1)[^\\])*)\1\s*,\s*(\d+|\[\])\s*,\s*(\d+)\s*,\s*(['"])((?:\\[\s\S]|(?!\5)[^\\])*)\5\s*\.split\(\s*(['"])\|\7\s*\)/;

  function unpack(src) {
    let out = src;
    let rounds = 0;
    for (; rounds < 10; rounds++) {
      const m = out.match(PACKER_RE);
      if (!m) break;
      const payload = m[2].replace(/\\(['"\\])/g, "$1");
      const radix = m[3] === "[]" ? 62 : parseInt(m[3], 10);
      const count = parseInt(m[4], 10);
      const keys = m[6].split("|");
      const enc = (c) => (c < radix ? "" : enc(Math.floor(c / radix))) +
        ((c = c % radix) > 35 ? String.fromCharCode(c + 29) : c.toString(36));
      const dict = new Map();
      for (let i = count - 1; i >= 0; i--) dict.set(enc(i), keys[i] || enc(i));
      out = payload.replace(/\b\w+\b/g, (w) => (dict.has(w) ? dict.get(w) : w));
    }
    return { code: out, n: rounds };
  }

  function unescapeStrings(s) {
    let n = 0;
    const code = s.replace(/\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})/g, (m, h, u1, u2) => {
      const cp = parseInt(h || u1 || u2, 16);
      // Keep characters that would change the meaning of the string literal.
      if (cp < 0x20 || cp === 0x7f || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) return m;
      const ch = String.fromCodePoint(cp);
      if (ch === "'" || ch === '"' || ch === "\\" || ch === "`") return m;
      n++;
      return ch;
    });
    return { code, n };
  }

  function decodeAtob(s) {
    let n = 0;
    const code = s.replace(/\batob\(\s*(['"])([A-Za-z0-9+/=\s]+)\1\s*\)/g, (m, q, b64) => {
      try {
        const bin = atob(b64.replace(/\s+/g, ""));
        if (/[\x00-\x08\x0e-\x1f]/.test(bin)) return m; // binary, leave it
        n++;
        return JSON.stringify(bin);
      } catch (e) {
        return m;
      }
    });
    return { code, n };
  }

  function joinConcat(s) {
    let n = 0;
    let code = s;
    const rules = [
      [/'((?:\\[\s\S]|[^'\\\n])*)'\s*\+\s*'((?:\\[\s\S]|[^'\\\n])*)'/g, "'"],
      [/"((?:\\[\s\S]|[^"\\\n])*)"\s*\+\s*"((?:\\[\s\S]|[^"\\\n])*)"/g, '"']
    ];
    for (let round = 0; round < 50; round++) {
      let changed = false;
      for (const [re, q] of rules) {
        code = code.replace(re, (m, a, b) => { changed = true; n++; return q + a + b + q; });
      }
      if (!changed) break;
    }
    return { code, n };
  }

  function hexToDecimal(s) {
    let n = 0;
    const code = s.replace(/\b0x([0-9a-fA-F]+)\b/g, (m, h) => {
      const v = parseInt(h, 16);
      if (!Number.isSafeInteger(v)) return m;
      n++;
      return String(v);
    });
    return { code, n };
  }

  function beautify(s) {
    if (typeof root.js_beautify !== "function") return s;
    return root.js_beautify(s, { indent_size: 2, unescape_strings: false });
  }

  // Full pipeline: unpack -> unescape -> atob -> join strings -> hex -> beautify.
  function auto(src) {
    const steps = [];
    let code = src;
    for (const [label, fn] of [["unpacked", unpack], ["unescaped", unescapeStrings], ["atob", decodeAtob], ["joined", joinConcat], ["hex", hexToDecimal]]) {
      const r = fn(code);
      code = r.code;
      if (r.n) steps.push(`${label} ${r.n}`);
    }
    code = beautify(code);
    steps.push("beautified");
    return { code, steps };
  }

  root.RangerDeobf = { unpack, unescapeStrings, decodeAtob, joinConcat, hexToDecimal, beautify, auto };
})(typeof globalThis !== "undefined" ? globalThis : self);
