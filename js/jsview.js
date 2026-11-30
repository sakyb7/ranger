/*
 * Ranger - in-tab JS viewer. Injected (with beautify, highlight.js and
 * deobf.js) into a tab that is displaying a raw JavaScript file, when the
 * "auto-deobfuscate" toggle is on. Replaces the plain <pre> with a
 * deobfuscated, highlighted version and adds a small toolbar.
 */
(() => {
  if (window.__rangerJsView) return;
  const pre = document.querySelector("body > pre");
  if (!pre) return;
  window.__rangerJsView = true;

  const MAX_DEOBF = 8 * 1024 * 1024;     // skip huge files
  const MAX_HIGHLIGHT = 400 * 1024;       // highlighting is the slow part
  const original = pre.textContent;

  const mk = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const bar = mk("div", "ranger-jsbar");
  const title = mk("span", "ranger-jsbar-title", "Ranger");
  const status = mk("span", "ranger-jsbar-status", "Deobfuscating…");
  const toggleBtn = mk("button", "ranger-jsbar-btn", "Show original");
  const copyBtn = mk("button", "ranger-jsbar-btn", "Copy");
  toggleBtn.disabled = true;
  copyBtn.disabled = true;
  bar.append(title, status, toggleBtn, copyBtn);
  document.body.prepend(bar);
  document.documentElement.classList.add("ranger-jsview");

  if (original.length > MAX_DEOBF) {
    status.textContent = `File too large to deobfuscate (${(original.length / 1048576).toFixed(1)} MB).`;
    return;
  }

  // Let the toolbar paint before the (possibly slow) work starts.
  setTimeout(() => {
    let result;
    try {
      result = RangerDeobf.auto(original);
    } catch (e) {
      status.textContent = "Deobfuscation failed: " + (e && e.message);
      return;
    }

    const outPre = mk("pre", "ranger-jsout");
    const code = mk("code", "javascript", result.code);
    outPre.append(code);
    // Firefox content scripts put library globals on the sandbox global, not window.
    const hl = typeof hljs !== "undefined" ? hljs : (globalThis.hljs || window.hljs);
    let note = "";
    if (!hl) note = " · highlighter unavailable";
    else if (result.code.length >= MAX_HIGHLIGHT) note = " · not highlighted (large file)";
    else {
      try { hl.highlightElement(code); } catch (e) { note = " · highlighting failed"; }
    }
    pre.after(outPre);
    pre.hidden = true;

    const lines = result.code.split("\n").length;
    status.textContent = `${result.steps.join(", ")} · ${lines} lines${note}`;

    let showingOriginal = false;
    toggleBtn.disabled = false;
    copyBtn.disabled = false;
    toggleBtn.addEventListener("click", () => {
      showingOriginal = !showingOriginal;
      pre.hidden = !showingOriginal;
      outPre.hidden = showingOriginal;
      toggleBtn.textContent = showingOriginal ? "Show deobfuscated" : "Show original";
    });
    copyBtn.addEventListener("click", async () => {
      const text = showingOriginal ? original : result.code;
      try {
        await navigator.clipboard.writeText(text);
        copyBtn.textContent = "Copied";
      } catch (e) {
        // Clipboard may be blocked on http pages; select the text instead.
        const sel = window.getSelection();
        sel.selectAllChildren(showingOriginal ? pre : outPre);
        copyBtn.textContent = "Selected (Ctrl+C)";
      }
      setTimeout(() => { copyBtn.textContent = "Copy"; }, 1500);
    });
  }, 30);
})();
