/*
 * Ranger - DOM helpers for extension pages. Page-derived data is only ever
 * inserted with textContent / attributes, never innerHTML.
 */
(function (root) {
  // el("div", {class: "x", onclick: fn}, child1, "text", ...)
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "dataset") Object.assign(node.dataset, v);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const c of children.flat()) {
      if (c === undefined || c === null || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function icon(name) {
    return el("i", { class: "bi bi-" + name });
  }

  // Link that only becomes clickable for http(s) URLs (no javascript:, data:, ...).
  function safeLink(url, text) {
    if (Ranger.isHttpUrl(url)) {
      return el("a", { href: url, target: "_blank", rel: "noopener noreferrer", title: url }, text || url);
    }
    return el("span", { class: "text-secondary", title: url }, text || url);
  }

  let toastObj = null;
  function toast(msg) {
    const box = document.getElementById("liveToast");
    if (!box || !root.bootstrap) { console.log("[Ranger]", msg); return; }
    document.getElementById("toastDisplay").textContent = msg;
    toastObj = toastObj || new root.bootstrap.Toast(box, { delay: 2200 });
    toastObj.show();
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      // Fallback for contexts where the async clipboard API is refused.
      const ta = el("textarea", { style: "position:fixed;opacity:0" });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast((label || "Text") + " copied");
  }

  function download(filename, text, mime) {
    const blob = new Blob([text], { type: mime || "application/json" });
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  // A button that needs two clicks within 3 s (no confirm() dialogs in popups).
  function confirmButton(btn, label, action) {
    let armed = false;
    let timer = null;
    const original = Array.from(btn.childNodes, (n) => n.cloneNode(true));
    const restore = () => { btn.replaceChildren(...original.map((n) => n.cloneNode(true))); };
    btn.addEventListener("click", () => {
      if (!armed) {
        armed = true;
        btn.textContent = label || "Click again to confirm";
        timer = setTimeout(() => { armed = false; restore(); }, 3000);
        return;
      }
      clearTimeout(timer);
      armed = false;
      restore();
      action();
    });
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
  }

  root.RangerUI = { el, clear, icon, safeLink, toast, copyText, download, confirmButton, formatBytes };
})(window);
