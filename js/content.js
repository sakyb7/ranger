/*
 * Ranger content script: passive collection for in-scope sites.
 * The popup gathers full page data on demand with scripting.executeScript,
 * so this script only records links / JS links of sites in the scope list.
 */
(() => {
  if (window.__rangerContentLoaded) return;
  window.__rangerContentLoaded = true;

  const { api, KEYS, getSync, getScope, hostInScope, isHttpUrl, uniq } = Ranger;
  const host = location.hostname;
  const MAX_ITEMS = 5000;     // per list per site, keeps storage bounded
  const MAX_RUNS = 20;        // re-collections triggered by DOM changes (SPAs)
  // A hostile page controls its URLs: without these caps it could store megabyte-long
  // links and fill the extension's storage quota, breaking saves for every site.
  const MAX_URL_LEN = 2048;
  const MAX_SITE_CHARS = 2 * 1024 * 1024; // per site, links + JS links together

  const keep = (u) => typeof u === "string" && u.length <= MAX_URL_LEN && isHttpUrl(u);
  const collect = () => ({
    links: uniq(Array.from(document.querySelectorAll("a[href], area[href]"), (a) => a.href).filter(keep)),
    jsLinks: uniq(Array.from(document.querySelectorAll("script[src]"), (s) => s.src).filter(keep))
  });

  // Keep JS links first (they feed the JS scan), then links, within the per-site budget.
  function withinBudget(jsLinks, links) {
    let used = 0;
    const take = (arr) => arr.filter((u) => (used += u.length) <= MAX_SITE_CHARS);
    const js = take(jsLinks);
    return { jsLinks: js, links: take(links) };
  }

  let lastSignature = "";
  async function store() {
    const data = collect();
    const signature = data.links.length + ":" + data.jsLinks.length;
    if (signature === lastSignature) return;
    lastSignature = signature;

    const saved = (await api.storage.local.get(host))[host] || {};
    const merge = (oldArr, newArr) => uniq((Array.isArray(oldArr) ? oldArr : []).filter(keep).concat(newArr)).slice(0, MAX_ITEMS);
    const capped = withinBudget(merge(saved.jsLinks, data.jsLinks), merge(saved.links, data.links));
    await api.storage.local.set({
      [host]: {
        links: capped.links,
        jsLinks: capped.jsLinks,
        firstSeen: saved.firstSeen || Date.now(),
        lastSeen: Date.now()
      }
    });
  }

  async function main() {
    const [scope, autoCollect] = await Promise.all([getScope(), getSync(KEYS.autoCollect, true)]);
    if (!autoCollect || !hostInScope(host, scope)) return;

    await store();

    // Single-page apps add links later: re-collect on DOM changes (debounced, capped).
    let runs = 0;
    let timer = null;
    const observer = new MutationObserver(() => {
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        if (++runs >= MAX_RUNS) observer.disconnect();
        store().catch(() => {});
      }, 2000);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  // Raw .js file opened in a tab: ask the background to inject the
  // deobfuscating viewer (only when the toggle is on). Heavy libraries are
  // injected on demand so normal pages never load them.
  async function maybeDeobfuscate() {
    if (window.top !== window) return;
    if (!Ranger.isJsContentType(document.contentType, location.pathname)) return;
    if (!(await getSync(KEYS.autoDeobf, false))) return;
    await api.runtime.sendMessage({ type: "deobfTab" });
  }

  maybeDeobfuscate().catch((e) => console.debug("[Ranger] auto-deobfuscate:", e));
  main().catch((e) => console.debug("[Ranger] content script:", e));
})();
