/*
 * Ranger - plain-language wording and grouping for DOM sink findings.
 * Shared by the popup and the Site Data page.
 */
(function (root) {
  if (root.RangerSinkView) return;

  /* ---- plain-language wording for findings ---- */
  const SOURCE_NAMES = {
    "location.hash": "The URL #fragment", "location.search": "The URL ?query", "location.pathname": "The URL path",
    "location.href": "The page URL", "location": "The page URL", "document.URL": "The page URL",
    "document.documentURI": "The page URL", "document.baseURI": "The page URL",
    "document.referrer": "The previous page's URL (referrer)", "document.cookie": "A cookie value",
    "window.name": "window.name", "localStorage": "A localStorage value", "sessionStorage": "A sessionStorage value",
    "postMessage data": "A message from another window"
  };
  const HTML_SINKS = new Set([".innerHTML", ".outerHTML", ".srcdoc", "insertAdjacentHTML()", "createContextualFragment()",
    "jQuery .html()", "dangerouslySetInnerHTML", "execCommand(insertHTML)", "jQuery.parseHTML()", "document.write()", "document.writeln()"]);

  function effectOf(f) {
    const sink = f.sink || "";
    if (f.category === "code") return "is run as JavaScript";
    if (f.category === "navigation") return "is used as a link / redirect URL";
    if (/^(setAttribute|jQuery \.(attr|prop))\("on/.test(sink) || /^\.on[a-z]+ \(string\)$/.test(sink)) return "becomes an event handler (runs as JavaScript)";
    if (sink === "jQuery $()") return "is passed to jQuery $() (can create HTML)";
    if (HTML_SINKS.has(sink) || /\(HTML if jQuery\)/.test(sink) || /innerhtml/i.test(sink)) return "is inserted into the page as HTML";
    return "reaches " + sink;
  }

  // -> {text, why}
  function describeFinding(f) {
    if (f.merged) {
      const who = f.merged.weak ? "Messages from other websites (origin check can be bypassed)" : "Messages from any website";
      const effect = effectOf(f).replace(/^is /, "are ");
      return { text: `${who} ${effect}`,
        why: `message listener (line ${f.merged.listenerLine}) ${f.merged.weak ? f.merged.how : "has no origin check"} → ${f.sink}` };
    }
    if (f.category === "postMessage") {
      const maybe = f.unsure ? " (may not be a window message)" : "";
      if (f.sink === "postMessage") return { text: "Sends messages to any website", why: 'postMessage(…, "*")' };
      if (f.bridge) return { text: "Standard consent API: answers any website (expected)", why: `${f.bridge} message bridge, open to all origins by IAB spec; returns consent data only` };
      if (/without origin check/.test(f.title)) {
        return { text: f.dataUsed ? "Accepts messages from any website and uses their data" : "Accepts messages from any website",
          why: "message listener with no origin check" + maybe };
      }
      if (/weak origin check/.test(f.title)) {
        const how = f.title.replace(/^.*weak origin check \(/, "").replace(/\)( \(receiver may not be the window\))?$/, "");
        return { text: "Message origin check can be bypassed", why: "weak check: " + how + maybe };
      }
      return { text: "Message origin check is unclear", why: "event.origin is read but not clearly compared" + maybe };
    }
    const subject = f.source ? (SOURCE_NAMES[f.source] || f.source) : "Data from an unknown source";
    const why = [f.sink, f.via ? `via variable "${f.via}"` : null, f.fallback ? "pattern match only (file could not be parsed)" : null].filter(Boolean).join(" · ");
    return { text: `${subject} ${effectOf(f)}`, why };
  }

  const SEV_ORDER = { high: 0, medium: 1, info: 2 };

  // A message listener with a missing/weak origin check and the sink its data reaches inside
  // that listener are one bug: show them as one finding.
  function mergeMessageFindings(list) {
    const out = list.slice();
    const listeners = list.filter((f) => f.category === "postMessage" && f.sink === "message listener" &&
      typeof f.startPos === "number" && /without origin check|weak origin check/.test(f.title));
    for (const l of listeners) {
      const inside = list.filter((f) => f.source === "postMessage data" && f.file === l.file &&
        typeof f.pos === "number" && f.pos >= l.startPos && f.pos <= l.endPos);
      if (!inside.length) continue;
      const weak = /weak origin check/.test(l.title);
      for (const sink of inside) {
        out.splice(out.indexOf(sink), 1, Object.assign({}, sink, {
          severity: "high",
          merged: { weak, listenerLine: l.line, how: weak ? describeFinding(l).why : "" }
        }));
      }
      out.splice(out.indexOf(l), 1);
    }
    return out;
  }

  // Same message in the same file -> one item listing all lines.
  function groupFindings(list) {
    const groups = new Map();
    for (const f of list) {
      const d = describeFinding(f);
      const key = f.severity + "|" + d.text + "|" + d.why + "|" + f.file;
      if (!groups.has(key)) groups.set(key, Object.assign({ items: [] }, d, { severity: f.severity, file: f.file, first: f }));
      groups.get(key).items.push(f);
    }
    return [...groups.values()].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] ||
      (a.first.category === "postMessage" ? 0 : 1) - (b.first.category === "postMessage" ? 0 : 1));
  }

  root.RangerSinkView = { describeFinding, effectOf, mergeMessageFindings, groupFindings, SEV_ORDER };
})(window);
