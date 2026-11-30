/*
 * Ranger - static DOM XSS sink & postMessage analysis.
 *
 * Parses JavaScript with Acorn (js/dist/acorn.js + acorn-walk.js) and reports:
 *   - dangerous sinks (innerHTML, document.write, eval, jQuery .html(), ...)
 *     graded by whether an attacker-controllable source reaches them
 *     (directly, or through a variable assigned from a source in an enclosing scope)
 *   - "message" listeners without / with weak origin checks
 *   - postMessage(..., "*") senders
 *
 * Static analysis only: it does not follow data across functions or files.
 * Results are leads to verify, not confirmed vulnerabilities.
 * Runs in a Web Worker (popup) or directly (tools page). No DOM access.
 */
(function (root) {
  if (root.RangerSinks) return;

  const MAX_CODE = 10 * 1024 * 1024;
  const MAX_FINDINGS = 400;          // per file
  const SNIPPET_BEFORE = 70;
  const SNIPPET_MAX = 260;

  const WINDOW_NAMES = new Set(["window", "self", "globalThis", "top", "parent", "frames"]);
  const LOCATION_SOURCES = new Set(["hash", "search", "href", "pathname"]);
  const DOCUMENT_SOURCES = new Set(["URL", "documentURI", "baseURI", "referrer", "cookie"]);
  // jQuery methods whose argument is parsed as HTML (native DOM versions insert text, so
  // these are only reported when attacker input reaches them).
  const JQ_HTML_METHODS = new Set(["append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll", "wrapInner"]);
  // Calls whose result is treated as safe (escaping / sanitizing / URL-encoding).
  const SANITIZER_RE = /^(?:sanitiz|escape|encode(?!d)|purif|strip(?:tags|html)|filterxss|xss|htmlencode|htmlescape|encodeforhtml|cleanhtml)/i;
  const SANITIZER_OBJECTS = new Set(["DOMPurify", "sanitizeHtml", "he", "validator", "Handlebars", "_", "lodash", "xss"]);
  // Global objects whose properties are sources; a local variable with the same name is not.
  const GLOBAL_ROOTS = new Set(["window", "self", "globalThis", "top", "parent", "frames", "location", "document", "localStorage", "sessionStorage"]);
  // The page's own full URL: assigning it unchanged to a link/location cannot inject anything.
  const FULL_URL_SOURCES = new Set(["location", "location.href", "document.URL", "document.documentURI", "document.baseURI"]);
  const URL_ATTRS = new Set(["href", "src", "srcdoc", "action", "formaction", "xlink:href", "data"]);

  /* ---------------- AST helpers ---------------- */

  const isFunction = (n) => n && (n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "FunctionDeclaration");
  // Scopes: functions/program (var, params) and blocks (let/const/class).
  const BLOCK_SCOPES = new Set(["BlockStatement", "ForStatement", "ForInStatement", "ForOfStatement", "SwitchStatement", "CatchClause", "StaticBlock"]);
  const isFunctionScope = (n) => n && (n.type === "Program" || isFunction(n));
  const isScope = (n) => n && (isFunctionScope(n) || BLOCK_SCOPES.has(n.type));

  // Standard consent-API message bridges (IAB TCF v1/v2, GPP, USP/CCPA). By spec they answer
  // messages from any origin with consent data and run no attacker code.
  const CONSENT_BRIDGE_RE = /__(tcfapi|gpp|uspapi|cmp)(?:Call|Return|_msghandler)?\b/;
  const CONSENT_BRIDGE_NAMES = { tcfapi: "IAB TCF __tcfapi", gpp: "IAB GPP __gpp", uspapi: "IAB USP __uspapi", cmp: "IAB TCF v1 __cmp" };

  function propName(member) {
    if (!member || member.type !== "MemberExpression") return null;
    if (!member.computed && member.property.type === "Identifier") return member.property.name;
    if (member.computed && member.property.type === "Literal" && typeof member.property.value === "string") return member.property.value;
    return null;
  }

  // a.b["c"].d -> ["a","b","c","d"]; null when not a plain path.
  function memberPath(node) {
    const parts = [];
    let n = node;
    while (n && n.type === "MemberExpression") {
      const p = propName(n);
      if (p === null) return null;
      parts.unshift(p);
      n = n.object;
    }
    if (!n) return null;
    if (n.type === "Identifier") parts.unshift(n.name);
    else if (n.type === "ThisExpression") parts.unshift("this");
    else return null;
    return parts;
  }

  function stripWindow(parts) {
    let p = parts;
    let hadWindow = false;
    while (p.length > 1 && WINDOW_NAMES.has(p[0])) { p = p.slice(1); hadWindow = true; }
    if (p[0] === "document" && p[1] === "location") p = ["location"].concat(p.slice(2));
    return { p, hadWindow };
  }

  // Attacker-controllable source for a member path, or null.
  function sourceForPath(parts, ctx) {
    if (ctx && ctx.shadowed && GLOBAL_ROOTS.has(parts[0]) && ctx.shadowed.has(parts[0])) return null;
    const { p, hadWindow } = stripWindow(parts);
    if (p[0] === "location") {
      if (p.length === 1) return "location";
      if (LOCATION_SOURCES.has(p[1])) return "location." + p[1];
      return null;
    }
    if (p[0] === "document" && DOCUMENT_SOURCES.has(p[1])) return "document." + p[1];
    if (hadWindow && p.length === 1 && p[0] === "name") return "window.name";
    if (p[0] === "localStorage" || p[0] === "sessionStorage") return p[0];
    if (ctx && ctx.msgParams.has(p[0]) &&
        (p[1] === "data" || (p[1] === "originalEvent" && p[2] === "data"))) return "postMessage data";
    return null;
  }

  // Does an expression (not descending into nested functions) contain a source?
  // Returns {label, via} or null.
  function findSource(node, ctx, depth) {
    depth = depth || 0;
    if (!node || depth > 80) return null;
    switch (node.type) {
      case "Identifier":
        if (ctx.tainted.has(node.name)) return { label: ctx.tainted.get(node.name), via: node.name };
        if (node.name === "location" && !(ctx.shadowed && ctx.shadowed.has("location"))) return { label: "location" };
        return null;
      case "MemberExpression": {
        const parts = memberPath(node);
        if (parts) {
          const label = sourceForPath(parts, ctx);
          if (label) return { label };
          if (ctx.tainted.has(parts[0])) return { label: ctx.tainted.get(parts[0]), via: parts[0] };
          return null; // a plain non-source path such as location.host
        }
        return findSource(node.object, ctx, depth + 1) || (node.computed ? findSource(node.property, ctx, depth + 1) : null);
      }
      case "CallExpression":
      case "NewExpression": {
        if (isSanitizerCall(node)) return null;
        const cp = node.callee && node.callee.type === "MemberExpression" ? memberPath(node.callee) : null;
        if (cp && cp[cp.length - 1] === "getItem") {
          const { p } = stripWindow(cp);
          if (p[0] === "localStorage" || p[0] === "sessionStorage") return { label: p[0] };
        }
        const fromCallee = node.callee && node.callee.type === "MemberExpression" ? findSource(node.callee.object, ctx, depth + 1) : null;
        if (fromCallee) return fromCallee;
        for (const a of node.arguments || []) {
          const r = findSource(a, ctx, depth + 1);
          if (r) return r;
        }
        return null;
      }
      case "FunctionExpression":
      case "ArrowFunctionExpression":
      case "FunctionDeclaration":
      case "ClassExpression":
      case "ClassDeclaration":
        return null;
      default:
        for (const key in node) {
          if (key === "type" || key === "start" || key === "end" || key === "loc" || key === "range") continue;
          const v = node[key];
          if (Array.isArray(v)) {
            for (const c of v) {
              if (c && typeof c.type === "string") {
                const r = findSource(c, ctx, depth + 1);
                if (r) return r;
              }
            }
          } else if (v && typeof v.type === "string") {
            const r = findSource(v, ctx, depth + 1);
            if (r) return r;
          }
        }
        return null;
    }
  }

  // Who receives a "message" listener? Only window messages are cross-origin postMessage.
  //   "window"  - window / self / top / bare addEventListener / $(window)
  //   "other"   - WebSocket, Worker, MessagePort, EventSource, BroadcastChannel ... (skipped)
  //   "unknown" - e.g. a minified alias; reported, but at most medium
  const NON_WINDOW_RE = /socket|^ws$|ws[A-Z_]|worker|port|channel|eventsource|^es$|sse|stream|peer|rtc|connection|^conn$|client|transport/i;
  function classifyReceiver(objNode) {
    if (!objNode) return "window";
    if (objNode.type === "ThisExpression") return "unknown";
    if (objNode.type === "CallExpression" && objNode.callee.type === "Identifier" && (objNode.callee.name === "$" || objNode.callee.name === "jQuery")) {
      const a = objNode.arguments[0];
      if (a && a.type === "Identifier" && WINDOW_NAMES.has(a.name)) return "window";
      return "unknown";
    }
    const path = memberPath(objNode);
    if (!path) return "unknown";
    if (path.length === 1 && WINDOW_NAMES.has(path[0])) return "window";
    if (path.every((x) => WINDOW_NAMES.has(x))) return "window";
    const last = path[path.length - 1];
    if (NON_WINDOW_RE.test(last)) return "other";
    if (last === "document" || last === "body") return "other"; // message events are not dispatched there
    return "unknown";
  }

  // DOMPurify.sanitize(x), escapeHtml(x), encodeURIComponent(x), _.escape(x), he.encode(x) ...
  function isSanitizerCall(node) {
    const c = node.callee;
    if (!c) return false;
    if (c.type === "Identifier") return SANITIZER_RE.test(c.name);
    if (c.type === "MemberExpression") {
      const m = propName(c);
      const path = memberPath(c);
      if (m && SANITIZER_RE.test(m)) return true;
      if (path && SANITIZER_OBJECTS.has(path[0]) && m && /sanitiz|escape|encode(?!d)|purif|filter/i.test(m)) return true;
    }
    return false;
  }

  // Constant values can't carry attacker input.
  function isConstant(node) {
    if (!node) return true;
    switch (node.type) {
      case "Literal": return true;
      case "TemplateLiteral": return node.expressions.every(isConstant);
      case "BinaryExpression": return isConstant(node.left) && isConstant(node.right);
      case "ConditionalExpression": return isConstant(node.consequent) && isConstant(node.alternate);
      case "UnaryExpression": return isConstant(node.argument);
      case "Identifier": return node.name === "undefined";
      default: return false;
    }
  }

  function patternNames(pat, out) {
    out = out || [];
    if (!pat) return out;
    switch (pat.type) {
      case "Identifier": out.push(pat.name); break;
      case "ObjectPattern": pat.properties.forEach((pr) => patternNames(pr.type === "RestElement" ? pr.argument : pr.value, out)); break;
      case "ArrayPattern": pat.elements.forEach((el) => patternNames(el, out)); break;
      case "AssignmentPattern": patternNames(pat.left, out); break;
      case "RestElement": patternNames(pat.argument, out); break;
    }
    return out;
  }

  /* ---------------- analysis ---------------- */

  function parse(code) {
    const opts = {
      ecmaVersion: "latest", locations: true, allowHashBang: true, allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowReserved: true
    };
    try {
      return root.acorn.parse(code, Object.assign({ sourceType: "script" }, opts));
    } catch (e1) {
      try {
        return root.acorn.parse(code, Object.assign({ sourceType: "module" }, opts));
      } catch (e2) {
        throw e1;
      }
    }
  }

  // Just the flagged expression, on one line (for a compact display).
  function exactCode(code, node) {
    const text = code.slice(node.start, node.end).replace(/\s+/g, " ").trim();
    return text.length > 140 ? text.slice(0, 137) + "…" : text;
  }

  function snippet(code, node) {
    const s = Math.max(0, node.start - SNIPPET_BEFORE);
    const e = Math.min(code.length, s + SNIPPET_MAX, Math.max(node.end, node.start + 120) + 40);
    return (s > 0 ? "…" : "") + code.slice(s, e).replace(/\s+/g, " ").trim() + (e < code.length ? "…" : "");
  }

  function analyze(code, file) {
    const result = { file, findings: [], parsed: false, error: null };
    if (typeof code !== "string" || !code.trim()) { result.parsed = true; return result; }
    if (code.length > MAX_CODE) { result.error = "file too large to analyse"; return result; }
    if (!root.acorn || !root.acorn.walk) { result.error = "parser not loaded"; return result; }

    let ast;
    try {
      ast = parse(code);
      result.parsed = true;
    } catch (e) {
      result.error = "could not parse: " + e.message;
      result.findings = regexFallback(code, file);
      return result;
    }

    const walk = root.acorn.walk;
    const fnByScope = new Map();    // scope node -> Map(name -> function node)
    const fnNameCount = new Map();  // name -> how many functions use it (minified code reuses names)
    const fnAnyScope = new Map();   // name -> function node (only trusted when the name is unique)
    const registerFn = (scope, name, fn) => {
      if (!fnByScope.has(scope)) fnByScope.set(scope, new Map());
      fnByScope.get(scope).set(name, fn);
      fnNameCount.set(name, (fnNameCount.get(name) || 0) + 1);
      fnAnyScope.set(name, fn);
    };
    // Resolve a function name from the place it is used: nearest enclosing scope first.
    const resolveFn = (name, scopes) => {
      for (let i = scopes.length - 1; i >= 0; i--) {
        const m = fnByScope.get(scopes[i]);
        if (m && m.has(name)) return m.get(name);
      }
      return fnNameCount.get(name) === 1 ? fnAnyScope.get(name) : null;
    };
    const declared = new Map();  // scope node -> Set(names declared there)
    const declare = (scope, names) => {
      if (!scope) return;
      if (!declared.has(scope)) declared.set(scope, new Set());
      names.forEach((n) => declared.get(scope).add(n));
    };
    const enclosingScope = (anc) => { for (let i = anc.length - 2; i >= 0; i--) if (isScope(anc[i])) return anc[i]; return ast; };
    const functionScope = (anc) => { for (let i = anc.length - 2; i >= 0; i--) if (isFunctionScope(anc[i])) return anc[i]; return ast; };
    const handlerRefs = [];     // {fnNode | name, regNode}
    const assigns = [];         // {kind, node, scopes}
    const candidates = [];      // {node, scopes}
    const calls = [];           // calls to named functions: {node, scopes}

    walk.ancestor(ast, {
      FunctionDeclaration(node, _s, anc) {
        if (node.id) { const sc = enclosingScope(anc); registerFn(sc, node.id.name, node); declare(sc, [node.id.name]); }
        declare(node, node.params.flatMap((p) => patternNames(p)));
      },
      FunctionExpression(node) { declare(node, node.params.flatMap((p) => patternNames(p)).concat(node.id ? [node.id.name] : [])); },
      ArrowFunctionExpression(node) { declare(node, node.params.flatMap((p) => patternNames(p))); },
      CatchClause(node, _s, anc) { if (node.param) declare(enclosingScope(anc.concat([node])), patternNames(node.param)); },
      VariableDeclarator(node, _s, anc) {
        const decl = anc[anc.length - 2];
        const sc = decl && decl.kind === "var" ? functionScope(anc) : enclosingScope(anc);  // let/const are block-scoped
        declare(sc, patternNames(node.id));
        if (node.id.type === "Identifier" && isFunction(node.init)) registerFn(sc, node.id.name, node.init);
        if (node.init) assigns.push({ kind: "var", node, scopes: anc.filter(isScope) });
      },
      AssignmentExpression(node, _s, anc) {
        const scopes = anc.filter(isScope);
        assigns.push({ kind: "assign", node, scopes });
        candidates.push({ node, scopes });
        // onmessage = function (e) {...}
        const lp = node.left.type === "MemberExpression" ? memberPath(node.left) : (node.left.type === "Identifier" ? [node.left.name] : null);
        if (lp && lp[lp.length - 1] === "onmessage") {
          const recv = lp.length === 1 ? "window" : classifyReceiver(node.left.object);
          handlerRefs.push({ fn: node.right, reg: node, recv, scopes });
        }
      },
      CallExpression(node, _s, anc) {
        const scopes = anc.filter(isScope);
        candidates.push({ node, scopes });
        if (node.callee.type === "Identifier" && node.arguments.length) calls.push({ node, scopes });
        // x.addEventListener("message", fn) / $(window).on("message", fn)
        const m = node.callee.type === "MemberExpression" ? propName(node.callee) : (node.callee.type === "Identifier" ? node.callee.name : null);
        const a0 = node.arguments[0];
        if ((m === "addEventListener" || m === "on") && a0 && a0.type === "Literal" && a0.value === "message" && node.arguments[1]) {
          const recv = node.callee.type === "Identifier" ? "window" : classifyReceiver(node.callee.object);
          handlerRefs.push({ fn: node.arguments[1], reg: node, recv, scopes });
        }
      },
      NewExpression(node, _s, anc) { candidates.push({ node, scopes: anc.filter(isScope) }); },
      Property(node, _s, anc) { candidates.push({ node, scopes: anc.filter(isScope) }); }
    });

    /* ---- message handlers ---- */
    const handlers = new Map(); // fn node -> {param, originNames:Set, dataNames:Set, reg}
    const taint = new Map();    // scope node -> Map(name -> label)
    const taintOf = (scope) => { if (!taint.has(scope)) taint.set(scope, new Map()); return taint.get(scope); };

    for (const h of handlerRefs) {
      let fn = h.fn;
      if (fn && fn.type === "Identifier") fn = resolveFn(fn.name, h.scopes);
      if (!isFunction(fn) || handlers.has(fn) || h.recv === "other") continue;
      const bridgeMatch = CONSENT_BRIDGE_RE.exec(code.slice(fn.start, Math.min(fn.end, fn.start + 20000)));
      const info = { param: null, originNames: new Set(), dataNames: new Set(), reg: h.reg, recv: h.recv,
        bridge: bridgeMatch ? CONSENT_BRIDGE_NAMES[bridgeMatch[1]] : null };
      const p0 = fn.params[0];
      if (p0 && p0.type === "Identifier") info.param = p0.name;
      else if (p0 && p0.type === "ObjectPattern") {
        for (const pr of p0.properties) {
          if (pr.type !== "Property") continue;
          const key = pr.key.type === "Identifier" ? pr.key.name : pr.key.value;
          const names = patternNames(pr.value);
          if (key === "data") names.forEach((n) => { info.dataNames.add(n); taintOf(fn).set(n, "postMessage data"); });
          if (key === "origin") names.forEach((n) => info.originNames.add(n));
        }
      }
      handlers.set(fn, info);
    }

    // Context depends only on the innermost scope (its chain is fixed), so cache it.
    // The cache is cleared whenever taint information may have changed.
    let ctxCache = new Map();
    const ctxFor = (scopes) => {
      const key = scopes[scopes.length - 1];
      let c = ctxCache.get(key);
      if (!c) { c = buildCtx(scopes); ctxCache.set(key, c); }
      return c;
    };
    const buildCtx = (scopes) => {
      const tainted = new Map();
      const msgParams = new Set();
      const shadowed = new Set();
      for (const s of scopes) {
        if (s !== ast && declared.get(s)) declared.get(s).forEach((n) => { if (GLOBAL_ROOTS.has(n)) shadowed.add(n); });
        // A name declared in an inner scope hides the outer (possibly tainted) one.
        const d = declared.get(s);
        if (d && s !== ast) d.forEach((n) => { if (!(taint.get(s) || new Map()).has(n)) tainted.delete(n); });
        const t = taint.get(s);
        if (t) t.forEach((v, k) => tainted.set(k, v));
        const h = handlers.get(s);
        if (h && h.param) msgParams.add(h.param);
      }
      return { tainted, msgParams, shadowed };
    };

    /* ---- taint propagation through variables (a few rounds) ---- */
    const program = ast;
    for (let round = 0; round < 4; round++) {
      let changed = false;
      ctxCache = new Map();
      for (const a of assigns) {
        let names;
        let rhs;
        if (a.kind === "var") { names = patternNames(a.node.id); rhs = a.node.init; }
        else {
          if (a.node.operator !== "=" && a.node.operator !== "+=") continue;
          if (a.node.left.type === "MemberExpression") continue;
          names = patternNames(a.node.left);
          rhs = a.node.right;
        }
        if (!names.length || !rhs) continue;
        const src = findSource(rhs, ctxFor(a.scopes));
        if (!src) continue;
        for (const n of names) {
          // The variable lives in the nearest scope that declares it (implicit global otherwise).
          let scope = program;
          for (let i = a.scopes.length - 1; i >= 0; i--) {
            const d = declared.get(a.scopes[i]);
            if (d && d.has(n)) { scope = a.scopes[i]; break; }
          }
          const t = taintOf(scope);
          if (!t.has(n)) { t.set(n, src.label); changed = true; }
        }
      }
      // Tainted argument passed to a named function: its parameter becomes tainted
      // (doSearchQuery(query) -> function doSearchQuery(q) { el.innerHTML = q }).
      for (const c of calls) {
        const fn = resolveFn(c.node.callee.name, c.scopes);
        if (!fn) continue;
        const ctx = ctxFor(c.scopes);
        c.node.arguments.forEach((arg, i) => {
          const param = fn.params[i];
          if (!param || param.type !== "Identifier") return;
          const src = findSource(arg, ctx);
          if (!src) return;
          const t = taintOf(fn);
          if (!t.has(param.name)) { t.set(param.name, src.label); changed = true; }
        });
      }
      if (!changed) break;
    }

    /* ---- sinks ---- */
    ctxCache = new Map();
    const findings = [];
    const seen = new Set();
    const push = (f) => {
      if (findings.length >= MAX_FINDINGS) return;
      const key = f.title + "|" + f.line + ":" + f.col;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push(f);
    };

    const report = (node, sink, value, ctx, taintOnly, category) => {
      if (!value || isConstant(value)) return;
      if (isFunction(value)) return;
      const src = findSource(value, ctx);
      // A link/redirect set to the page's own complete URL (directly or through a variable)
      // keeps the same scheme and host, so it cannot inject. Parts like #hash / ?query still count.
      if (category === "navigation" && src && FULL_URL_SOURCES.has(src.label)) {
        const vp = value.type === "Identifier" ? [value.name] : memberPath(value);
        if (vp) return;  // the value is the URL itself (or a variable holding it), not a concatenation
      }
      if (!src && taintOnly) return;
      push({
        severity: src ? "high" : "medium",
        category: category || "sink",
        sink,
        source: src ? src.label : null,
        title: src ? `${sink} ← ${src.label}${src.via ? ` (via ${src.via})` : ""}` : `${sink} with a dynamic value`,
        file, line: node.loc.start.line, col: node.loc.start.column + 1,
        snippet: snippet(code, node), code: exactCode(code, node), via: src ? src.via || null : null, pos: node.start
      });
    };

    for (const { node, scopes } of candidates) {
      const ctx = ctxFor(scopes);
      if (node.type === "AssignmentExpression") {
        if (node.operator !== "=" && node.operator !== "+=") continue;
        const left = node.left;
        if (left.type === "MemberExpression") {
          const prop = propName(left);
          const lp = memberPath(left);
          const loc = lp ? stripWindow(lp).p : null;
          if (prop === "innerHTML" || prop === "outerHTML") report(node, "." + prop, node.right, ctx, false);
          else if (prop === "srcdoc") report(node, ".srcdoc", node.right, ctx, false);
          else if (loc && loc[0] === "location" && (loc.length === 1 || loc[1] === "href")) report(node, "location", node.right, ctx, true, "navigation");
          else if (prop === "href" || prop === "src" || prop === "action") report(node, "." + prop, node.right, ctx, true, "navigation");
          else if (prop && /^on[a-z]+$/.test(prop) && prop !== "onmessage") {
            if (node.right.type === "Literal" || node.right.type === "TemplateLiteral" || node.right.type === "BinaryExpression") report(node, "." + prop + " (string)", node.right, ctx, false);
          }
        } else if (left.type === "Identifier" && left.name === "location") {
          report(node, "location", node.right, ctx, true, "navigation");
        }
        continue;
      }

      if (node.type === "Property") {
        const key = node.key.type === "Identifier" ? node.key.name : node.key.value;
        if (key === "dangerouslySetInnerHTML" && node.value.type === "ObjectExpression") {
          const html = node.value.properties.find((pr) => pr.type === "Property" && (pr.key.name === "__html" || pr.key.value === "__html"));
          if (html) report(node, "dangerouslySetInnerHTML", html.value, ctx, false);
        }
        continue;
      }

      const args = node.arguments || [];
      const callee = node.callee;
      const calleeName = callee.type === "Identifier" ? callee.name : null;
      const cpath = callee.type === "MemberExpression" ? memberPath(callee) : null;
      const cstrip = cpath ? stripWindow(cpath).p : null;
      const method = callee.type === "MemberExpression" ? propName(callee) : null;

      if (node.type === "NewExpression") {
        if (calleeName === "Function" && args.length) report(node, "new Function()", args[args.length - 1], ctx, false, "code");
        continue;
      }

      // eval / Function / timers with string code
      if (calleeName === "eval" || (cstrip && cstrip.length === 1 && cstrip[0] === "eval")) { report(node, "eval()", args[0], ctx, false, "code"); continue; }
      if (calleeName === "Function" && args.length) { report(node, "Function()", args[args.length - 1], ctx, false, "code"); continue; }
      const timer = calleeName || (cstrip && cstrip.length === 1 ? cstrip[0] : null);
      if ((timer === "setTimeout" || timer === "setInterval" || timer === "setImmediate") && args[0]) {
        report(node, timer + "(string)", args[0], ctx, args[0].type === "Identifier" || args[0].type === "MemberExpression" || args[0].type === "CallExpression", "code");
        continue;
      }

      // jQuery $(x) selector / HTML creation
      if ((calleeName === "$" || calleeName === "jQuery") && args[0]) { report(node, "jQuery $()", args[0], ctx, true); continue; }

      if (!method) continue;
      const objPath = cpath ? cpath.slice(0, -1) : null;
      const objStrip = objPath && objPath.length ? stripWindow(objPath).p : null;

      if ((method === "write" || method === "writeln") && objStrip && objStrip[objStrip.length - 1] === "document") {
        args.forEach((a) => report(node, "document." + method + "()", a, ctx, false));
      } else if (method === "insertAdjacentHTML") {
        report(node, "insertAdjacentHTML()", args[1], ctx, false);
      } else if (method === "createContextualFragment") {
        report(node, "createContextualFragment()", args[0], ctx, false);
      } else if (method === "html" && args.length) {
        report(node, "jQuery .html()", args[0], ctx, false);
      } else if (JQ_HTML_METHODS.has(method) && args.length) {
        report(node, "." + method + "() (HTML if jQuery)", args[0], ctx, true);
      } else if ((method === "parseHTML" || method === "globalEval") && objStrip && (objStrip[0] === "$" || objStrip[0] === "jQuery")) {
        report(node, "jQuery." + method + "()", args[0], ctx, false, method === "globalEval" ? "code" : "sink");
      } else if ((method === "assign" || method === "replace") && objStrip && objStrip[0] === "location" && objStrip.length === 1) {
        report(node, "location." + method + "()", args[0], ctx, true, "navigation");
      } else if (method === "open" && objStrip && objStrip.length === 0) {
        report(node, "window.open()", args[0], ctx, true, "navigation");
      } else if (method === "open" && objPath && objPath.length === 1 && WINDOW_NAMES.has(objPath[0])) {
        report(node, "window.open()", args[0], ctx, true, "navigation");
      } else if (method === "setAttribute" && args[0] && args[0].type === "Literal" && typeof args[0].value === "string") {
        const attr = args[0].value.toLowerCase();
        if (/^on[a-z]+$/.test(attr)) report(node, `setAttribute("${attr}")`, args[1], ctx, false);
        else if (URL_ATTRS.has(attr)) report(node, `setAttribute("${attr}")`, args[1], ctx, true, "navigation");
      } else if ((method === "attr" || method === "prop") && args.length >= 2 && args[0].type === "Literal" && typeof args[0].value === "string") {
        const attr = args[0].value.toLowerCase();
        if (/^on[a-z]+$/.test(attr)) report(node, `jQuery .${method}("${attr}")`, args[1], ctx, false);
        else if (URL_ATTRS.has(attr) || attr === "innerhtml") report(node, `jQuery .${method}("${attr}")`, args[1], ctx, true, attr === "innerhtml" ? "sink" : "navigation");
      } else if (method === "execCommand" && args[0] && args[0].type === "Literal" && String(args[0].value).toLowerCase() === "inserthtml") {
        report(node, "execCommand(insertHTML)", args[2], ctx, false);
      } else if (method === "postMessage" && args.length >= 2 && args[1].type === "Literal" && args[1].value === "*") {
        push({
          severity: "info", category: "postMessage", sink: "postMessage", source: null,
          title: "postMessage(…, \"*\") sends data to any origin",
          file, line: node.loc.start.line, col: node.loc.start.column + 1, snippet: snippet(code, node), code: exactCode(code, node)
        });
      }
    }

    /* ---- message listener origin checks ---- */
    for (const [fn, info] of handlers) {
      const refs = [];
      let dataUsed = info.dataNames.size > 0;
      walk.ancestor(fn.body, {
        MemberExpression(node, _s, anc) {
          const parts = memberPath(node);
          if (!parts) return;
          const isEvt = parts[0] === info.param || parts[0] === "event";
          if (!isEvt) return;
          const rest = parts.slice(1);
          if (rest[0] === "data" || (rest[0] === "originalEvent" && rest[1] === "data")) dataUsed = true;
          if ((rest.length === 1 && rest[0] === "origin") || (rest.length === 2 && rest[0] === "originalEvent" && rest[1] === "origin")) {
            refs.push(classifyOriginUse(node, anc));
          }
          // event.source === window / iframe.contentWindow: only that window's messages are accepted.
          if ((rest.length === 1 && rest[0] === "source") || (rest.length === 2 && rest[0] === "originalEvent" && rest[1] === "source")) {
            const parent = anc[anc.length - 2];
            if (parent && parent.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(parent.operator)) refs.push({ kind: "strict" });
          }
        },
        Identifier(node, _s, anc) {
          if (!info.originNames.has(node.name)) return;
          const parent = anc[anc.length - 2];
          if (parent && parent.type === "Property") return;
          refs.push(classifyOriginUse(node, anc));
        }
      });
      const reg = info.reg;
      const unsure = info.recv === "unknown";
      const note = unsure ? " (receiver may not be the window)" : "";
      const base = { category: "postMessage", sink: "message listener", source: null, file,
        line: reg.loc.start.line, col: reg.loc.start.column + 1, snippet: snippet(code, reg), code: exactCode(code, reg),
        dataUsed, unsure, endLine: reg.loc.end.line, startPos: reg.start, endPos: reg.end };
      if (!refs.length && info.bridge) {
        // Spec-mandated cross-origin consent API. Data reaching a real sink is still reported above.
        push(Object.assign({}, base, {
          severity: "info", bridge: info.bridge,
          title: `consent API bridge (${info.bridge}): answers messages from any origin by design`
        }));
      } else if (!refs.length) {
        push(Object.assign({}, base, {
          severity: dataUsed && !unsure ? "high" : "medium",
          title: "message listener without origin check" + (dataUsed ? " (uses event.data)" : "") + note
        }));
      } else if (!refs.some((r) => r.kind === "strict")) {
        const weak = refs.find((r) => r.kind === "weak");
        push(Object.assign({}, base, weak
          ? { severity: "medium", title: `message listener with weak origin check (${weak.how})${note}` }
          : { severity: "info", title: "message listener: origin is read but the check is unclear, verify manually" }));
      }
    }

    result.findings = findings;
    return result;
  }

  // How is event.origin used?  strict | weak | unclear
  function classifyOriginUse(ref, anc) {
    const parent = anc[anc.length - 2];
    const gp = anc[anc.length - 3];
    if (!parent) return { kind: "unclear" };
    if (parent.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(parent.operator)) return { kind: "strict" };
    if (parent.type === "MemberExpression" && parent.object === ref) {
      const m = propName(parent);
      if (gp && gp.type === "CallExpression" && gp.callee === parent &&
          ["indexOf", "lastIndexOf", "includes", "startsWith", "endsWith", "search", "match"].includes(m)) {
        return { kind: "weak", how: "origin." + m + "()" };
      }
      return { kind: "unclear" };
    }
    if ((parent.type === "CallExpression" || parent.type === "NewExpression") && parent.arguments.includes(ref)) {
      const callee = parent.callee;
      if (callee.type === "MemberExpression") {
        const m = propName(callee);
        const obj = callee.object;
        if (m === "test" && obj.type === "Literal" && obj.regex) {
          const pat = obj.regex.pattern;
          const anchored = pat.startsWith("^") && pat.endsWith("$");
          const looseDot = /(^|[^\\])\.(?![*+?{])/.test(pat.replace(/\[[^\]]*\]/g, ""));
          return anchored && !looseDot ? { kind: "strict" } : { kind: "weak", how: `regex /${pat.slice(0, 40)}/` };
        }
        if (["includes", "indexOf", "has"].includes(m)) {
          if (obj.type === "Literal" && typeof obj.value === "string") return { kind: "weak", how: `"…".${m}(origin)` };
          return { kind: "strict" }; // allow-list array / Set
        }
      }
      return { kind: "unclear" };
    }
    return { kind: "unclear" };
  }

  // Used only when the file cannot be parsed (syntax Acorn does not support).
  function regexFallback(code, file) {
    const rules = [
      [/\.(innerHTML|outerHTML)\s*\+?=(?!=)/g, (m) => "." + m[1]],
      [/\bdocument\.write(ln)?\s*\(/g, () => "document.write()"],
      [/\beval\s*\(/g, () => "eval()"],
      [/\binsertAdjacentHTML\s*\(/g, () => "insertAdjacentHTML()"],
      [/addEventListener\s*\(\s*["']message["']/g, () => "message listener"]
    ];
    const out = [];
    for (const [re, name] of rules) {
      re.lastIndex = 0;
      let m;
      let guard = 0;
      while ((m = re.exec(code)) && guard++ < 100 && out.length < 100) {
        const line = code.slice(0, m.index).split("\n").length;
        const s = Math.max(0, m.index - SNIPPET_BEFORE);
        out.push({
          severity: "medium", category: name(m) === "message listener" ? "postMessage" : "sink", sink: name(m), source: null,
          title: name(m) + " (pattern match, file could not be parsed)", file, line, col: 0,
          snippet: (s > 0 ? "…" : "") + code.slice(s, m.index + 160).replace(/\s+/g, " ").trim() + "…",
          code: code.slice(m.index, m.index + 120).replace(/\s+/g, " ").trim() + "…", fallback: true
        });
      }
    }
    return out;
  }

  root.RangerSinks = { analyze };
})(typeof globalThis !== "undefined" ? globalThis : self);
