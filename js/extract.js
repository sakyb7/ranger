/*
 * Ranger - endpoint and secret extraction from JavaScript / HTML text.
 */
(function (root) {
  // Endpoint regex adapted from LinkFinder (quoted URLs, absolute/relative paths, files).
  // Endpoint shapes (adapted from LinkFinder), matched against the CONTENT of one quoted string.
  // Security: this used to be a single regex over the whole script with the quotes inside it.
  // On crafted input like  "a/a/a/a/...  (no closing quote) it backtracked quadratically and a
  // 100 KB string froze the popup for ~25 s (ReDoS). Now quoted strings are found first with a
  // bounded, linear scan and each one (max 500 chars) is tested on its own.
  const URL_BODY_RE = /^(?:[a-zA-Z]{1,10}:\/\/|\/\/)[^"'`\/\s]+\.[a-zA-Z]{2,}[^"'`\s]*$/;   // https://host.tld/...  //host.tld/...
  const ROOTED_BODY_RE = /^(?:\/|\.\.\/|\.\/)[^"'`><,;| *()(%$^\/\\\[\]\s][^"'`><,;|()\s]+$/; // /path  ./path  ../path
  const PATH_CHARS_RE = /^[a-zA-Z0-9_\-\/]+$/;
  const PATH_DOT_CHARS_RE = /^[a-zA-Z0-9_\-\/.]+$/;
  const EXT_RE = /\.(?:[a-zA-Z]{1,4}|action)$/;
  const FILE_RE = /^[a-zA-Z0-9_\-]+\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)$/;
  const QUERY_REST_RE = /^[?#][^"'`\s]*$/;

  // Does one quoted string look like an endpoint? Same rules as before, written as direct checks
  // so the cost is linear in the string length (no regex backtracking over split points).
  function isEndpointBody(e) {
    if (URL_BODY_RE.test(e) || ROOTED_BODY_RE.test(e)) return true;
    const q = e.search(/[?#]/);
    const main = q < 0 ? e : e.slice(0, q);
    if (q >= 0 && !QUERY_REST_RE.test(e.slice(q))) return false;
    if (!main) return false;
    // name.ext with a known server-side / data extension:  user.php  data.json
    if (FILE_RE.test(main)) return true;
    // dir/sub (no dots): a "/" with at least 1 char before and 3 after
    if (PATH_CHARS_RE.test(main)) {
      for (let i = 1; i <= main.length - 4; i++) if (main[i] === "/") return true;
      return false;
    }
    // dir/file.ext: a "/" before the first dot, at least 1 char between it and ".ext"
    if (PATH_DOT_CHARS_RE.test(main)) {
      const ext = EXT_RE.exec(main);
      if (!ext) return false;
      const body = main.slice(0, ext.index);
      const firstDot = body.indexOf(".") < 0 ? body.length : body.indexOf(".");
      for (let i = 1; i < firstDot && i <= body.length - 2; i++) if (body[i] === "/") return true;
    }
    return false;
  }

  // A quoted string of 3-500 chars on one line. Each attempt looks at most 500 characters ahead.
  const QUOTED_RE = /(["'`])([^"'`\n]{3,500})\1/g;

  // Common false positives: MIME types, date formats, regex fragments, etc.
  const ENDPOINT_NOISE = [
    /^(?:application|text|image|audio|video|font|multipart|model)\/[\w.+-]+$/i,
    /^[MDYHhms]{1,4}\/[MDYHhms]{1,4}/,
    /^\/\/$/,
    /^\.\/?$/,
    /^\/[gimsuy]*$/,
    /^\d+(?:\/\d+)+$/ // numeric fractions / dates like 1/2/2024
  ];

  function extractEndpoints(text) {
    const out = new Set();
    if (!text) return [];
    QUOTED_RE.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = QUOTED_RE.exec(text)) && guard++ < 500000) {
      // The closing quote may also open the next string ("" + "/api/x"): resume on it.
      QUOTED_RE.lastIndex = m.index + m[0].length - 1;
      const e = m[2].trim();
      if (e.length < 3 || !isEndpointBody(e)) continue;
      if (ENDPOINT_NOISE.some((re) => re.test(e))) continue;
      out.add(e);
      if (out.size >= 20000) break;
    }
    return [...out].sort();
  }

  // severity: high = likely live credential, medium = sensitive, info = worth a look
  const SECRET_RULES = [
    { name: "AWS Access Key ID", sev: "high", re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g },
    { name: "AWS Secret (assignment)", sev: "high", re: /aws.{0,20}?(?:secret|private).{0,20}?["'`]([A-Za-z0-9/+=]{40})["'`]/gi },
    { name: "Google API Key", sev: "medium", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { name: "Google OAuth Client ID", sev: "info", re: /\b[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com\b/g },
    { name: "Google OAuth Access Token", sev: "high", re: /\bya29\.[0-9A-Za-z_-]{20,}\b/g },
    { name: "Firebase Database", sev: "info", re: /\b[a-z0-9.-]+\.firebaseio\.com\b/g },
    { name: "GitHub Token", sev: "high", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
    { name: "GitLab Token", sev: "high", re: /\bglpat-[0-9A-Za-z_-]{20}\b/g },
    { name: "Slack Token", sev: "high", re: /\bxox[abposr]-[0-9A-Za-z-]{10,}\b/g },
    { name: "Slack Webhook", sev: "high", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+/g },
    { name: "Discord Webhook", sev: "high", re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g },
    { name: "Stripe Secret Key", sev: "high", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g },
    { name: "Stripe Publishable Key", sev: "info", re: /\bpk_live_[0-9a-zA-Z]{24,}\b/g },
    { name: "Twilio API Key", sev: "high", re: /\bSK[0-9a-fA-F]{32}\b/g },
    { name: "Twilio Account SID", sev: "info", re: /\bAC[0-9a-fA-F]{32}\b/g },
    { name: "SendGrid API Key", sev: "high", re: /\bSG\.[\w-]{22}\.[\w-]{43}\b/g },
    { name: "Mailgun API Key", sev: "high", re: /\bkey-[0-9a-zA-Z]{32}\b/g },
    { name: "Mailchimp API Key", sev: "high", re: /\b[0-9a-f]{32}-us\d{1,2}\b/g },
    { name: "Shopify Token", sev: "high", re: /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b/g },
    { name: "Square Token", sev: "high", re: /\bsq0(?:atp|csp)-[0-9A-Za-z_-]{22,43}\b/g },
    { name: "npm Token", sev: "high", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
    { name: "OpenAI API Key", sev: "high", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b/g },
    { name: "Anthropic API Key", sev: "high", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
    { name: "Mapbox Token", sev: "info", re: /\b(?:pk|sk)\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b/g },
    { name: "JSON Web Token", sev: "medium", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
    { name: "Private Key", sev: "high", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
    { name: "Credentials in URL", sev: "high", re: /\b[a-z][a-z0-9+.-]{1,9}:\/\/[^\s:@/"'`<>]{1,64}:[^\s:@/"'`<>]{1,64}@[^\s"'`<>]+/gi },
    { name: "S3 Bucket", sev: "info", re: /\b[a-z0-9.-]{3,63}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b|\bs3:\/\/[a-z0-9.-]{3,63}/g },
    { name: "Azure Storage", sev: "info", re: /\b[a-z0-9]{3,24}\.(?:blob|file|queue|table)\.core\.windows\.net\b/g },
    { name: "Azure SAS / Connection String", sev: "high", re: /AccountKey=[A-Za-z0-9+/=]{40,}|[?&]sig=[A-Za-z0-9%+/=]{30,}/g },
    { name: "Generic Secret (verify)", sev: "medium",
      re: /(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|passw(?:or)?d|pwd)["'`]?\s*[:=]\s*["'`]([^"'`\s]{8,200})["'`]/gi }
  ];

  const GENERIC_PLACEHOLDER = /^(?:x+|\*+|\.+|null|undefined|true|false|password|changeme|your[_-]?\w*|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})$/i;

  function extractSecrets(text, source) {
    const out = [];
    if (!text) return out;
    const seen = new Set();
    for (const rule of SECRET_RULES) {
      rule.re.lastIndex = 0;
      let m;
      let guard = 0;
      while ((m = rule.re.exec(text)) && guard++ < 2000) {
        const value = m[1] || m[0];
        if (rule.name.startsWith("Generic") && GENERIC_PLACEHOLDER.test(value)) continue;
        const key = rule.name + "|" + value;
        if (seen.has(key)) continue;
        seen.add(key);
        const start = Math.max(0, m.index - 40);
        const context = text.slice(start, m.index + m[0].length + 40).replace(/\s+/g, " ");
        out.push({ type: rule.name, severity: rule.sev, value, context, source: source || "" });
      }
    }
    const order = { high: 0, medium: 1, info: 2 };
    return out.sort((a, b) => order[a.severity] - order[b.severity]);
  }

  root.RangerExtract = { extractEndpoints, extractSecrets, SECRET_RULES };
})(typeof globalThis !== "undefined" ? globalThis : self);
