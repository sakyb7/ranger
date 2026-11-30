# Security Policy

Ranger reads untrusted web pages and JavaScript all day, so its own security matters. Thank you for helping keep it, and its users, safe.

## Supported versions

Only the latest release gets security fixes. Please update before reporting.

| Version | Supported |
|---|---|
| 0.3.x (latest) | ✅ |
| < 0.3 | ❌ |

## Reporting a vulnerability

**Please do not report security issues in public issues, pull requests or discussions.**

Report privately through GitHub instead:

👉 **[Report a vulnerability](https://github.com/sakyb7/ranger/security/advisories/new)** (Security tab → *Report a vulnerability*)

Only the maintainer can see the report. You'll be able to discuss it and follow the fix there.

Please include:

- **Ranger version** (popup ☰ menu) and **browser + version** (Chrome / Firefox)
- **What an attacker can do**, e.g. "a web page can make Ranger send the user's cookies to another site"
- **Steps to reproduce**, ideally a **minimal test page** you wrote yourself
- Any logs or screenshots that help

## What to expect

This is a small, volunteer-maintained project, so these are targets rather than guarantees:

| Step | Target |
|---|---|
| Acknowledge your report | within **7 days** |
| Initial assessment (valid? how severe?) | within **14 days** |
| Fix released | as soon as practical, depending on severity |

You'll be kept informed throughout. Once a fix is released, a GitHub Security Advisory is published, and you're credited unless you prefer to stay anonymous.

Please give us a reasonable chance to release a fix before disclosing the issue publicly. **90 days** from your report is the default; we can agree on something else in the advisory thread.

## Scope

### In scope: vulnerabilities in Ranger itself
For example:

- A web page that can **run code in Ranger's pages** (popup, Tools, Site Data) or the background script, e.g. XSS through displayed page data
- A web page that can **read or change Ranger's settings or stored data**, or misuse its permissions (cookies, proxy, headers, tabs)
- **Data leaks:** Ranger sending cookies, collected data or settings anywhere the user didn't intend
- A page making Ranger **fetch internal or private-network addresses** despite the private-network filter
- **Denial of service** of the extension caused by page content, e.g. catastrophic regex backtracking, or storage-filling beyond the built-in limits
- Problems in the **packaging**, e.g. a release file that doesn't match the source

### Out of scope
- **Vulnerabilities in websites you found *using* Ranger.** Report those to the website owner or their bug-bounty program, not here.
- Ranger **missing a vulnerability or reporting a false positive.** Those are detection-quality issues, so please open a normal [issue](https://github.com/sakyb7/ranger/issues).
- Attacks that need an already-compromised browser, a malicious extension, or physical/local access to the user's machine
- Bugs in third-party libraries that **don't affect Ranger**. If a bundled library in `js/dist/` is outdated with a known vulnerability that *is* reachable, that **is** in scope.
- Behaviour the user explicitly turns on, e.g. a proxy sending traffic to the address the user entered
- Missing hardening with no demonstrated impact

### Known limitation
The private-network filter checks hostnames and IP addresses. It **cannot** detect a public domain name that *resolves* to a private IP (DNS rebinding). Browser extensions have no reliable way to see the resolved IP before a request. Reports that only restate this limitation are out of scope. New, practical mitigations are very welcome.

## Testing guidelines

- Test against **your own installation** and **pages you control**.
- **Don't** attack other people's systems, or use real user data, to demonstrate an issue.
- Keep proofs of concept **minimal**: enough to show the impact, nothing more.

If you follow this policy in good faith, we will not pursue or support legal action against you for your research, and we will work with you to understand and fix the issue.

## How Ranger is built to be safe

These design rules (detailed in [CONTRIBUTING.md](CONTRIBUTING.md#security-rules-these-are-required)) are what a report would usually break:

- Page data is displayed with `textContent`/DOM APIs, never `innerHTML`; only `http(s)` links are made clickable.
- No `eval`, no remote code; all libraries are bundled in `js/dist/`.
- No telemetry: Ranger talks only to the sites you test.
- Scan requests omit cookies, are size-limited, and skip private-network addresses when the page is public.
- Regular expressions run on page content are linear-time; page-controlled data stored by Ranger is capped in size.
- Background messages are accepted only from Ranger's own pages; content scripts can use only one narrowly scoped message.
