# Contributing to Ranger

Thanks for helping improve Ranger! Bug reports, false-positive reports, new detection rules, fixes and documentation are all welcome.

> Ranger is a tool for **authorised** security testing. Contributions must keep it that way. See [What we don't accept](#what-we-dont-accept).

## Ways to contribute

- **Report a bug:** open an [issue](../../issues) with the steps to reproduce, your browser and version, and Ranger's version (shown in the popup's ☰ menu).
- **Report a false positive or a missed detection:** open an issue with a **minimal JavaScript snippet** that shows the problem. A snippet you wrote yourself is ideal. Please don't paste large proprietary files.
- **Suggest a feature:** open an issue first so we can agree on the approach before you write code.
- **Send a pull request:** see below.

**Security vulnerabilities in Ranger itself** (for example, a page that can make Ranger leak data or run code): please **do not** open a public issue. Follow [SECURITY.md](SECURITY.md) and use [Report a vulnerability](../../security/advisories/new) on the Security tab, so it can be fixed before it is disclosed.

## Development setup

Ranger has **no build step and no dependencies to install**. It is plain JavaScript, HTML and CSS.

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/<your-username>/ranger.git
   cd ranger
   ```
2. Load it in both browsers:
   - **Chrome:** `chrome://extensions` → **Developer mode** → **Load unpacked** → select the folder.
   - **Firefox:** `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `manifest.json`. Then allow website access under `about:addons` → Ranger → Permissions.
3. After changing files, reload the extension: ↻ in `chrome://extensions`, or **Reload** in `about:debugging`.
   - Popup, Tools and Site Data pages pick up changes when you reopen them.
   - Changes to `background.js` and `content.js` need an extension reload. Content-script changes also need a page refresh.

**Debugging:**

| Part | Where to see its console |
|---|---|
| Popup | Right-click the popup → **Inspect** |
| Background | Chrome: **Service worker** link on the extension card · Firefox: **Inspect** in `about:debugging` |
| Content script | The web page's own DevTools console |
| Tools / Site Data pages | Normal DevTools on that tab |

## Project layout

| File | Purpose |
|---|---|
| `manifest.json` | One manifest for both browsers (Chrome uses `service_worker`, Firefox uses `scripts`) |
| `js/common.js` | Shared helpers loaded everywhere: `Ranger.api`, storage keys, scope matching, URL checks |
| `js/background.js` | Proxy, header/UA rules, tab opener, fetching files for scans |
| `js/content.js` | Passive link collection for in-scope sites; triggers the in-tab JS viewer |
| `js/popup.js` | The popup (`index.html`) |
| `js/data.js`, `js/tools.js` | Site Data page and Tools page |
| `js/extract.js` | Endpoint and secret extraction (`SECRET_RULES`) |
| `js/sinks.js` | DOM sink / postMessage analyser, run in a Web Worker (`js/sinks-worker.js`) |
| `js/sinkview.js` | Turns sink findings into plain-language text |
| `js/deobf.js`, `js/jsview.js` | Deobfuscation and the in-tab JS viewer |
| `js/favhash.js` | Shodan-compatible favicon hash (MurmurHash3) |
| `js/ui.js` | Small DOM helpers (`el`, `toast`, `copyText`, …) |
| `js/dist/` | Third-party libraries. **Don't edit these**; replace them with a newer upstream release instead. |

## Coding guidelines

### Cross-browser
- Use `Ranger.api`, never `chrome.*` or `browser.*` directly. It points to the right object in each browser.
- Use the promise form of APIs (`await api.storage.local.get(...)`), not callbacks.
- If a feature works differently per browser (proxy, cookies, permissions), branch on `Ranger.isFirefox` and **test both**.
- `common.js` also runs in the service worker, so it must not touch the DOM when it loads.

### Security rules (these are required)
Ranger reads hostile web pages, so its own code must be safe:

- **Never put page-derived text into `innerHTML`.** Build the DOM with `el()` from `js/ui.js`, which uses `textContent` and attributes only. Links to page URLs go through `safeLink()`, which only allows `http(s)`.
- **No `eval`, `new Function`, or string `setTimeout`.** Stores reject extensions that use them, and they are a code-injection risk.
- **No remote code.** Don't load scripts, styles or fonts from a CDN; bundle libraries in `js/dist/` with their license file.
- **No telemetry or external services.** Ranger only talks to the sites the user is testing.
- **Requests made for a scan** must use `credentials: "omit"` and respect the existing size limits. They must also go through `Ranger.filterPageTargets()`, so that a public page can't make Ranger fetch from `localhost` or private networks.
- **Keep regular expressions linear.** Avoid nested or overlapping quantifiers on unbounded input (see the comment at the top of `js/extract.js`). Test new patterns against a large worst-case string.
- **Cap anything a page controls** before storing it: URL length, list sizes, total bytes.

### Style
- Plain modern JavaScript (ES2020+), 2-space indentation, double quotes, semicolons.
- Each file wraps its code in an IIFE or exposes a single global (`Ranger`, `RangerExtract`, `RangerSinks`, …).
- Keep functions small and comment the *why*, not the *what*.
- UI text should be short and plain. Findings must explain what happens, for example "The URL #fragment is inserted into the page as HTML".

### Changing the background script
The popup detects an outdated background script with a version handshake. If you **add or change a message handler** in `background.js`:
1. Increase `BACKGROUND_API` in `js/background.js`.
2. Set `REQUIRED_BACKGROUND_API` in `js/popup.js` to the same number.

Users who forget to reload the extension then see a **Reload now** banner instead of confusing errors.

### Adding detection rules
- **Secrets** (`SECRET_RULES` in `js/extract.js`): anchor the pattern on the provider's documented prefix or format, and pick a severity: `high` for live credentials, `medium` for sensitive values, `info` for worth a look. Include a test value that is clearly fake.
- **DOM sinks** (`js/sinks.js`): a new sink or source needs a snippet that **should** be flagged and a similar one that **should not**. Run the analyser over a few popular libraries (React, jQuery, lodash, …) to check that it adds no new false "high" findings.

## Testing your change

There is no automated test suite in the repository yet. Before opening a pull request:

1. **Syntax check:**
   ```bash
   for f in js/*.js; do node --check "$f" || echo "FAILED: $f"; done
   ```
2. **Lint as Firefox's store does** (needs Node.js):
   ```bash
   npx web-ext lint --source-dir .
   ```
   It should report **0 errors**. Warnings inside `js/dist/` and the `service_worker` key are expected.
3. **Manual check in Chrome and Firefox.** Open a test page and confirm:
   - [ ] The popup opens without errors (check its console)
   - [ ] Overview, Page Analysis tabs, Endpoints / Secrets / DOM Sinks, and **Scan JS files** work
   - [ ] The feature you changed works, and nearby features still do
   - [ ] The Tools and Site Data pages open without console errors
4. If you changed packaging or the manifest, run `./build.sh` and install the resulting `.crx`/`.xpi`.

Please describe in your pull request what you tested and in which browsers.

## Pull requests

1. Create a branch from `main`: `git checkout -b fix/short-description`.
2. Keep each pull request focused on one fix or feature.
3. Write clear commit messages, for example `Fix cookie import in Firefox containers`.
4. Update `README.md` if you change user-visible behaviour.
5. **Don't bump the version** in `manifest.json`; the maintainer does that when releasing.
6. **Never commit** built packages (`*.crx`, `*.xpi`) or signing keys (`*.pem`). `.gitignore` already excludes them.
7. Open the pull request against `main` and fill in what changed, why, and how you tested it. Screenshots help for UI changes.

## What we don't accept

To keep Ranger a recon and analysis tool for authorised testing, we won't merge:

- Built-in exploit payloads, automatic exploitation, or attacks fired at sites without the user's action
- Features that hide the tester's activity or evade detection
- Credential harvesting, or anything that sends collected data off the user's machine
- Code that weakens the [security rules](#security-rules-these-are-required) above

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE) that covers this project.
