# Ranger

**Ranger** is a browser extension for web security analysis and bug-bounty recon. It works in **Chrome** and **Firefox** (Manifest V3).

It collects the attack surface of the page you are on, including links, scripts, inputs, endpoints, secrets and DOM XSS sinks. It also puts the everyday testing switches in one popup: proxy, custom headers, User-Agent, cookies and scope.

> ⚠️ **For authorised testing only.** Use Ranger only on targets you own or have explicit permission to test (for example, in-scope bug-bounty programs).

## Features

### Page analysis (popup)
- **Overview:** the host, whether it is in your scope, a copyable favicon link and the **favicon hash** for Shodan / FOFA (`http.favicon.hash:`). The hash is computed locally. The overview can also check for common hidden files.
- **Links, JS links, inputs (including hidden values) and HTML comments** of the current page.
- **JavaScript tab:** the page's inline scripts, beautified and syntax-highlighted.
- **Endpoints:** API paths and URLs extracted from inline and external JavaScript.
- **Secrets:** about 30 rules for API keys and tokens (AWS, Google, GitHub, Slack, Stripe, JWT, private keys and more), ranked by severity.
- **DOM sinks & postMessage audit:** a static analysis built on the Acorn parser. It traces sources such as `location.hash`, `document.referrer` and message data into dangerous sinks such as `innerHTML`, `eval`, `document.write`, jQuery `.html()` and navigation. It also flags `message` listeners with missing or weak origin checks, and explains each finding in plain language.
- **Scan JS files:** fetches the page's external scripts and runs all of the analyses above on them.
- **Pop-out:** opens the popup in its own window, still tied to the original tab.

### Control panel
| Tool | What it does |
|---|---|
| **Scope** | A list of in-scope domains (subdomains included). With auto-collect on, Ranger quietly records links and JS files of in-scope sites while you browse. |
| **Proxy** | One-click proxy (e.g. Burp on `127.0.0.1:8080`) for all traffic or for in-scope domains only. |
| **Headers** | Adds a custom request header to every request (e.g. a bug-bounty identification header). |
| **User-Agent** | Switches the User-Agent using presets or a custom string. |
| **Tab opener** | Opens a list of URLs in tabs, with an adjustable delay of 0–3 s between tabs and a Stop button. |
| **Cookies** | View, edit, add, delete, import and export cookies of the current site. |
| **JS deobfuscator** | When on, raw `.js` files opened in a tab are automatically unpacked, beautified and highlighted. A button switches back to the original. |

Every feature that is switched on gets a green border on its tile and a badge in the Control Panel header.

### Site Data page
- Lists every in-scope site Ranger has collected, with its links and JS files.
- **JS scan:** scans up to 5,000 collected JS files of a site for endpoints, secrets and DOM sinks, with progress and a Stop button.
- Exports results as JSON or a Markdown report.

### Tools page
- **Encoder / decoder:** Base64, URL, HTML, Hex, Unicode, ROT13, JWT decode, SHA-1/256/512.
- **JS deobfuscator:** unpacks Dean Edwards packer, unescapes strings, decodes `atob`, joins concatenations and beautifies. It can then find endpoints, secrets and sinks in the result.
- **Favicon hash** from a URL, a file or Base64.

## Installation

Ranger is not in the browser stores yet. Load it from source:

### Chrome / Edge / Brave
1. Download or clone this repository.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and select the `ranger` folder (the one containing `manifest.json`).

### Firefox (121 or newer)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `manifest.json`.
3. Firefox asks for host permission the first time. Allow access to all websites, or Ranger cannot analyse pages.

> Temporary add-ons are removed when Firefox restarts. For a permanent install, the extension has to be signed through [addons.mozilla.org](https://addons.mozilla.org/developers/).

### From the packaged files (.crx / .xpi)
Download `ranger-<version>.crx` or `ranger-<version>.xpi` from the [Releases](../../releases) page.

- **Chrome (.crx):** open `chrome://extensions`, turn on **Developer mode** and drag the `.crx` file onto the page.
  On Windows and macOS, Chrome disables extensions installed from outside the Chrome Web Store. Use **Load unpacked** there instead.
- **Firefox (.xpi):** the package is not signed by Mozilla, so release Firefox refuses it. It installs in **Firefox Developer Edition, Nightly or ESR**:
  1. In `about:config`, set `xpinstall.signatures.required` to `false`.
  2. Open `about:addons`, click ⚙ and choose **Install Add-on From File…**, then select the `.xpi`.

### Building the packages
```bash
./build.sh
```
This creates `ranger-<version>.crx` and `ranger-<version>.xpi` in the project folder. The build needs Chrome or Chromium, `python3` and `zip`.

The Chrome package is signed with a private key at `../ranger-key.pem`, which is created on the first build. Keep that key and reuse it: it fixes the extension's ID, so updates replace the installed copy. **Never commit the key.** `.gitignore` already excludes `*.pem`, `*.crx` and `*.xpi`.

After updating the files, reload the extension (↻ in `chrome://extensions`, or **Reload** in `about:debugging`). If the popup shows an "update" banner, click **Reload now**.

## Privacy

- Everything runs **locally in your browser**. Ranger has no server, no analytics and no telemetry.
- Collected data stays in the extension's local storage. Clear it from the Site Data page or by removing the extension.
- Ranger contacts only the sites you are testing, for example to fetch their JavaScript files or favicon. It sends those requests without your cookies.
- When the page you are analysing is public, Ranger will not fetch scripts or icons that point into private networks (`localhost`, `192.168.x.x`, etc.).

## Permissions

| Permission | Why |
|---|---|
| `<all_urls>` | Analyse any page you open and fetch its JS files and favicon |
| `scripting`, `activeTab`, `tabs` | Read the current page, open tabs, inject the JS viewer |
| `storage` | Save settings, scope and collected data |
| `cookies` | Cookie editor |
| `proxy` | Proxy switching |
| `declarativeNetRequest` | Custom headers and User-Agent |

## Project structure

```
manifest.json        Extension manifest (Chrome + Firefox)
build.sh             Builds the .crx (Chrome) and .xpi (Firefox) packages
index.html           Popup
data.html            Site Data page
tools.html           Tools page
js/background.js     Proxy, headers, tab opener, fetching
js/content.js        Passive collection for in-scope sites, auto-deobfuscation trigger
js/popup.js          Popup logic
js/extract.js        Endpoint and secret extraction
js/sinks.js          DOM sink / postMessage analyser (runs in js/sinks-worker.js)
js/sinkview.js       Plain-language descriptions of sink findings
js/deobf.js          JS deobfuscation
js/favhash.js        Favicon hash (MurmurHash3, Shodan-compatible)
js/dist/             Bundled third-party libraries
```

## Third-party libraries

Bundled locally; no code is loaded from the internet.

- [Bootstrap](https://getbootstrap.com/) 5.2.2 and [Bootstrap Icons](https://icons.getbootstrap.com/) (MIT)
- [highlight.js](https://highlightjs.org/) 11.12.0 (BSD-3-Clause)
- [js-beautify](https://github.com/beautifier/js-beautify) (MIT)
- [Acorn](https://github.com/acornjs/acorn) 8.14.0 and acorn-walk 8.3.4 (MIT)

The license files are in `js/dist/`.

## License

Ranger is released under the [MIT License](LICENSE). The bundled third-party libraries keep their own licenses (see above).

## Disclaimer

Ranger is provided for educational purposes and authorised security testing. You are responsible for following the law and the rules of any program you test. The authors accept no liability for misuse.
