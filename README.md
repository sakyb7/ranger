<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.png">
    <img src="docs/logo-light.png" alt="Ranger logo" width="140">
  </picture>
</p>

<h1 align="center">Ranger</h1>

<p align="center"><b>Web security recon in your browser, for Chrome and Firefox.</b></p>

<p align="center">
  <a href="https://github.com/sakyb7/ranger/releases/latest"><img src="https://img.shields.io/github/v/release/sakyb7/ranger?label=release&amp;color=e6c13d" alt="Release"></a>
  <a href="https://github.com/sakyb7/ranger/releases"><img src="https://img.shields.io/github/downloads/sakyb7/ranger/total?color=blue" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/sakyb7/ranger?color=green" alt="License: MIT"></a>
  <a href="https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml"><img src="https://img.shields.io/badge/Chrome%20Web%20Store-available-4285F4?logo=googlechrome&amp;logoColor=white" alt="Chrome Web Store"></a>
  <a href="https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/"><img src="https://img.shields.io/amo/v/ranger-websecurity-extension?label=Firefox%20Add-ons&amp;logo=firefoxbrowser&amp;logoColor=white&amp;color=FF7139" alt="Firefox Add-ons"></a>
  <img src="https://img.shields.io/badge/Manifest-V3-orange" alt="Manifest V3">
  <img src="https://img.shields.io/badge/telemetry-none-brightgreen" alt="No tracking">
  <a href="https://github.com/sakyb7/ranger/stargazers"><img src="https://img.shields.io/github/stars/sakyb7/ranger?style=social" alt="Stars"></a>
</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml"><img src="https://img.shields.io/badge/Get%20it%20for-Chrome-4285F4?style=for-the-badge&amp;logo=googlechrome&amp;logoColor=white" alt="Get Ranger for Chrome"></a>
  <a href="https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/"><img src="https://img.shields.io/badge/Get%20it%20for-Firefox-FF7139?style=for-the-badge&amp;logo=firefoxbrowser&amp;logoColor=white" alt="Get Ranger for Firefox"></a>
</p>

**Ranger** is a browser extension for web security analysis and bug-bounty recon. It works in **Chrome** and **Firefox** (Manifest V3).

It collects the attack surface of the page you are on, including links, scripts, inputs, endpoints, secrets and DOM XSS sinks. It also puts the everyday testing switches in one popup: proxy, custom headers, User-Agent, cookies and scope.

> ⚠️ **For authorised testing only.** Use Ranger only on targets you own or have explicit permission to test (for example, in-scope bug-bounty programs).

<p align="center">
  <img src="docs/demo.gif" alt="Demo: Ranger computes a favicon hash, shows active control-panel features, lists page inputs and comments, scans the page's JavaScript for endpoints, secrets and DOM XSS sinks, and opens the proxy panel" width="440">
</p>

## Screenshots

| Popup & control panel | Proxy panel |
|---|---|
| <img src="docs/screenshots/popup.png" alt="Overview with favicon hash and hidden-file probe, control panel with active scope, headers and User-Agent" width="420"> | <img src="docs/screenshots/proxy.png" alt="Proxy settings with Burp preset" width="420"> |
| **Page analysis** | **Endpoints** |
| <img src="docs/screenshots/page-analysis.png" alt="Links, JS links, JavaScript, inputs and comments of the page" width="420"> | <img src="docs/screenshots/endpoints.png" alt="Endpoints found in inline and external JavaScript" width="420"> |
| **Secrets** | **DOM XSS sinks & postMessage** |
| <img src="docs/screenshots/secrets.png" alt="Leaked API keys ranked by severity" width="420"> | <img src="docs/screenshots/dom-sinks.png" alt="DOM sink findings explained in plain language" width="420"> |

<p align="center"><b>Tools page</b><br><img src="docs/screenshots/tools.png" alt="Encoder / decoder, JS deobfuscator and favicon hash tools" width="720"></p>

<sub>Demo and screenshots taken on a local demo page. The keys shown are fake examples.</sub>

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

Ranger is available on the **[Chrome Web Store](https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml)** and **[Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/)**. Both update automatically. Pick the method for your browser:

| Browser | Recommended method | Survives a browser restart? |
|---|---|---|
| **Chrome, Edge, Brave, Opera** | **[Chrome Web Store](#chrome-install-from-the-chrome-web-store-recommended)**, with automatic updates | ✅ Yes |
| Chrome (testing your own changes) | [Load unpacked](#chrome-load-unpacked) | ✅ Yes |
| **Firefox** | **[Firefox Add-ons](#firefox-install-from-firefox-add-ons-recommended)**, with automatic updates | ✅ Yes |
| Firefox (testing your own changes) | [Temporary add-on](#firefox-temporary-add-on) | ❌ No, load it again after a restart |

### Installing from source or a package file

You only need this for Load unpacked, the temporary add-on or the package files. Store users can skip to [their browser's section](#chrome-install-from-the-chrome-web-store-recommended).

Choose one:

- **Download ZIP:** on this repository's page click **Code → Download ZIP**, then extract it. You get a folder such as `ranger-main`.
- **Clone with git:**
  ```bash
  git clone https://github.com/sakyb7/ranger.git
  ```
- **Packaged files (v0.3.3):**
  - Chrome: [⬇ ranger-0.3.3.crx](https://github.com/sakyb7/ranger/releases/download/v0.3.3/ranger-0.3.3.crx)
  - Firefox: [⬇ ranger-0.3.3.xpi](https://github.com/sakyb7/ranger/releases/download/v0.3.3/ranger-0.3.3.xpi) (unsigned; most Firefox users should use [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/) instead)

  Older and newer versions are on the [Releases](../../releases) page.

Keep the folder somewhere permanent, such as your Documents folder. Chrome loads Ranger from that folder every time it starts, so deleting or moving it removes the extension.

---

### Chrome: Install from the Chrome Web Store (recommended)

Works in Chrome, Edge, Brave, Opera and other Chromium browsers, on Windows, macOS and Linux. Google installs updates automatically.

1. Open **[Ranger on the Chrome Web Store](https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml)**.
2. Click **Add to Chrome**, then **Add extension**.
   Edge: first click **Allow extensions from other stores** on the banner.
3. Click the 🧩 **puzzle-piece icon** in the toolbar, then the 📌 **pin** next to Ranger, so its icon stays visible.

If you have Ranger loaded unpacked or from the `.crx`, remove that copy in `chrome://extensions` first. The store copy has a different extension ID, so the two would run side by side.

### Chrome: Load unpacked

Use this to run Ranger from source, for example to test your own changes. This works in Chrome, Edge, Brave, Opera and other Chromium browsers, on Windows, macOS and Linux.

1. Open a new tab and go to `chrome://extensions`.
   Edge: `edge://extensions` · Brave: `brave://extensions` · Opera: `opera://extensions`
2. Turn on **Developer mode** with the switch in the top-right corner. In Edge it is in the left sidebar.
3. Click **Load unpacked**.
4. Select the Ranger folder, the one that **directly contains `manifest.json`**. In a downloaded ZIP this is `ranger-main`, not a folder above it.
5. Ranger appears in the list. Click the 🧩 **puzzle-piece icon** in the toolbar, then the 📌 **pin** next to Ranger, so its icon stays visible.
6. Open any website and click the Ranger icon.

> Chrome may show "Disable developer mode extensions" when it starts. Click ✕ to close it; Ranger keeps working.

### Chrome: Install the .crx file

Most people should use the **[Chrome Web Store](https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml)** instead. The `.crx` only works **on Linux**; on Windows and macOS, Chrome blocks `.crx` files from outside the Chrome Web Store.

1. Download **[ranger-0.3.3.crx](https://github.com/sakyb7/ranger/releases/download/v0.3.3/ranger-0.3.3.crx)**.
2. Go to `chrome://extensions` and turn on **Developer mode**.
3. **Drag the `.crx` file** from your file manager onto the extensions page.
4. Click **Add extension** in the confirmation box.

If you already have Ranger loaded unpacked, remove that copy first so the two don't clash.

---

### Firefox: Install from Firefox Add-ons (recommended)

Works in normal Firefox 121 or newer, on Windows, macOS and Linux. Mozilla has signed it, and Firefox installs updates automatically.

1. Open **[Ranger on Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/)**.
2. Click **Add to Firefox**, then **Add** in the permission prompt.
3. [Give Ranger access to websites](#firefox-allow-website-access) (required).

If you have a temporary or `.xpi` copy of Ranger installed, remove it first in `about:addons`.

### Firefox: Temporary add-on

Use this to run Ranger from source, for example to test your own changes. It works in every Firefox version from 121 onwards. Firefox removes temporary add-ons when it closes, so repeat these steps after each restart.

1. Go to `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Open the Ranger folder and select **`manifest.json`**.
4. [Give Ranger access to websites](#firefox-allow-website-access) (required).

### Firefox: Install the .xpi file

Most people should use **[Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/)** instead. The `.xpi` on the Releases page is not signed by Mozilla, so normal Firefox refuses it with "This add-on could not be verified". It installs permanently only in **Firefox Developer Edition, Nightly or ESR**:

1. Go to `about:config` and accept the warning.
2. Search for `xpinstall.signatures.required` and set it to **false** by double-clicking it.
3. Download **[ranger-0.3.3.xpi](https://github.com/sakyb7/ranger/releases/download/v0.3.3/ranger-0.3.3.xpi)**.
4. Go to `about:addons`, click the ⚙ gear icon and choose **Install Add-on From File…**.
5. Select `ranger-0.3.3.xpi` and click **Add**.
6. [Give Ranger access to websites](#firefox-allow-website-access) (required).

### Firefox: Allow website access

Firefox does not give extensions access to websites until you allow it. Without it, Ranger cannot analyse pages, edit cookies, apply header rules or scan JS files.

- Open `about:addons`, click **Ranger → Permissions**, and turn on **Access your data for all websites**,
- **or** click **Grant** on the yellow banner that Ranger's popup shows when access is missing.

To keep the icon visible, click the 🧩 extensions button in the toolbar, open the ⚙ menu next to Ranger and choose **Pin to Toolbar**.

---

### Updating Ranger

1. Download the new version. Replace the old folder's contents, or run `git pull` in it.
2. Reload the extension:
   - **Chrome (Web Store):** nothing to do. Chrome updates it automatically.
   - **Chrome (unpacked):** `chrome://extensions` → click ↻ on the Ranger card.
   - **Firefox (Add-ons):** nothing to do. Firefox updates it automatically. To update right away: `about:addons` → ⚙ → **Check for Updates**.
   - **Firefox (temporary):** `about:debugging` → **Reload** on the Ranger card.
   - **Firefox (.xpi):** install the new `.xpi` the same way as before.
3. If Ranger's popup shows *"Ranger's files were updated but the extension wasn't reloaded"*, click **Reload now**.

The popup's ☰ menu shows the installed version.

### Troubleshooting

| Problem | Fix |
|---|---|
| *Manifest file is missing or unreadable* | You selected the wrong folder. Pick the one that directly contains `manifest.json`. |
| Popup is empty or says it can't read the page | Browser pages such as `chrome://`, `about:` and the Web Store cannot be analysed. Open a normal `http`/`https` site. |
| Firefox: nothing is detected, cookies are empty | Allow website access (see [above](#firefox-allow-website-access)). |
| Firefox: *This add-on could not be verified* | You opened the unsigned `.xpi`. Install from [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/ranger-websecurity-extension/) instead. |
| Chrome: *This extension is not listed in the Chrome Web Store* | You installed the `.crx` on Windows or macOS. Install from the [Chrome Web Store](https://chromewebstore.google.com/detail/ranger/gpbbhoiopcannpghjobkkejgkjnadmml) instead. |
| Proxy is on but Burp sees nothing from `localhost` | Browsers bypass the proxy for `localhost`/`127.0.0.1`. Use your machine's network IP or a hostname. |

### Building the packages yourself

```bash
./build.sh
```

This creates `ranger-<version>.crx`, `ranger-<version>.xpi` and `ranger-<version>-chrome-webstore.zip` (for uploading to the Chrome Web Store) in the project folder. It needs Chrome or Chromium, `python3` and `zip`.

The Chrome package is signed with a private key at `../ranger-key.pem`, created on the first build. Keep that key and reuse it: it fixes the extension's ID, so updates replace the installed copy. **Never commit the key.** `.gitignore` already excludes `*.pem`, `*.crx` and `*.xpi`.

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
docs/                README logo, demo GIF and screenshots (not included in the packages)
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

## Contributing

Bug reports, false-positive reports, new detection rules and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a security issue in Ranger itself, see [SECURITY.md](SECURITY.md) and use [private vulnerability reporting](../../security/advisories/new) instead of a public issue.

## License

Ranger is released under the [MIT License](LICENSE). The bundled third-party libraries keep their own licenses (see above).

## Disclaimer

Ranger is provided for educational purposes and authorised security testing. You are responsible for following the law and the rules of any program you test. The authors accept no liability for misuse.
