# Device, Browser & IP Consistency Inspector

A lightweight, **Vercel Always-Free + GitHub** deployable (and locally runnable) anti-fraud & consistency diagnostic tool.

It combines multi-source IP reputation checks (similar to *residential-ip-checker* / *one-ip*) with self-hosted browser anti-spoofing, cross-context leak detection, and fingerprinting heuristics (inspired by *fpscanner* & *@profullstack/browser-fingerprint*), plus optional live **IPQualityScore (IPQS)** lookups.

## What It Checks

1. **Multi-Source IP Purity (`api/inspect.js`)**
   - Queries **ipquery.io**, **ipapi.is**, **ipwho.is**, **ipinfo.io**, and **freeipapi.com** in parallel, plus Vercel Edge geo headers (`x-vercel-ip-*`).
   - Detects Datacenter/VPS ASNs, VPN exits, proxies, Tor exits, abuser flags, country disagreement across IP databases, and transparent proxy HTTP headers (`Via`, multi-hop `X-Forwarded-For`).
   - Supports `?ip=x.x.x.x` (or typing any proxy IP into the top bar) to test IPs directly.
   - Optional **IPQS (`IPQS_API_KEY`)** integration for live `fraud_score`, `proxy`, `vpn`, `active_vpn`, `tor`, `recent_abuse`, and `bot_status`.
2. **3-Context Cross-Validation (`window` vs `iframe` vs `WebWorker`)**
   - Compares `navigator.platform`, `userAgent`, `webdriver`, CPU core count, RAM, and **OffscreenCanvas WebGL renderer** across main page, hidden `about:blank` iframe, and Blob WebWorker to catch incomplete anti-detect / extension hooks.
3. **Engine, Bot & Anti-Tamper Traps**
   - `eval.toString().length` (`33` for V8 vs `37` for Gecko/WebKit) vs claimed browser UA.
   - `Error.prepareStackTrace` probe for Chrome DevTools Protocol (`Runtime.enable`).
   - Playwright, Puppeteer, Selenium DOM properties, `navigator.webdriver` writability, `Object.defineProperty` instance/prototype leaks, and headless viewport dimensions.
4. **Canvas, Audio, WebGL/WebGPU, Fonts & WebRTC**
   - Two-pass Canvas draw + 1x1 transparent PNG pixel-read tampering probe.
   - `OfflineAudioContext` signal + signature OS fonts (`Segoe UI`, `SF Pro Text`, `Ubuntu`, `Roboto`, etc.) vs claimed OS.
   - STUN WebRTC candidate inspection for LAN or public exit IP leaks.
   - Computes a composite **Device Fingerprint ID** + confidence level so you can see whether your browser remains uniquely trackable across IP changes.

## Honesty Note

This tool evaluates real, observable network and browser consistency signals (plus live IPQS data if you provide your own `IPQS_API_KEY`). It **cannot** read SheerID's private ThreatMetrix (`6s33lpne`) history ledger or guarantee third-party pass/fail outcomes.

## Run Locally

```bash
npm test
npm start
```

Open `http://127.0.0.1:4326/` in any browser.

## Deploy Free on Vercel via GitHub

1. Push the `device-ip-inspector/` folder as a GitHub repository.
2. Import the repository in **Vercel** (Hobby / Always-Free tier) — zero build step needed (`vercel.json` routes `/api/*` and `/public/*` automatically).
3. *(Optional)* Add an Environment Variable `IPQS_API_KEY` in Vercel Project Settings if you want automatic IPQualityScore scoring for every visitor without typing the key in the UI.
