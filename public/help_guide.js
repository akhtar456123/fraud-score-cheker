/**
 * Complete interactive Knowledge Base & How-To Guide for the Inspector HUD.
 * Every control, gauge, chart bar, IP provider, and telemetry row maps to:
 *  - title, what (what it checks), meaning (how to read values), improve (how to fix)
 */

export const APP_OVERVIEW = {
  what_we_check: [
    {
      badge: "1. IP Purity & Abuse History",
      desc: "Cross-checks your IP across 6 live keyless sources (ipquery.io, ipapi.is, ipwho.is, ipinfo.io, freeipapi.com, StopForumSpam) plus optional IPQualityScore (fraud_score, abuse_velocity, shared_connection) and Spur.us (residential proxy pools & tunnels).",
    },
    {
      badge: "2. Geo, Timezone & Locale Sync",
      desc: "Verifies whether your browser timezone, UTC offset, JS navigator.language/languages, and HTTP Accept-Language match the exit IP country and city.",
    },
    {
      badge: "3. 3-Context Anti-Spoof Check",
      desc: "Compares platform, webdriver, CPU cores, device RAM, and WebGL GPU across Main Window, Hidden Iframe, and Blob WebWorker to catch incomplete browser spoofing.",
    },
    {
      badge: "4. OS, JS Engine & Fonts",
      desc: "Tests eval.toString().length (V8=33 vs Gecko/WebKit=37), navigator prototype property descriptors, User-Agent/Client-Hints consistency, and installed OS signature fonts.",
    },
    {
      badge: "5. GPU, Canvas & Audio DSP",
      desc: "Checks WebGL/WebGPU renderer vs claimed OS (e.g. SwiftShader/VM/Apple mismatch), 2-pass Canvas randomization, 1x1 transparent pixel noise injection, OfflineAudioContext stability, and generates a trackable Device ID.",
    },
    {
      badge: "6. Bot Traps & WebRTC Leaks",
      desc: "Detects Chrome DevTools Protocol (Runtime.enable), Playwright/Selenium markers, navigator.webdriver writability, headless viewport dimensions, and WebRTC STUN LAN/Public IP leaks.",
    },
  ],
  how_to_use: [
    "Open the page in the exact browser/profile (Chrome, Brave, Firefox, GoLogin, Multilogin, or VPN session) you want to inspect. The full scan starts automatically.",
    "Check the Overall Trust ring, Network Purity bar, Device Integrity bar, and the 8-Vector Chart to spot weak areas immediately.",
    "Hover any setting, bar, provider, or table row and click its (i) button to read what that metric detects, what green/amber/red means, and exact steps to fix it.",
    "To pre-screen a proxy IP before using it, paste the IP into 'Target IP (blank = yours)' and click Re-Run Scan.",
    "For deeper shared-proxy, abuse_velocity, and residential proxy-pool scoring, optionally paste a free IPQS API key or Spur token in the top bar (or configure IPQS_API_KEY / SPUR_API_TOKEN in Vercel).",
    "Use Copy JSON or Download JSON to save audit snapshots for comparison across IP rotations or profile setups.",
  ],
  honest_limits:
    "This tool inspects real network, header, and browser telemetry exposed to websites (plus live IPQS/Spur APIs when keys are added). It cannot read private vendor databases like SheerID's internal ThreatMetrix (6s33lpne) device history ledger, nor can BrowserLeaks/IPLeak be queried programmatically without opening their direct links.",
};

export const HELP_CATALOG = {
  // Top Bar Controls
  "targetIp": {
    title: "Target IP Override (?ip=)",
    what: "Lets you audit any public IPv4 or IPv6 address through the backend 6-provider + IPQS/Spur pipeline without connecting your browser through it first.",
    meaning: "When filled, network reputation checks run against that IP, while timezone mismatch against your local browser is automatically skipped so your local clock doesn't penalize a remote test IP.",
    improve: "Test proxy/VPN exit IPs here before creating sessions. Aim for 'Clean Residential / ISP', 0 StopForumSpam reports, and zero country disagreement across providers.",
  },
  "ipqsKey": {
    title: "Optional IPQualityScore (IPQS) API Key",
    what: "Sends your key in the x-ipqs-key request header for this scan to query IPQS strictness=1 API.",
    meaning: "Unlocks fraud_score (0-100), abuse_velocity (high/medium/low), shared_connection, frequent_abuser, high_risk_attacks, active_vpn, and bot_status — which catch abused residential proxies.",
    improve: "Create a free IPQS account key or set IPQS_API_KEY in Vercel Environment Variables so it runs automatically. Prefer IPs with fraud_score < 25, abuse_velocity = none/low, and shared_connection = false.",
  },
  "spurToken": {
    title: "Optional Spur.us Context API Token",
    what: "Queries Spur.us (/v2/context/{ip}) when you supply a Spur token via UI or Vercel's SPUR_API_TOKEN env var.",
    meaning: "Reveals commercial VPN tunnels and peer-to-peer residential proxy pools (e.g., Mysterium, BrightData, Oxylabs) that ordinary ASN lookups misclassify as clean residential ISPs.",
    improve: "If Spur flags proxies or tunnels, switch away from shared P2P/residential exit pools to a genuine ISP/mobile connection or clean dedicated residential ISP line.",
  },
  "btnRun": {
    title: "Re-Run Full Scan",
    what: "Re-executes all server IP intelligence APIs and every client browser, 3-context, WebGL, Canvas, Audio, and WebRTC check from scratch.",
    meaning: "Useful after switching VPN nodes, toggling Brave Shields, changing browser timezone/locale, or adding an IPQS/Spur key.",
    improve: "Always click Re-Run Scan after changing proxy/extension settings rather than trusting an older cached tab.",
  },
  "btnCopy": {
    title: "Copy Telemetry JSON",
    what: "Copies the full structured diagnostic report (overall scores, findings, IP feeds, client telemetry, 3-context values) to your clipboard.",
    meaning: "Allows side-by-side comparison between two browser profiles or two IP addresses.",
    improve: "Compare the 'visitor_hash' field between sessions if you want to verify whether two profiles produce distinct device fingerprints.",
  },
  "btnDownload": {
    title: "Download JSON Report",
    what: "Exports the current audit report as an offline .json file named after the inspected IP.",
    meaning: "Preserves timestamped evidence of your network and device posture.",
    improve: "Save clean baseline reports to verify nothing drifted after browser updates or proxy switches.",
  },
  "themeToggle": {
    title: "Dark / Light Modern Theme Switch",
    what: "Toggles the interface between Midnight Cyber Dark and Clean Porcelain Light mode, saving your preference locally.",
    meaning: "Purely visual preference — does not alter or interfere with any browser fingerprint telemetry.",
    improve: "Use whichever contrast mode is easiest to inspect on your monitor.",
  },

  // Hero Gauges & Chips
  "Overall Trust Score": {
    title: "Overall Trust Score (0–100)",
    what: "Combined posture score starting at 100 minus network reputation penalties and device/browser consistency deductions.",
    meaning: "80-100 (Green): Consistent residential posture. 55-79 (Amber): Suspicious or partial mismatches. 0-54 (Red): High risk of anti-fraud block or automation flag.",
    improve: "Open any Critical (red) or Warning (amber) finding below and resolve both IP/timezone alignment and browser consistency issues.",
  },
  "Network Purity": {
    title: "Network Purity Score (0–100)",
    what: "Aggregates IP classification across ipquery.io, ipapi.is, ipwho.is, ipinfo.io, freeipapi.com, StopForumSpam, HTTP proxy headers, WebRTC IP leaks, and optional IPQS/Spur.",
    meaning: "High scores indicate a genuine ISP/residential/mobile IP with matching country metadata, no WebRTC leak, and zero abuse listings.",
    improve: "Avoid datacenter/cloud ASNs, public VPN nodes, Anycast DNS servers, and split-tunnel WebRTC leaks.",
  },
  "Device Integrity": {
    title: "Device & Browser Integrity Score (0–100)",
    what: "Measures whether OS, User-Agent, Client Hints, JS engine, installed fonts, WebGL/WebGPU GPU, Canvas, Audio, timezone, and Window/Iframe/Worker contexts agree.",
    meaning: "100/100 means your browser presents a coherent, non-automated, non-tampered hardware + software environment.",
    improve: "Use a standard browser on matching OS hardware without half-patched JS spoof extensions or open DevTools/Playwright sessions.",
  },
  "Device ID": {
    title: "Composite Device Fingerprint ID",
    what: "Deterministic SHA-256 hash built from stable hardware/software signals (Canvas, WebGL GPU & params, Audio sum, screen, timezone, languages, platform, CPU/RAM, fonts).",
    meaning: "If this hash stays identical across IP changes, anti-fraud scripts (like ThreatMetrix/Fingerprint) can correlate multiple accounts/attempts to the same machine. Confidence drops to 'low' if Canvas/Audio are randomized.",
    improve: "Remember: changing IP alone does NOT change this hardware/browser ID. Only isolated OS/browser profiles with coherent per-profile hardware parameters alter it cleanly.",
  },

  // 8 Vector Chart Categories
  "IP Reputation & ASN": {
    title: "Vector: IP Reputation & ASN",
    what: "Evaluates whether multiple IP databases classify the exit IP as Residential/Mobile ISP vs Datacenter, VPN, Proxy, Tor, Anycast, or Abuser.",
    meaning: "100% = clean ISP/residential signals across active feeds. Drops sharply on VPS/cloud providers, proxy flags, or StopForumSpam/IPQS/Spur hits.",
    improve: "Use an authentic home ISP, mobile carrier tether, or vetted clean ISP IP instead of VPS/datacenter or abused proxy pools.",
  },
  "Geo & Header Sync": {
    title: "Vector: Geo & Header Sync",
    what: "Checks if all GeoIP providers agree on the IP's country and whether HTTP proxy forwarding headers (Via, X-Proxy-ID, multi-hop XFF) are leaking.",
    meaning: "Country splits often reveal recently leased/re-announced proxy ranges; header leaks reveal non-transparent proxies.",
    improve: "Choose stable ISP ranges consistent across GeoIP feeds and ensure your proxy never injects Via or proxy headers.",
  },
  "Timezone & Locale": {
    title: "Vector: Timezone & Locale",
    what: "Compares browser Intl timezone + UTC offset against exit IP timezone, plus navigator.language vs navigator.languages[0] vs HTTP Accept-Language.",
    meaning: "A timezone/UTC offset mismatch (e.g. IP in New York while browser clock is Asia/Karachi) is one of the strongest proxy detection signals.",
    improve: "Match your system/profile timezone and primary language cleanly to the IP location, and avoid using generic 'UTC'.",
  },
  "3-Context Sync": {
    title: "Vector: 3-Context Sync (Window / Iframe / Worker)",
    what: "Tests whether Main Window, a hidden about:blank Iframe, and a Dedicated WebWorker report the exact same platform, webdriver flag, and WebGL renderer.",
    meaning: "Anti-detect extensions that only hook window.navigator leak the real OS or GPU inside iframes or WebWorkers.",
    improve: "Remove partial user-agent/platform spoofer extensions; run a real OS/engine matching your claimed identity.",
  },
  "OS, Engine & Hooks": {
    title: "Vector: OS, Engine & Navigator Hooks",
    what: "Checks eval.toString().length (33=V8, 37=Gecko/WebKit) against claimed UA, window.chrome presence, and Object.defineProperty tampering on navigator.",
    meaning: "Catches Firefox/Safari masquerading as Chrome, Chromium missing window.chrome, or JavaScript property monkey-patching.",
    improve: "Never mix User-Agent strings from a different browser engine (e.g. Safari UA inside Chrome), and avoid sloppy navigator JS overrides.",
  },
  "Signature Fonts": {
    title: "Vector: OS Signature Fonts",
    what: "Probes core OS-bundled fonts (Windows: Segoe UI/Consolas; macOS: SF Pro/Menlo; Linux: Ubuntu/DejaVu; Android: Roboto) against your claimed UA.",
    meaning: "Claiming Windows while only Linux/macOS fonts exist exposes container/VM spoofing immediately.",
    improve: "Keep User-Agent OS aligned with the actual operating system's installed font pack.",
  },
  "GPU, Canvas & Audio": {
    title: "Vector: GPU, Canvas & Audio Integrity",
    what: "Inspects WebGL/WebGPU GPU vendor/renderer for software renderers (SwiftShader/llvmpipe) or OS contradictions, runs 2-pass Canvas stability, and tests 1x1 transparent PNG pixel noise.",
    meaning: "Randomized or pixel-tampered canvas exposes privacy/anti-detect noise injection; SwiftShader exposes headless VMs.",
    improve: "Enable real hardware GPU acceleration cleanly and avoid aggressive per-draw canvas noise randomizers on sensitive flows.",
  },
  "Bot & WebRTC Isolation": {
    title: "Vector: Bot Traps & WebRTC Isolation",
    what: "Runs CDP (Error.prepareStackTrace), navigator.webdriver, Playwright/Selenium globals, headless screen size, and WebRTC STUN candidate IP probes.",
    meaning: "Catches automation frameworks AND WebRTC leaks revealing your real WAN IP behind a VPN/proxy.",
    improve: "Close DevTools/CDP automation tools when testing manually, and disable non-proxied UDP WebRTC IP leaks in browser/VPN settings.",
  },

  // Providers
  "ipquery.io": {
    title: "Provider: ipquery.io",
    what: "Keyless IP intelligence feed providing ASN/ISP, GeoIP, and boolean risk flags (is_datacenter, is_vpn, is_proxy, is_tor, is_mobile, risk_score).",
    meaning: "DC/VPN/PROXY/TOR pills indicate commercial hosting or anonymizer classification.",
    improve: "Aim for clean ISP/Mobile classification with zero risk tags.",
  },
  "ipapi.is": {
    title: "Provider: ipapi.is",
    what: "Cross-validates ASN, company/ISP name, and reverse DNS hostname (rDNS). When company objects are returned, classifies company.type (isp vs hosting).",
    meaning: "rDNS patterns like *.res.* or *.fios.* support residential origin; hosting names indicate VPS/cloud nodes.",
    improve: "Verify both ASN organization and rDNS hostname look like a genuine consumer/mobile carrier.",
  },
  "ipwho.is": {
    title: "Provider: ipwho.is",
    what: "Cross-checks IP geolocation, timezone ID, UTC offset, and connection ISP/ASN.",
    meaning: "Used to verify IP timezone against your browser's Intl.DateTimeFormat timezone and catch GeoIP discrepancies.",
    improve: "Ensure browser system timezone matches the timezone reported here.",
  },
  "ipinfo.io": {
    title: "Provider: ipinfo.io",
    what: "Checks ASN org ownership, country/city, hostname, and whether the IP is routed via Anycast.",
    meaning: "An ANYCAST badge indicates shared infrastructure (CDNs, DNS resolvers like 8.8.8.8), not a residential endpoint.",
    improve: "Avoid Anycast or cloud-owned ASN prefixes.",
  },
  "freeipapi.com": {
    title: "Provider: freeipapi.com",
    what: "Independent cross-verification feed for country, ASN organization, and isProxy heuristic.",
    meaning: "Provides a second opinion on country consensus and known open-proxy flags.",
    improve: "Check that country code agrees with the other GeoIP sources.",
  },
  "stopforumspam.org": {
    title: "Provider: StopForumSpam Abuse Ledger",
    what: "Queries public historical abuse/spam IP reports (appears, frequency, confidence %, lastseen, torexit).",
    meaning: "High frequency + recent lastseen means other people recently abused this exact IP or proxy node.",
    improve: "Rotate to a fresh residential/ISP IP with 0 historical abuse reports.",
  },

  // KV Metric Rows
  "Inspected IP": {
    title: "Inspected Exit IP",
    what: "The public IPv4/IPv6 address seen by the server (or your manually entered Target IP).",
    meaning: "Confirms which IP external sites actually observe for HTTP requests.",
    improve: "Verify this matches your intended residential or clean VPN/proxy IP.",
  },
  "IP Classification": {
    title: "Overall IP Classification",
    what: "Synthesized verdict combining multi-provider flags, hosting/residential ISP keywords, abuse reports, and proxy headers.",
    meaning: "'Clean Residential / ISP' or 'Clean Mobile' is ideal; 'Suspicious' or 'High Risk' signals datacenter/proxy detection.",
    improve: "Switch network/proxy if classified as Datacenter / VPN / Proxy.",
  },
  "Location / Country": {
    title: "IP Country, City & Region",
    what: "Consensus geographic location derived across the IP intelligence APIs and Vercel edge headers.",
    meaning: "External verification forms expect your stated country/address and browser timezone to make sense with this location.",
    improve: "Ensure your browser timezone, locale, and profile country align with this region.",
  },
  "ASN / ISP": {
    title: "Autonomous System Number (ASN) & ISP",
    what: "Identifies the network operator owning the IP block (e.g., Comcast, Charter, PTCL vs AWS, DigitalOcean, Hetzner).",
    meaning: "Consumer telecom/broadband/cellular ASNs carry far higher trust than cloud/VPS ASNs.",
    improve: "Avoid ASNs belonging to hosting, colocation, or known VPN infrastructure.",
  },
  "rDNS Hostname": {
    title: "Reverse DNS (PTR) Hostname",
    what: "The domain name mapped back to the IP address via reverse DNS.",
    meaning: "Residential IPs often look like 'pool-...res.isp.com'; cloud/VPS IPs often look like 'ec2-...compute.amazonaws.com' or 'vultr.com'.",
    improve: "Prefer IPs with consumer broadband/mobile PTR records or neutral ISP hostnames.",
  },
  "Datacenter / VPN / Proxy": {
    title: "Combined Network Risk Flags",
    what: "Merged boolean flags (DC, VPN, Proxy, Tor, Mobile) from ipquery.io, ipapi.is, and freeipapi.com.",
    meaning: "Any 'true' on DC/VPN/Proxy/Tor lowers your Network Purity score immediately.",
    improve: "Pick an exit IP where DC=false, VPN=false, Proxy=false, and Tor=false.",
  },
  "StopForumSpam Ledger": {
    title: "StopForumSpam Abuse Frequency",
    what: "Shows whether this IP was previously reported for automated abuse or spam and when it was last seen.",
    meaning: "Even clean residential IPs on shared P2P proxies accumulate high abuse frequency here.",
    improve: "Avoid IPs showing recent or repeated abuse frequency.",
  },
  "IPQS Fraud / Velocity": {
    title: "IPQS Fraud Score, Abuse Velocity & Shared Status",
    what: "Live IPQualityScore metrics when IPQS_API_KEY is configured: fraud_score, abuse_velocity, shared_connection, vpn.",
    meaning: "abuse_velocity='high' and shared_connection=true reveal rotated/shared residential proxy IPs even when ASN looks residential.",
    improve: "Target fraud_score < 25, abuse_velocity = none/low, shared_connection = false.",
  },
  "Spur.us Context API": {
    title: "Spur.us Tunnel & Proxy Pool Detection",
    what: "Live Spur.us response when SPUR_API_TOKEN is configured, listing anonymous proxy SDKs/VPN tunnels.",
    meaning: "Non-empty proxies/tunnels mean the IP is a known commercial VPN or P2P proxy exit.",
    improve: "Replace flagged exit nodes with dedicated residential or cellular lines.",
  },
  "Spur Monocle SDK": {
    title: "Spur Monocle Client Assessment (Free Tier)",
    what: "Loads Spur Monocle's mcl.js SDK using SPUR_MONOCLE_SITE_TOKEN and decrypts the session bundle via SPUR_MONOCLE_SECRET_KEY when configured.",
    meaning: "Detects vpn, proxied, anon, datacenter (dch), rdp, and exact proxy service names cleanly without requiring a paid Context API token.",
    improve: "Add SPUR_MONOCLE_SITE_TOKEN (from your Spur Monocle JavaScript snippet) and optional SPUR_MONOCLE_SECRET_KEY (from Monocle Settings -> API Keys) in Vercel Environment Variables.",
  },
  "IP Timezone": {
    title: "Exit IP Timezone",
    what: "IANA timezone string geolocated to the IP address (e.g., America/New_York).",
    meaning: "Websites compare this against your browser's JavaScript timezone.",
    improve: "Set your OS or browser profile timezone to match this exact zone.",
  },
  "Browser Timezone": {
    title: "Browser Intl Timezone",
    what: "Reads Intl.DateTimeFormat().resolvedOptions().timeZone inside your browser.",
    meaning: "Must match IP Timezone and avoid generic 'UTC' on normal desktop/mobile devices.",
    improve: "Adjust OS clock timezone or anti-detect profile timezone to match your IP.",
  },
  "Browser UTC Offset": {
    title: "Browser UTC Offset",
    what: "Computes your current UTC offset in hours from Date.getTimezoneOffset().",
    meaning: "Even if city names differ (e.g. Detroit vs New York), matching UTC offset keeps risk low; different offsets trigger a critical mismatch.",
    improve: "Align system clock + DST setting to the IP region's UTC offset.",
  },
  "navigator.language": {
    title: "Primary JS Language",
    what: "Reads navigator.language and checks if it matches navigator.languages[0].",
    meaning: "Spoofing navigator.language without updating navigator.languages leaves an obvious contradiction.",
    improve: "Keep navigator.language, navigator.languages[0], and HTTP Accept-Language consistent.",
  },
  "navigator.languages": {
    title: "Preferred Languages List",
    what: "Lists navigator.languages exposed to scripts.",
    meaning: "Empty arrays look headless; mismatched regional codes against IP country can raise risk.",
    improve: "Ensure a realistic language list matching the target locale (e.g., en-US, en).",
  },
  "HTTP Accept-Language": {
    title: "Server-Seen Accept-Language Header",
    what: "The Accept-Language HTTP header sent by your browser to /api/inspect.",
    meaning: "Must align with JS navigator.language so header-level and script-level checks agree.",
    improve: "Use browser language settings rather than JS-only spoofing extensions.",
  },
  "navigator.platform": {
    title: "Navigator Platform String",
    what: "Reads navigator.platform (e.g., Win32, MacIntel, Linux x86_64).",
    meaning: "Must agree with User-Agent OS, Client Hints platform, Iframe platform, and WebWorker platform.",
    improve: "Avoid overriding navigator.platform independently from the underlying OS.",
  },
  "Client Hints Platform": {
    title: "Sec-CH-UA-Platform / High-Entropy Hints",
    what: "Reads navigator.userAgentData.getHighEntropyValues and HTTP Sec-CH-UA-Platform.",
    meaning: "Chromium sends Client Hints separately from User-Agent; old spoofers forget to update Client Hints.",
    improve: "Ensure User-Agent and Sec-CH-UA-Platform claim the same OS.",
  },
  "eval.toString().length": {
    title: "JS Engine Signature (ETSL)",
    what: "Measures eval.toString().length — Chromium/V8 always returns 33; Firefox (SpiderMonkey) and Safari (WebKit) return 37.",
    meaning: "Cannot be faked cleanly by User-Agent switchers; instantly catches Firefox claiming Chrome UA or Chrome claiming Safari UA.",
    improve: "Never spoof a different browser engine's User-Agent string.",
  },
  "User-Agent": {
    title: "Browser User-Agent String",
    what: "Inspects navigator.userAgent for bot tokens (HeadlessChrome, Playwright, Puppeteer) and OS alignment.",
    meaning: "Bot tokens or OS/engine contradictions immediately reduce Device Integrity.",
    improve: "Run a normal, unmodified browser version on its native OS.",
  },
  "WebGL Vendor / Renderer": {
    title: "WebGL Graphics GPU",
    what: "Queries WEBGL_debug_renderer_info UNMASKED_VENDOR_WEBGL & UNMASKED_RENDERER_WEBGL.",
    meaning: "SwiftShader/llvmpipe indicates headless/VM software rendering; Apple GPU on Windows UA or Direct3D on macOS UA is impossible hardware.",
    improve: "Enable hardware GPU acceleration and match GPU vendor to the real OS.",
  },
  "WebGPU Adapter": {
    title: "WebGPU Adapter Info",
    what: "Queries navigator.gpu.requestAdapter() vendor and architecture.",
    meaning: "Cross-checks WebGL GPU spoofing — many spoofers patch WebGL strings while forgetting WebGPU.",
    improve: "Ensure WebGL and WebGPU report consistent hardware.",
  },
  "Canvas 2-Pass / 1x1 Pixel": {
    title: "Canvas Stability & Anti-Tamper Probe",
    what: "Draws a rich graphic twice (detecting per-draw randomization) AND reads back a 1x1 transparent PNG (detecting constant pixel-noise injection).",
    meaning: "Brave/extensions inject subtle canvas noise. While this breaks tracking hashes, some strict anti-fraud engines flag synthetic tampering.",
    improve: "Standard Chrome/Edge/Firefox give clean deterministic renders.",
  },
  "AudioContext Sum": {
    title: "OfflineAudioContext DSP Fingerprint",
    what: "Synthesizes a 5000-sample triangle wave through a DynamicsCompressor and sums samples 4500-4999 (plus plots the 24-bar peak spectrum).",
    meaning: "Audio DSP varies subtly across OS audio stacks and hardware.",
    improve: "Normal browsers produce clean, fast deterministic values.",
  },
  "WebRTC IPs": {
    title: "WebRTC STUN IP Leak Check",
    what: "Opens an RTCPeerConnection against stun.l.google.com:19302 and captures ICE IP candidates.",
    meaning: "If WebRTC reveals a public IP different from your HTTP exit IP, UDP STUN is bypassing your VPN/proxy! Local LAN IPs (192.168.x/10.x) are minor warnings.",
    improve: "Set WebRTC policy to 'Disable non-proxied UDP' or enable mDNS host masking.",
  },
  "CDP / Playwright / Webdriver": {
    title: "Automation & DevTools Debugger Traps",
    what: "Checks navigator.webdriver, Error.prepareStackTrace during console.debug (detects CDP Runtime.enable), and Playwright/Selenium globals.",
    meaning: "Note: simply having Chrome/Edge DevTools (F12) open can trigger the CDP Runtime.enable indicator! Automation drivers trigger webdriver/Playwright.",
    improve: "Close DevTools (F12) and test in a normal non-automated browser window.",
  },
  "Navigator Tampering": {
    title: "Navigator Prototype Integrity Check",
    what: "Checks whether properties like platform, language, webdriver, or hardwareConcurrency were overridden directly on navigator or turned from getters into plain values.",
    meaning: "Catches user-scripts and privacy extensions using Object.defineProperty hooks.",
    improve: "Disable JavaScript property-spoofing extensions.",
  },
  "Speech Voices / Net": {
    title: "SpeechSynthesis Voices & Network Hint",
    what: "Counts installed OS TTS voices via speechSynthesis.getVoices() and inspects navigator.connection RTT/downlink.",
    meaning: "Headless Linux containers often have 0 voices, whereas desktop Windows/macOS have native OS voices.",
    improve: "Normal desktop/mobile browsers populate native OS voice lists automatically.",
  },

  // Panel 6 Rows
  "ctx:Platform": {
    title: "3-Context Check: Platform",
    what: "Compares navigator.platform across Main Window, Hidden Iframe, and WebWorker.",
    meaning: "LEAK means a script/extension modified the main window without patching iframes or workers.",
    improve: "Remove page-level JS platform spoofers.",
  },
  "ctx:Webdriver": {
    title: "3-Context Check: Webdriver",
    what: "Compares navigator.webdriver across Main Window, Hidden Iframe, and WebWorker.",
    meaning: "Stealth scripts often delete navigator.webdriver on top window while leaving it true in iframes/workers.",
    improve: "Test outside automated/stealth-patched Chromium instances.",
  },
  "ctx:CPU Cores": {
    title: "3-Context Check: CPU Cores",
    what: "Compares navigator.hardwareConcurrency across Window, Iframe, and WebWorker.",
    meaning: "Mismatch proves artificial JS spoofing on main window.",
    improve: "Keep hardwareConcurrency consistent across all contexts.",
  },
  "ctx:Device Memory": {
    title: "3-Context Check: Device Memory",
    what: "Compares navigator.deviceMemory across Window, Iframe, and WebWorker.",
    meaning: "Mismatch proves inconsistent JS spoofing.",
    improve: "Keep deviceMemory uniform across contexts.",
  },
  "ctx:WebGL Renderer": {
    title: "3-Context Check: WebGL Renderer",
    what: "Compares Main Canvas WebGL renderer against OffscreenCanvas WebGL renderer inside a WebWorker.",
    meaning: "Catches WebGL spoofers that only wrap HTMLCanvasElement in the DOM and leak the real GPU inside Workers.",
    improve: "Use matching real GPU drivers without DOM-only WebGL hooks.",
  },
};

export function getHelpTopic(key) {
  if (HELP_CATALOG[key]) return HELP_CATALOG[key];
  return {
    title: String(key || "Telemetry Metric"),
    what: `Inspects the '${key}' signal from your network or browser environment.`,
    meaning: "Green/Match means this signal looks consistent and low-risk; Amber/Red indicates an inconsistency or proxy/automation marker.",
    improve: "Review the Detected Mismatches panel for exact penalty details and align your proxy, timezone, or browser configuration.",
  };
}
