/**
 * Deterministic consistency, anti-spoofing, and multi-source IP risk analyzer + UI renderer.
 */
import { SIGNATURE_FONTS, collectAllClientSignals } from "./scanner.js";
import { APP_OVERVIEW, getHelpTopic } from "./help_guide.js";

function getClaimedOS(ua = "", platform = "", chPlatform = "") {
  const s = `${ua} ${platform} ${chPlatform}`.toLowerCase();
  if (s.includes("iphone") || s.includes("ipad") || s.includes("ipod") || s.includes("ios")) return "ios";
  if (s.includes("android")) return "android";
  if (s.includes("macintosh") || s.includes("macintel") || s.includes("macos") || s.includes("mac os")) return "macos";
  if (s.includes("windows") || s.includes("win32") || s.includes("win64")) return "windows";
  if (s.includes("linux") || s.includes("x11")) return "linux";
  return "unknown";
}

function getClaimedEngine(os, ua = "") {
  if (os === "ios") return "webkit";
  if (/(Chrome|Chromium|CriOS|Edg|OPR)\//.test(ua)) return "v8";
  if (/(Firefox|FxiOS)\//.test(ua)) return "gecko";
  if (/Version\/[\d.]+.*Safari\//.test(ua)) return "webkit";
  return "unknown";
}

function getTimezoneOffsetMinutes(timeZone, date = new Date()) {
  try {
    const fmt = new Intl.DateTimeFormat("en-US", { timeZone, timeZoneName: "shortOffset" });
    const part = fmt.formatToParts(date).find((p) => p.type === "timeZoneName")?.value || "";
    const m = part.match(/GMT([+-])(\d{1,2})(?::(\d{2}))?/i);
    if (!m) return part === "GMT" || part === "UTC" ? 0 : null;
    const sign = m[1] === "-" ? -1 : 1;
    return sign * (Number(m[2]) * 60 + Number(m[3] || 0));
  } catch {
    return null;
  }
}

function isBenignIOSSplit(a, b) {
  const isIOS = (p) => /^(iPhone|iPad|iPod)/i.test(String(p || ""));
  const isMacCompat = (p) => p === "MacIntel" || p === "MacPPC";
  return isIOS(a) !== isIOS(b) && (isMacCompat(a) || isMacCompat(b));
}

export function evaluateConsistency(server = {}, client = {}) {
  const findings = [];
  let netDeductions = 0;
  let devDeductions = 0;

  const addNet = (severity, category, message, detail, penalty = 0) => {
    findings.push({ severity, scope: "network", category, message, detail, penalty });
    netDeductions += penalty;
  };
  const addDev = (severity, category, message, detail, penalty = 0) => {
    findings.push({ severity, scope: "device", category, message, detail, penalty });
    devDeductions += penalty;
  };

  const geo = server.geo || {};
  const ipqs = server.ipqs || {};
  const spur = server.spur || {};
  const sfs = server.stopforumspam || {};
  const hdrs = server.http_headers || {};
  const providers = Array.isArray(server.providers) ? server.providers : [];
  const pIpquery = providers.find((p) => p.source === "ipquery.io" && p.ok);
  const pIpapi = providers.find((p) => p.source === "ipapi.is" && p.ok);
  const pFreeip = providers.find((p) => p.source === "freeipapi.com" && p.ok);
  const pIpinfo = providers.find((p) => p.source === "ipinfo.io" && p.ok);

  // --- 1. NETWORK & IP REPUTATION ---
  if (ipqs.configured && !ipqs.error && typeof ipqs.fraud_score === "number") {
    if (ipqs.fraud_score >= 75) {
      addNet("bad", "IPQS Reputation", `High IPQS fraud score (${ipqs.fraud_score}/100)`, `velocity=${ipqs.abuse_velocity || "n/a"}, shared=${Boolean(ipqs.shared_connection)}, proxy=${ipqs.proxy}, vpn=${ipqs.vpn}`, 35);
    } else if (ipqs.fraud_score >= 35) {
      addNet("warn", "IPQS Reputation", `Moderate IPQS fraud score (${ipqs.fraud_score}/100)`, `velocity=${ipqs.abuse_velocity || "n/a"}, shared=${Boolean(ipqs.shared_connection)}, proxy=${ipqs.proxy}`, 15);
    } else {
      addNet("ok", "IPQS Reputation", `Clean IPQS fraud score (${ipqs.fraud_score}/100)`, `type=${ipqs.connection_type || "n/a"}, velocity=${ipqs.abuse_velocity || "none"}, shared=${Boolean(ipqs.shared_connection)}`, 0);
    }
    if (ipqs.proxy || ipqs.vpn || ipqs.active_vpn || ipqs.tor) {
      addNet("bad", "IPQS Proxy/VPN", "IPQS flagged IP as Proxy / VPN / Tor exit", `proxy=${ipqs.proxy}, vpn=${ipqs.vpn}, active_vpn=${ipqs.active_vpn}, tor=${ipqs.tor}`, 25);
    }
    if (ipqs.recent_abuse || ipqs.bot_status || ipqs.frequent_abuser || ipqs.high_risk_attacks) {
      addNet("bad", "IPQS Abuse History", "IPQS reported prior abuse, frequent abuser, or bot activity", `recent=${ipqs.recent_abuse}, frequent=${ipqs.frequent_abuser}, high_risk=${ipqs.high_risk_attacks}, bot=${ipqs.bot_status}`, 25);
    }
    if (ipqs.abuse_velocity === "high") {
      addNet("bad", "IPQS High Abuse Velocity", "IPQS detected high-velocity rotating abuse on this IP", `abuse_velocity=${ipqs.abuse_velocity}`, 20);
    } else if (ipqs.abuse_velocity === "medium") {
      addNet("warn", "IPQS Medium Abuse Velocity", "IPQS detected medium-velocity abuse activity", `abuse_velocity=${ipqs.abuse_velocity}`, 10);
    }
    if (ipqs.shared_connection) {
      addNet("warn", "IPQS Shared Connection", "IPQS flagged shared_connection=true (common on shared proxies / CGNAT)", `dynamic=${Boolean(ipqs.dynamic_connection)}, shared=${ipqs.shared_connection}`, 10);
    }
  } else {
    addNet("warn", "IPQS Key Optional", "No IPQS_API_KEY configured — using free multi-provider intelligence (ipquery.io, ipapi.is, ipwho.is, ipinfo.io, freeipapi.com, StopForumSpam)", ipqs.error || "Enter an IPQS key in the top bar or set IPQS_API_KEY in Vercel for live shared_connection & abuse_velocity checks", 0);
  }

  if (spur.configured && !spur.error) {
    const tList = [...(spur.proxies || []), ...(spur.tunnels || [])];
    if (tList.length > 0 || (spur.risks || []).length > 0) {
      addNet("bad", "Spur.us Anonymization", `Spur.us detected proxy/VPN infrastructure: ${tList.join(", ") || spur.risks.join(", ")}`, `risks=${(spur.risks || []).join(",")}, client_count=${spur.client_count ?? "n/a"}`, 35);
    } else {
      addNet("ok", "Spur.us Clean", "Spur.us Context API found no known proxy/tunnel pools on this IP", `behaviors=${(spur.behaviors || []).join(",") || "none"}`, 0);
    }
  }

  const mDec = server.monocle?.decrypted;
  if (mDec) {
    const mFlags = [
      mDec.vpn ? "vpn" : "",
      mDec.proxied ? "proxied" : "",
      mDec.anon ? "anon" : "",
      mDec.dch ? "datacenter" : "",
      mDec.rdp ? "rdp" : "",
    ].filter(Boolean);
    if (mFlags.length > 0) {
      addNet("bad", "Spur Monocle Detection", `Spur Monocle flagged: ${mFlags.join(", ")}${mDec.service ? ` (${mDec.service})` : ""}`, `ip=${mDec.ip}, cc=${mDec.cc}, ai_agentic=${mDec.ai_agentic}`, 35);
    } else {
      addNet("ok", "Spur Monocle Clean", "Spur Monocle verified clean non-anonymized session", `ip=${mDec.ip}, cc=${mDec.cc}, complete=${mDec.complete}`, 0);
    }
  }

  if (sfs.ok && sfs.appears) {
    const pts = sfs.frequency >= 10 || sfs.confidence >= 60 ? 25 : 15;
    addNet("bad", "StopForumSpam Abuse History", `IP appears in StopForumSpam abuse ledger (frequency=${sfs.frequency}, confidence=${sfs.confidence}%)`, `lastseen=${sfs.lastseen || "n/a"}, torexit=${Boolean(sfs.torexit)}`, pts);
  } else if (sfs.ok) {
    addNet("ok", "StopForumSpam Clean", "0 historical spam/abuse reports on StopForumSpam", "No prior shared abuse listing found", 0);
  }

  if (pIpquery) {
    const qFlags = [];
    if (pIpquery.is_datacenter) qFlags.push("datacenter");
    if (pIpquery.is_vpn) qFlags.push("vpn");
    if (pIpquery.is_proxy) qFlags.push("proxy");
    if (pIpquery.is_tor) qFlags.push("tor");
    if (qFlags.length > 0) {
      addNet("bad", "ipquery.io Risk Flags", `ipquery.io flagged this IP: ${qFlags.join(", ")}`, `${pIpquery.asn} ${pIpquery.isp} · risk_score=${pIpquery.risk_score ?? 0}`, 35);
    } else {
      addNet("ok", "ipquery.io Clean", `ipquery.io reports clean ${pIpquery.is_mobile ? "Mobile" : "Residential/ISP"} IP`, `${pIpquery.asn} ${pIpquery.isp} · risk_score=${pIpquery.risk_score ?? 0}`, 0);
    }
  }

  if (pIpapi) {
    const flags = [];
    if (pIpapi.is_datacenter) flags.push("datacenter");
    if (pIpapi.is_vpn) flags.push("vpn");
    if (pIpapi.is_proxy) flags.push("proxy");
    if (pIpapi.is_tor) flags.push("tor");
    if (pIpapi.is_abuser) flags.push("abuser");
    if (flags.length > 0) {
      addNet("bad", "ipapi.is Risk Flags", `ipapi.is flagged this IP: ${flags.join(", ")}`, `company=${pIpapi.isp} (${pIpapi.company_type || "unknown"}) | ${pIpapi.datacenter_name || pIpapi.asn}`, 35);
    } else if (pIpapi.company_type === "isp") {
      addNet("ok", "Residential ISP Verified", `ipapi.is classifies this ASN/Org as ISP (${pIpapi.isp})`, `${pIpapi.asn} · mobile=${pIpapi.is_mobile}`, 0);
    } else if (pIpapi.company_type === "hosting") {
      addNet("bad", "Hosting Company Type", `ipapi.is company.type is 'hosting' (${pIpapi.isp})`, pIpapi.asn, 25);
    }
  }

  if (pIpinfo?.anycast) {
    addNet("warn", "Anycast Infrastructure IP", "ipinfo.io reports this IP uses Anycast routing", `${pIpinfo.asn} ${pIpinfo.isp}`, 15);
  }

  if (pFreeip?.is_proxy) {
    addNet("bad", "freeipapi.com Proxy Flag", "freeipapi.com flagged isProxy = true", pFreeip.isp || "", 20);
  }

  if ((server.hosting_keyword_hits || []).length > 0) {
    const cleanNonDcIsp = pIpapi?.company_type === "isp" && !pIpapi?.is_datacenter && !pIpquery?.is_datacenter;
    const weight = cleanNonDcIsp ? 10 : 25;
    addNet(weight >= 20 ? "bad" : "warn", "Datacenter / Hosting ASN", `ISP/Org matches hosting keywords: ${server.hosting_keyword_hits.slice(0, 5).join(", ")}`, `${geo.asn || ""} ${geo.isp || ""} ${geo.org || ""}`.trim(), weight);
  } else if (geo.isp && !pIpapi && !pIpquery) {
    addNet("ok", "ASN / ISP Classification", "ISP name does not match common cloud/VPS providers", `${geo.asn || ""} ${geo.isp}`.trim(), 0);
  }

  if (server.network_risk?.country_disagreement) {
    addNet("warn", "Multi-Source Geo Split", `IP databases disagree on country (${server.network_risk.country_consensus.join(" vs ")})`, "Recently re-announced/rented proxy ranges often split across GeoIP feeds", 10);
  }

  if ((server.header_leaks || []).length > 0) {
    addNet("bad", "Proxy HTTP Header Leak", `HTTP proxy headers detected: ${server.header_leaks.join(", ")}`, "Proxy is forwarding Via / X-Proxy-ID / multi-hop headers", 20);
  }

  // --- 2. TIMEZONE & LOCALE ---
  const ipTz = geo.timezone || ipqs.timezone || "";
  const brTz = client.timezone || "";
  if (brTz === "UTC") {
    addDev("warn", "UTC Timezone", "Browser timezone is generic 'UTC'", "Server/headless containers default to UTC; real residential devices rarely use UTC", 10);
  }
  if (!server.manual_ip_target && ipTz && brTz) {
    const ipOff = getTimezoneOffsetMinutes(ipTz);
    const brOff = -client.timezone_offset_min;
    if (ipTz === brTz) {
      addDev("ok", "Timezone Match", `Browser timezone matches exit IP timezone (${brTz})`, `UTC offset ${brOff >= 0 ? "+" : ""}${brOff / 60}h`, 0);
    } else if (ipOff !== null && ipOff === brOff) {
      addDev("warn", "Timezone Zone Differs (Same Offset)", `Browser=${brTz} vs IP=${ipTz} (both UTC${brOff >= 0 ? "+" : ""}${brOff / 60})`, "Zone ID differs slightly from IP geolocation zone", 5);
    } else {
      addDev("bad", "Timezone / Geo Mismatch", `Browser timezone (${brTz}) mismatches exit IP timezone (${ipTz})`, `Browser UTC offset=${brOff}m vs IP UTC offset=${ipOff}m`, 25);
    }
  }

  const navLang = (client.language || "").toLowerCase();
  const navLang0 = Array.isArray(client.languages) && client.languages.length > 0 ? String(client.languages[0]).toLowerCase() : "";
  if (navLang && navLang0 && navLang !== navLang0) {
    addDev("warn", "Languages Array Mismatch", `navigator.language (${client.language}) !== navigator.languages[0] (${client.languages[0]})`, "Typical incomplete language spoofing", 10);
  }
  if (!client.languages || client.languages.length === 0) {
    addDev("bad", "Empty navigator.languages", "navigator.languages is empty", "Bot / headless anomaly", 15);
  }
  const hdrLang = (hdrs.accept_language || "").split(",")[0].trim().toLowerCase();
  if (navLang && hdrLang && !hdrLang.startsWith(navLang.split("-")[0])) {
    addDev("warn", "Accept-Language Header Mismatch", `JS navigator.language (${navLang}) differs from HTTP Accept-Language (${hdrLang})`, "Header vs JS locale mismatch", 10);
  }

  // --- 3. OS / ENGINE / 3-CONTEXT CROSS-VALIDATION (fpscanner) ---
  const ua = client.user_agent || "";
  const uaOS = getClaimedOS(ua, "", "");
  const platOS = getClaimedOS("", client.platform, client.ua_data?.platform || hdrs.sec_ch_ua_platform || "");
  if (uaOS !== "unknown" && platOS !== "unknown" && uaOS !== platOS && !(uaOS === "macos" && platOS === "ios")) {
    addDev("bad", "UA vs Platform Mismatch", `User-Agent claims '${uaOS}' while navigator.platform/ClientHints report '${platOS}'`, `UA=${ua} | platform=${client.platform}`, 25);
  }

  const auto = client.automation || {};
  const engine = getClaimedEngine(uaOS, ua);
  const isDesktop = uaOS === "windows" || uaOS === "macos";
  if (typeof auto.etsl === "number") {
    if (engine === "v8" && isDesktop && auto.etsl !== 33) {
      addDev("bad", "JS Engine Spoof (ETSL)", `Chromium/V8 desktop UA expected eval.toString().length=33, got ${auto.etsl}`, "Browser claims Chromium but is running Firefox/WebKit engine!", 30);
    } else if ((engine === "gecko" || engine === "webkit") && auto.etsl !== 37) {
      addDev("bad", "JS Engine Spoof (ETSL)", `${engine} UA expected eval.toString().length=37, got ${auto.etsl}`, "Browser claims Firefox/Safari but is running V8/Chromium engine!", 30);
    }
  }

  if (engine === "v8" && uaOS !== "android" && auto.has_chrome_object === false) {
    addDev("warn", "Missing window.chrome", "Desktop Chromium User-Agent but window.chrome is absent", "Common headless or spoofed UA trait", 15);
  }

  // Iframe & WebWorker Context Mismatches (catches incomplete JS spoofing)
  const iframeCtx = client.contexts?.iframe;
  const workerCtx = client.contexts?.worker;
  if (iframeCtx?.ok) {
    if (iframeCtx.platform && client.platform && iframeCtx.platform !== client.platform && !isBenignIOSSplit(client.platform, iframeCtx.platform)) {
      addDev("bad", "Iframe Platform Mismatch", `Main platform '${client.platform}' !== Iframe platform '${iframeCtx.platform}'`, "Incomplete anti-detect/extension override on main window only", 25);
    }
    if (iframeCtx.webdriver && !client.webdriver && !auto.webdriver) {
      addDev("bad", "Hidden Webdriver in Iframe", "navigator.webdriver is hidden on top window but TRUE in iframe", "Stealth patch leaked real automation flag inside iframe", 30);
    }
  }
  if (workerCtx?.ok) {
    if (workerCtx.platform && client.platform && workerCtx.platform !== client.platform && !isBenignIOSSplit(client.platform, workerCtx.platform)) {
      addDev("bad", "WebWorker Platform Mismatch", `Main platform '${client.platform}' !== Worker platform '${workerCtx.platform}'`, "Classic anti-detect leak: main page patched, WebWorker reports real OS", 30);
    }
    if (workerCtx.webdriver && !client.webdriver && !auto.webdriver) {
      addDev("bad", "Hidden Webdriver in Worker", "navigator.webdriver is hidden on top window but TRUE in WebWorker", "Stealth patch missed Dedicated Worker scope", 30);
    }
    if (workerCtx.user_agent && ua && workerCtx.user_agent !== ua && !isBenignIOSSplit(client.platform, workerCtx.platform)) {
      addDev("warn", "WebWorker UA Mismatch", `Main UA differs from WebWorker navigator.userAgent`, `Worker UA=${workerCtx.user_agent}`, 15);
    }
    if (workerCtx.webgl_renderer && client.webgl?.renderer && workerCtx.webgl_renderer !== client.webgl.renderer) {
      addDev("bad", "WebGL Renderer Worker Leak", `Main WebGL '${client.webgl.renderer}' !== Worker OffscreenCanvas '${workerCtx.webgl_renderer}'`, "WebGL spoof applied to DOM canvas only, leaked real GPU inside WebWorker!", 30);
    }
  }

  // --- 4. FONTS VS OS ---
  const fc = client.fonts?.group_counts || {};
  if (uaOS === "windows" && fc.windows === 0 && (fc.macos >= 2 || fc.linux >= 2)) {
    addDev("bad", "OS vs Font Mismatch", "UA claims Windows, but Windows signature fonts (Segoe UI/Consolas) are missing while Mac/Linux fonts exist", JSON.stringify(fc), 20);
  } else if (uaOS === "macos" && fc.windows >= 2 && fc.macos === 0) {
    addDev("bad", "OS vs Font Mismatch", "UA claims macOS, but Windows signature fonts detected", JSON.stringify(fc), 20);
  } else if (uaOS !== "unknown") {
    addDev("ok", "OS Fonts Consistent", `Detected font groups align with claimed '${uaOS}'`, JSON.stringify(fc), 0);
  }

  // --- 5. GPU / WEBGL / WEBGPU ---
  const ren = (client.webgl?.renderer || "").toLowerCase();
  const webgpuVendor = (client.webgl?.webgpu?.vendor || "").toLowerCase();
  if (/swiftshader|llvmpipe|softpipe|software|vmware|virtualbox|basic render/.test(ren)) {
    addDev("bad", "Virtual / Software GPU", `Renderer looks like headless/VM graphics: ${client.webgl.renderer}`, "Strong headless / emulator signal", 25);
  } else if (uaOS === "macos" && /direct3d|d3d11/.test(ren)) {
    addDev("bad", "GPU vs OS Mismatch", `UA claims macOS but WebGL uses Direct3D (${client.webgl.renderer})`, "Impossible hardware combination", 25);
  } else if ((uaOS === "windows" || uaOS === "linux") && (/apple m\d|apple gpu/.test(ren) || webgpuVendor.includes("apple"))) {
    addDev("bad", "GPU vs OS Mismatch", `UA claims ${uaOS} but GPU reports Apple Silicon (${client.webgl.renderer || webgpuVendor})`, "Impossible hardware combination", 25);
  } else if (client.webgl?.renderer) {
    addDev("ok", "WebGL GPU Plausible", client.webgl.renderer, client.webgl.vendor || "", 0);
  }

  // --- 6. CANVAS / AUDIO / BOT & TAMPER TRAPS ---
  if (client.canvas && !client.canvas.stable_across_renders) {
    addDev("warn", "Canvas Randomization (Farbling)", "Two identical canvas draws produced different hashes", "Brave Shields / anti-fingerprinting noise active", 10);
  } else if (client.canvas?.pixel_tampered) {
    addDev("warn", "Canvas Pixel Tampering Detected", "1x1 transparent PNG readback returned non-zero pixel noise", "Anti-detect / privacy extension injects deterministic canvas noise", 15);
  } else if (client.canvas) {
    addDev("ok", "Canvas Render Clean", `Deterministic & un-tampered canvas hash (${client.canvas.hash_1})`, "No per-draw or pixel noise detected", 0);
  }

  const webdriverTrue = Boolean(client.webdriver || auto.webdriver);
  if (webdriverTrue) {
    addDev("bad", "Automation Flag (webdriver)", "navigator.webdriver is true", "Headless / Playwright / Selenium automation flag visible", 30);
  }
  if (auto.cdp_runtime_enable) {
    addDev("bad", "CDP / DevTools Debugger Active", "Error.prepareStackTrace probe detected Chrome DevTools Protocol (Runtime.enable)", "Fires when Puppeteer/Playwright/CDP or an open DevTools inspector hooks console", 25);
  }
  if (auto.playwright || (auto.selenium_hits || []).length > 0 || /HeadlessChrome|Playwright|Puppeteer|Selenium/i.test(ua)) {
    addDev("bad", "Automation Runtime Artifacts", `Automation markers detected (${[auto.playwright ? "Playwright" : "", ...(auto.selenium_hits || [])].filter(Boolean).join(", ") || "Bot UA"})`, "Explicit browser automation trace", 35);
  }
  if (auto.webdriver_writable && !webdriverTrue) {
    addDev("warn", "Writable navigator.webdriver", "navigator.webdriver was writable/patched directly on window.navigator", "Non-native property descriptor modification", 10);
  }
  if ((auto.navigator_tampering?.own_overrides || []).length > 0 || (auto.navigator_tampering?.proto_value_leaks || []).length > 0) {
    addDev("bad", "Navigator Prototype Tampering", `Non-native property overrides on navigator: ${[...(auto.navigator_tampering.own_overrides || []), ...(auto.navigator_tampering.proto_value_leaks || [])].join(", ")}`, "Anti-detect/user-script Object.defineProperty hook trace", 20);
  }
  if (auto.headless_screen_800x600 || auto.outer_zero) {
    addDev("bad", "Headless Window Dimensions", "Screen is 800x600 or outerWidth/outerHeight is 0", "Default headless viewport signature", 20);
  }
  if (typeof client.hardware_concurrency === "number" && client.hardware_concurrency > 70) {
    addDev("warn", "Suspicious CPU Count", `hardwareConcurrency=${client.hardware_concurrency} (>70)`, "Unusually high / spoofed core count", 10);
  }
  if (typeof client.device_memory_gb === "number" && (client.device_memory_gb > 32 || client.device_memory_gb < 0.25)) {
    addDev("warn", "Impossible Device Memory", `deviceMemory=${client.device_memory_gb} GB`, "Outside normal browser clamped buckets (0.25–8/32)", 10);
  }
  if (client.is_brave || auto.is_brave) {
    addDev("warn", "Privacy Browser (Brave)", "navigator.brave detected", "Brave browser signature / farbling is detectable", 5);
  }

  // --- 7. WEBRTC LEAKS ---
  const rtcIps = client.webrtc?.ips || [];
  const privRtc = rtcIps.filter((ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
  const pubRtc = rtcIps.filter((ip) => !privRtc.includes(ip));
  if (!server.manual_ip_target && server.client_ip && server.client_ip !== "Unknown" && pubRtc.length > 0 && !pubRtc.includes(server.client_ip)) {
    addNet("bad", "WebRTC Public IP Leak", `WebRTC STUN exposed ${pubRtc.join(", ")} while HTTP exit IP is ${server.client_ip}`, "VPN/Proxy split-tunnel leak through UDP STUN", 30);
  } else if (privRtc.length > 0) {
    addNet("warn", "WebRTC Local LAN IP Visible", `Local RFC1918 IP candidate exposed: ${privRtc.join(", ")}`, "Consider mDNS masking or WebRTC disabled policy if strict isolation is desired", 5);
  } else {
    addNet("ok", "WebRTC Clean", "No mismatched public IP exposed over WebRTC", `Candidates: ${rtcIps.join(", ") || "none/masked"}`, 0);
  }

  const networkScore = Math.max(0, 100 - netDeductions);
  const deviceScore = Math.max(0, 100 - devDeductions);
  const overallScore = Math.max(0, 100 - netDeductions - devDeductions);

  const bucket = (name, re) => {
    const pen = findings
      .filter((f) => re.test(f.category))
      .reduce((sum, f) => sum + (f.penalty || 0), 0);
    return { name, score: Math.max(0, 100 - pen) };
  };

  const vector_scores = [
    bucket("IP Reputation & ASN", /IPQS|Spur|Monocle|StopForumSpam|ipapi\.is|ipquery|Hosting|Proxy Flag|Anycast|ASN/i),
    bucket("Geo & Header Sync", /Geo Split|Header Leak/i),
    bucket("Timezone & Locale", /Timezone|Language/i),
    bucket("3-Context Sync", /Iframe|Worker/i),
    bucket("OS, Engine & Hooks", /UA vs Platform|ETSL|chrome|Navigator|CPU|Device Memory/i),
    bucket("Signature Fonts", /Font/i),
    bucket("GPU, Canvas & Audio", /GPU|Canvas/i),
    bucket("Bot & WebRTC Isolation", /Automation|CDP|WebRTC|Headless|webdriver|Brave/i),
  ];

  return {
    score: overallScore,
    network_score: networkScore,
    device_score: deviceScore,
    vector_scores,
    findings,
  };
}

function esc(v) {
  return String(v ?? "n/a")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function scoreTier(val) {
  const v = Number(val) || 0;
  if (v >= 85) return { label: "BEST", color: "#22c55e", cls: "ok", grad: "linear-gradient(90deg, #16a34a, #22c55e)" };
  if (v >= 70) return { label: "BETTER", color: "#22c55e", cls: "ok", grad: "linear-gradient(90deg, #10b981, #22c55e)" };
  if (v >= 50) return { label: "GOOD", color: "#eab308", cls: "warn", grad: "linear-gradient(90deg, #ca8a04, #eab308)" };
  return { label: "BAD", color: "#ef4444", cls: "bad", grad: "linear-gradient(90deg, #dc2626, #ef4444)" };
}

function scoreColor(val) {
  return scoreTier(val).color;
}

function scoreGradient(val) {
  return scoreTier(val).grad;
}

function animateNumber(el, target) {
  if (!el) return;
  const end = Number(target) || 0;
  const startTime = performance.now();
  const duration = 650;
  const step = (now) => {
    const t = Math.min(1, (now - startTime) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = Math.round(end * eased);
    if (t < 1) requestAnimationFrame(step);
    else el.textContent = String(end);
  };
  requestAnimationFrame(step);
}

function setFxStep(id, state) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = `fx-step ${state}`;
}

function infoBtnHtml(topicKey) {
  return `<button type="button" class="info-btn" data-help="${esc(topicKey)}" title="More info & how to improve">i</button>`;
}

function renderKV(el, pairs) {
  el.innerHTML = pairs
    .map(
      ([k, v]) =>
        `<div class="kv has-info"><span class="k-wrap"><span>${esc(k)}</span>${infoBtnHtml(k)}</span><span class="v">${esc(v)}</span></div>`
    )
    .join("");
}

function setBadge(el, status, labels) {
  if (!el) return;
  el.className = `pill ${status}`;
  el.textContent = labels?.[status] || (status === "ok" ? "Clean" : status === "warn" ? "Warning" : "Risk / Mismatch");
}

function renderFindings(findings, filter = "all") {
  const list = filter === "all" ? findings : findings.filter((f) => f.severity === filter);
  const el = document.getElementById("findingsList");
  if (!list.length) {
    el.innerHTML = `<div class="sub">No findings match the '${esc(filter)}' filter.</div>`;
    return;
  }
  el.innerHTML = list
    .map(
      (f) =>
        `<div class="finding ${f.severity}"><strong>[${f.severity.toUpperCase()} · ${f.scope.toUpperCase()}] ${esc(f.category)}:</strong> ${esc(f.message)}${f.detail ? `<div class="sub">${esc(f.detail)}</div>` : ""}</div>`
    )
    .join("");
}

async function runMonocleCollection(siteToken, timeoutMs = 2600) {
  if (!siteToken || typeof document === "undefined") return "";
  const existingVal = () => document.querySelector('#monocleForm input[name="monocle"]')?.value || "";
  if (existingVal()) return existingVal();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(val || existingVal() || "");
    };
    window.monocleSettings = {
      ...(window.monocleSettings || {}),
      onAssessment: (bundle) => finish(typeof bundle === "string" ? bundle : ""),
    };
    if (!document.getElementById("_mcl")) {
      const s = document.createElement("script");
      s.id = "_mcl";
      s.async = true;
      s.src = `https://js.mcl.io/d/mcl.js?tk=${encodeURIComponent(siteToken)}`;
      s.onerror = () => finish("");
      document.head.appendChild(s);
    }
    const poll = setInterval(() => {
      const v = existingVal();
      if (v) {
        clearInterval(poll);
        finish(v);
      }
    }, 180);
    setTimeout(() => {
      clearInterval(poll);
      finish(existingVal());
    }, timeoutMs);
  });
}

async function runAudit() {
  if (typeof document === "undefined") return;
  const t0 = performance.now();
  const key = document.getElementById("ipqsKey").value.trim();
  const spurTok = document.getElementById("spurToken")?.value.trim() || "";
  const targetIp = document.getElementById("targetIp").value.trim();
  const reqHdrs = {};
  if (key) reqHdrs["x-ipqs-key"] = key;
  if (spurTok) reqHdrs["x-spur-token"] = spurTok;
  const qs = targetIp ? `?ip=${encodeURIComponent(targetIp)}` : "";

  // Start FX scan state
  const scanFxBar = document.getElementById("scanFxBar");
  const radarBox = document.getElementById("radarBox");
  const liveBadge = document.getElementById("liveBadge");
  scanFxBar?.classList.add("scanning");
  radarBox?.classList.remove("locked");
  if (liveBadge) {
    liveBadge.className = "status-chip";
    liveBadge.innerHTML = `<span class="dot-pulse"></span>Scanning`;
  }
  setFxStep("fx1", "active");
  setFxStep("fx2", "");
  setFxStep("fx3", "");
  setFxStep("fx4", "");
  document.getElementById("scanDuration").textContent = "Querying telemetry feeds...";
  document.getElementById("scoreVerdict").textContent = "Running multi-source IP & browser audit...";
  document.getElementById("radarStatus").textContent = "Sweeping IP intelligence, WebRTC & cross-context DOM hooks...";

  const serverPromise = fetch(`/api/inspect${qs}`, { headers: reqHdrs })
    .then((r) => r.json())
    .then((res) => {
      setFxStep("fx1", "done");
      setFxStep("fx2", "active");
      return res;
    });

  const clientPromise = collectAllClientSignals().then((res) => {
    setFxStep("fx2", "done");
    setFxStep("fx3", "done");
    setFxStep("fx4", "done");
    return res;
  });

  let [serverRes, client] = await Promise.all([serverPromise, clientPromise]);
  if (serverRes.monocle?.site_token) {
    const bundle = await runMonocleCollection(serverRes.monocle.site_token);
    if (bundle && serverRes.monocle.secret_configured) {
      try {
        serverRes = await fetch(`/api/inspect${qs}`, {
          method: "POST",
          headers: { ...reqHdrs, "Content-Type": "application/json" },
          body: JSON.stringify({ monocle_assessment: bundle }),
        }).then((r) => r.json());
      } catch {}
    }
  }
  setFxStep("fx1", "done");
  setFxStep("fx2", "done");
  setFxStep("fx3", "done");
  setFxStep("fx4", "done");

  const elapsedMs = Math.round(performance.now() - t0);
  const evalRes = evaluateConsistency(serverRes, client);
  const sanitizedClient = {
    ...client,
    canvas: client.canvas
      ? { ...client.canvas, preview_data_url: client.canvas.preview_data_url ? "[rendered_preview]" : "" }
      : client.canvas,
  };
  const fullReport = {
    overall_score: evalRes.score,
    network_score: evalRes.network_score,
    device_score: evalRes.device_score,
    vector_scores: evalRes.vector_scores,
    findings: evalRes.findings,
    server: serverRes,
    client: sanitizedClient,
  };
  window.__LAST_REPORT__ = fullReport;

  // Finish FX scan state
  scanFxBar?.classList.remove("scanning");
  radarBox?.classList.add("locked");
  document.getElementById("scanDuration").textContent = `Completed in ${elapsedMs} ms`;

  const badCnt = evalRes.findings.filter((f) => f.severity === "bad").length;
  const warnCnt = evalRes.findings.filter((f) => f.severity === "warn").length;
  if (liveBadge) {
    liveBadge.className = `status-chip ${badCnt > 0 ? "risk" : "done"}`;
    liveBadge.innerHTML = `<span class="dot-pulse"></span>${badCnt > 0 ? "Risk Flagged" : "Telemetry Locked"}`;
  }

  // Hero Radial SVG Gauge + Big Rated Score Meters
  const ring = document.getElementById("scoreRing");
  const num = document.getElementById("scoreNum");
  const arc = document.getElementById("scoreArc");
  const overallTier = scoreTier(evalRes.score);
  const netTier = scoreTier(evalRes.network_score);
  const devTier = scoreTier(evalRes.device_score);

  if (ring) ring.style.borderColor = "rgba(148,163,184,0.12)";
  if (num) num.style.color = overallTier.color;
  animateNumber(num, evalRes.score);
  if (arc) {
    const circ = 326.7;
    arc.style.stroke = overallTier.color;
    arc.style.strokeDashoffset = String(circ - (circ * evalRes.score) / 100);
  }
  const trustLbl = document.getElementById("trustTierLabel");
  if (trustLbl) {
    trustLbl.textContent = overallTier.label;
    trustLbl.style.color = overallTier.color;
    trustLbl.style.fontWeight = "900";
  }
  const trustBadge = document.getElementById("trustGradeBadge");
  if (trustBadge) {
    trustBadge.className = `grade-tag ${overallTier.cls}`;
    trustBadge.textContent = overallTier.label;
  }

  const netEl = document.getElementById("netScore");
  const devEl = document.getElementById("devScore");
  const netBadge = document.getElementById("netGradeBadge");
  const devBadge = document.getElementById("devGradeBadge");
  const netFill = document.getElementById("netBarFill");
  const devFill = document.getElementById("devBarFill");
  if (netEl) {
    netEl.textContent = `${evalRes.network_score}%`;
    netEl.style.color = netTier.color;
  }
  if (devEl) {
    devEl.textContent = `${evalRes.device_score}%`;
    devEl.style.color = devTier.color;
  }
  if (netBadge) {
    netBadge.className = `grade-tag ${netTier.cls}`;
    netBadge.textContent = netTier.label;
  }
  if (devBadge) {
    devBadge.className = `grade-tag ${devTier.cls}`;
    devBadge.textContent = devTier.label;
  }
  if (netFill) {
    netFill.style.width = `${evalRes.network_score}%`;
    netFill.style.background = netTier.grad;
  }
  if (devFill) {
    devFill.style.width = `${evalRes.device_score}%`;
    devFill.style.background = devTier.grad;
  }

  document.getElementById("visitorIdPill").textContent = `Device ID: ${client.visitor_hash} (${client.fingerprint_confidence} conf.)`;

  // Update radar blips color by network / context / hardware health
  const blips = document.getElementById("radarBlips");
  if (blips) {
    const ctxBad = evalRes.findings.some((f) => f.severity === "bad" && /Iframe|Worker/.test(f.category));
    const hwBadBlip = evalRes.findings.some((f) => f.severity === "bad" && /GPU|Automation|CDP|Canvas|WebRTC/.test(f.category));
    const netCol = scoreColor(evalRes.network_score);
    const ctxCol = ctxBad ? "#ef4444" : "#22c55e";
    const hwCol = hwBadBlip ? "#ef4444" : "#22c55e";
    blips.innerHTML = `
      <circle cx="78" cy="30" r="4" fill="${netCol}" />
      <circle cx="32" cy="70" r="4" fill="${ctxCol}" />
      <circle cx="80" cy="78" r="4" fill="${hwCol}" />
    `;
  }
  document.getElementById("radarStatus").textContent =
    badCnt === 0
      ? `All 3 JS contexts aligned · ${serverRes.network_risk?.ip_classification || "Clean"}`
      : `${badCnt} anomaly vector(s) flagged — inspect red bars below.`;

  document.getElementById("scoreVerdict").textContent =
    badCnt === 0 && warnCnt === 0
      ? "All Checked IP & Device Signals Consistent"
      : `${badCnt} Critical Mismatch(es), ${warnCnt} Warning(s)`;
  document.getElementById("scoreSummary").textContent =
    `Exit IP: ${serverRes.client_ip} (${serverRes.network_risk?.ip_classification || "Unknown"}) · Timezone: ${client.timezone} · Contexts: Main + Iframe + WebWorker`;

  // 8-Vector Telemetry Bar Chart (with hover i info buttons & tier tags)
  document.getElementById("categoryChart").innerHTML = evalRes.vector_scores
    .map((v) => {
      const t = scoreTier(v.score);
      return `
      <div class="chart-row has-info">
        <div class="chart-label">
          <span class="chart-name">${esc(v.name)} ${infoBtnHtml(v.name)}</span>
          <span class="chart-pct" style="color:${t.color};font-size:13px;">${v.score}% · ${t.label}</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width:${v.score}%;background:${t.grad}"></div>
        </div>
      </div>`;
    })
    .join("");

  // Findings & Filter State
  const fCount = document.getElementById("findingCount");
  fCount.textContent = `${badCnt} critical · ${warnCnt} warnings`;
  fCount.className = `pill ${badCnt > 0 ? "bad" : warnCnt > 0 ? "warn" : "ok"}`;
  const activeFilter = document.querySelector("#findingFilters .fbtn.active")?.dataset.filter || "all";
  renderFindings(evalRes.findings, activeFilter);

  // Multi-source IP Summary & Visual Matrix
  const geo = serverRes.geo || {};
  const ipqs = serverRes.ipqs || {};
  const spur = serverRes.spur || {};
  const sfs = serverRes.stopforumspam || {};
  renderKV(document.getElementById("ipGrid"), [
    ["Inspected IP", `${serverRes.client_ip}${serverRes.manual_ip_target ? " (manual target)" : ""}`],
    ["IP Classification", serverRes.network_risk?.ip_classification || "Unknown"],
    ["Location / Country", `${geo.country_code || "?"} · ${geo.city || "?"}, ${geo.region || ""}`],
    ["ASN / ISP", `${geo.asn || ""} ${geo.isp || ""}`.trim() || "Unknown"],
    ["rDNS Hostname", geo.hostname || "n/a"],
    ["Datacenter / VPN / Proxy", `DC=${Boolean(geo.is_datacenter)}, VPN=${Boolean(geo.is_vpn)}, Proxy=${Boolean(geo.is_proxy)}, Tor=${Boolean(geo.is_tor)}, Mobile=${Boolean(geo.is_mobile)}`],
    ["StopForumSpam Ledger", sfs.ok ? (sfs.appears ? `Abuse Reports=${sfs.frequency} (${sfs.confidence}% conf, last=${sfs.lastseen})` : "Clean (0 reports)") : "Unavailable"],
    ["IPQS Fraud / Velocity", ipqs.configured ? (ipqs.error ? `Error: ${ipqs.error}` : `${ipqs.fraud_score}/100 · vel=${ipqs.abuse_velocity || "n/a"} · shared=${Boolean(ipqs.shared_connection)} · vpn=${ipqs.vpn}`) : "Optional key not set"],
    ["Spur.us Context API", spur.configured ? (spur.error ? `Error: ${spur.error}` : `proxies=[${(spur.proxies || []).join(",") || "none"}] risks=[${(spur.risks || []).join(",") || "none"}]`) : "Optional token not set"],
    ["Spur Monocle SDK", serverRes.monocle?.decrypted ? `vpn=${serverRes.monocle.decrypted.vpn}, proxied=${serverRes.monocle.decrypted.proxied}, anon=${serverRes.monocle.decrypted.anon}, dch=${serverRes.monocle.decrypted.dch}${serverRes.monocle.decrypted.service ? ` (${serverRes.monocle.decrypted.service})` : ""}` : serverRes.monocle?.site_token_configured ? "SDK Active (Monitor Mode — set SPUR_MONOCLE_SECRET_KEY to decrypt in-app)" : "Not configured (set SPUR_MONOCLE_SITE_TOKEN)"],
  ]);
  const netBad = evalRes.findings.some((f) => f.scope === "network" && f.severity === "bad");
  setBadge(document.getElementById("ipBadge"), netBad ? "bad" : evalRes.network_score >= 85 ? "ok" : "warn");

  document.getElementById("providerGrid").innerHTML = (serverRes.providers || [])
    .map((p) => {
      if (!p.ok) {
        return `<div class="prov-item has-info"><div class="prov-left"><div class="prov-name"><span class="prov-dot warn"></span>${esc(p.source)} ${infoBtnHtml(p.source)}</div><div class="prov-meta">${esc(p.error || "failed")}</div></div><span class="pill warn">ERR</span></div>`;
      }
      const riskTags = [
        p.is_datacenter ? `<span class="pill bad">DC</span>` : "",
        p.is_vpn ? `<span class="pill bad">VPN</span>` : "",
        p.is_proxy ? `<span class="pill bad">PROXY</span>` : "",
        p.is_tor ? `<span class="pill bad">TOR</span>` : "",
        p.is_abuser ? `<span class="pill bad">ABUSE</span>` : "",
        p.anycast ? `<span class="pill warn">ANYCAST</span>` : "",
        p.is_mobile ? `<span class="pill info">MOBILE</span>` : "",
        !p.is_datacenter && !p.is_vpn && !p.is_proxy && !p.is_tor && p.company_type === "isp"
          ? `<span class="pill ok">ISP</span>`
          : "",
      ].filter(Boolean);
      const hasRisk = Boolean(p.is_datacenter || p.is_vpn || p.is_proxy || p.is_tor || p.is_abuser);
      const dotCls = hasRisk ? "bad" : p.anycast ? "warn" : "";
      if (riskTags.length === 0) riskTags.push(`<span class="pill ok">OK</span>`);
      return `
        <div class="prov-item has-info">
          <div class="prov-left">
            <div class="prov-name"><span class="prov-dot ${dotCls}"></span>${esc(p.source)} <span class="pill info">${esc(p.country_code || "?")}</span> ${infoBtnHtml(p.source)}</div>
            <div class="prov-meta">${esc(`${p.asn || ""} ${p.isp || p.org || ""}`.trim() || "n/a")}</div>
          </div>
          <div class="prov-tags">${riskTags.join("")}</div>
        </div>`;
    })
    .join("");

  // Timezone & Locale
  renderKV(document.getElementById("tzGrid"), [
    ["IP Timezone", geo.timezone || "Unknown"],
    ["Browser Timezone", client.timezone],
    ["Browser UTC Offset", `${-client.timezone_offset_min / 60}h`],
    ["navigator.language", client.language],
    ["navigator.languages", (client.languages || []).join(", ")],
    ["HTTP Accept-Language", serverRes.http_headers?.accept_language || "n/a"],
  ]);
  const tzBad = evalRes.findings.some((f) => f.severity === "bad" && /Timezone|Language/.test(f.category));
  setBadge(document.getElementById("tzBadge"), tzBad ? "bad" : "ok");

  // OS, Engine & Fonts + Visual Font Bars
  renderKV(document.getElementById("osGrid"), [
    ["navigator.platform", client.platform],
    ["Client Hints Platform", client.ua_data?.platform || serverRes.http_headers?.sec_ch_ua_platform || "n/a"],
    ["eval.toString().length", `${client.automation.etsl} (33=V8, 37=Gecko/WebKit)`],
    ["User-Agent", client.user_agent],
  ]);
  document.getElementById("fontBars").innerHTML = Object.entries(SIGNATURE_FONTS)
    .map(([osName, fonts]) => {
      const cnt = client.fonts.group_counts[osName] || 0;
      const pct = Math.round((cnt / fonts.length) * 100);
      return `
        <div class="fbar-row">
          <span style="text-transform:capitalize;color:var(--muted)">${esc(osName)}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:linear-gradient(90deg,#6366f1,#38bdf8)"></div></div>
          <span style="text-align:right;font-family:monospace">${cnt}/${fonts.length}</span>
        </div>`;
    })
    .join("");
  const osBad = evalRes.findings.some((f) => f.severity === "bad" && /UA|Font|Engine/.test(f.category));
  setBadge(document.getElementById("osBadge"), osBad ? "bad" : "ok");

  // Hardware, Canvas, Audio, Bots + Visual Previews
  renderKV(document.getElementById("hwGrid"), [
    ["WebGL Vendor / Renderer", `${client.webgl.vendor || "n/a"} | ${client.webgl.renderer || "n/a"}`],
    ["WebGPU Adapter", client.webgl.webgpu?.supported ? `${client.webgl.webgpu.vendor} (${client.webgl.webgpu.architecture})` : "n/a"],
    ["Canvas 2-Pass / 1x1 Pixel", `${client.canvas.stable_across_renders ? "Deterministic" : "Randomized"} (${client.canvas.hash_1}) · PixelTamper=${client.canvas.pixel_tampered}`],
    ["AudioContext Sum", client.audio?.hash || "Unavailable"],
    ["WebRTC IPs", (client.webrtc.ips || []).join(", ") || "None / Masked"],
    ["CDP / Playwright / Webdriver", `webdriver=${client.automation.webdriver} | CDP=${client.automation.cdp_runtime_enable} | PW=${client.automation.playwright}`],
    ["Navigator Tampering", `own=[${client.automation.navigator_tampering.own_overrides.join(",")}] proto=[${client.automation.navigator_tampering.proto_value_leaks.join(",")}]`],
    ["Speech Voices / Net", `${client.speech_voices_count ?? "?"} voices · ${client.connection_info || "n/a"}`],
  ]);

  const wave = Array.isArray(client.audio?.waveform) && client.audio.waveform.length
    ? client.audio.waveform
    : [10, 12, 10, 14, 10, 12, 10, 10];
  document.getElementById("hwVisuals").innerHTML = `
    <div class="vis-box">
      <div class="vis-title">Live Canvas Render (${esc(client.canvas.hash_1)})</div>
      ${client.canvas.preview_data_url ? `<img class="canvas-thumb" src="${client.canvas.preview_data_url}" alt="Canvas render preview" />` : `<div class="sub">Unavailable</div>`}
    </div>
    <div class="vis-box">
      <div class="vis-title">Audio DSP Spectrum (${esc(client.audio?.hash || "n/a")})</div>
      <div class="audio-bars">
        ${wave.map((h, i) => `<div class="abar" style="height:${h}%;animation-delay:${(i * 0.06).toFixed(2)}s"></div>`).join("")}
      </div>
    </div>
  `;

  const hwBad = evalRes.findings.some((f) => f.severity === "bad" && /GPU|Automation|CDP|Canvas|WebRTC|Tampering|Headless/.test(f.category));
  setBadge(document.getElementById("hwBadge"), hwBad ? "bad" : "ok");

  // 3-Context Comparison Table with visual MATCH/LEAK status & (i) buttons
  const ic = client.contexts?.iframe || {};
  const wc = client.contexts?.worker || {};
  const ctxRow = (label, a, b, c) => {
    const vals = [a, b, c].filter((x) => x !== undefined && x !== null && x !== "n/a").map(String);
    const mismatch = vals.length > 1 && new Set(vals).size > 1;
    const badge = mismatch ? `<span class="pill bad">LEAK</span>` : `<span class="pill ok">MATCH</span>`;
    return `<tr class="has-info"><td><span class="k-wrap"><span>${esc(label)}</span>${infoBtnHtml(`ctx:${label}`)}</span></td><td>${esc(a)}</td><td>${esc(b)}</td><td>${esc(c)}</td><td>${badge}</td></tr>`;
  };
  document.getElementById("ctxBody").innerHTML = [
    ctxRow("Platform", client.platform, ic.platform, wc.platform),
    ctxRow("Webdriver", client.automation.webdriver, ic.webdriver, wc.webdriver),
    ctxRow("CPU Cores", client.hardware_concurrency, ic.hardware_concurrency, wc.hardware_concurrency),
    ctxRow("Device Memory", client.device_memory_gb, ic.device_memory, wc.device_memory),
    ctxRow("WebGL Renderer", client.webgl.renderer || "n/a", "n/a", wc.webgl_renderer || "n/a"),
  ].join("");

  const ipEnc = encodeURIComponent(serverRes.client_ip || "");
  document.getElementById("extLinks").innerHTML =
    serverRes.client_ip && serverRes.client_ip !== "Unknown"
      ? `<a class="btn-link sec" href="https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${ipEnc}" target="_blank" rel="noopener">IPQS</a>
         <a class="btn-link sec" href="https://spur.us/context/${ipEnc}" target="_blank" rel="noopener">Spur.us</a>
         <a class="btn-link sec" href="https://browserleaks.com/ip" target="_blank" rel="noopener">BrowserLeaks</a>
         <a class="btn-link sec" href="https://ipleak.net/" target="_blank" rel="noopener">IPLeak.net</a>
         <a class="btn-link sec" href="https://scamalytics.com/ip/${ipEnc}" target="_blank" rel="noopener">Scamalytics</a>`
      : "";

  document.getElementById("rawJson").textContent = JSON.stringify(fullReport, null, 2);
}

function openInfoModal(topicKey) {
  const info = getHelpTopic(topicKey);
  document.getElementById("infoTitle").textContent = info.title;
  document.getElementById("infoWhat").textContent = info.what;
  document.getElementById("infoMeaning").textContent = info.meaning;
  document.getElementById("infoImprove").textContent = info.improve;
  document.getElementById("infoModal").classList.add("open");
}

function openGuideModal() {
  document.getElementById("guideWhatList").innerHTML = APP_OVERVIEW.what_we_check
    .map((item) => `<div class="guide-item"><strong>${esc(item.badge)}</strong>${esc(item.desc)}</div>`)
    .join("");
  document.getElementById("guideStepsList").innerHTML = APP_OVERVIEW.how_to_use
    .map((step, idx) => `<div class="guide-item"><strong>Step ${idx + 1}</strong>${esc(step)}</div>`)
    .join("");
  document.getElementById("guideLimits").textContent = APP_OVERVIEW.honest_limits;
  document.getElementById("guideModal").classList.add("open");
}

function applyTheme(theme) {
  const resolved = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", resolved);
  const btn = document.getElementById("btnTheme");
  if (btn) btn.textContent = resolved === "light" ? "Dark Theme" : "Light Theme";
  try { localStorage.setItem("inspector_theme", resolved); } catch {}
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  window.addEventListener("DOMContentLoaded", () => {
    try {
      const savedTheme = localStorage.getItem("inspector_theme");
      if (savedTheme) applyTheme(savedTheme);
    } catch {}

    document.getElementById("btnTheme")?.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    document.getElementById("btnRun")?.addEventListener("click", runAudit);
    document.getElementById("targetIp")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runAudit();
    });
    document.getElementById("btnGuide")?.addEventListener("click", openGuideModal);
    document.getElementById("btnOpenGuideBanner")?.addEventListener("click", openGuideModal);
    document.getElementById("closeInfoModal")?.addEventListener("click", () => {
      document.getElementById("infoModal").classList.remove("open");
    });
    document.getElementById("closeGuideModal")?.addEventListener("click", () => {
      document.getElementById("guideModal").classList.remove("open");
    });
    ["infoModal", "guideModal"].forEach((id) => {
      document.getElementById(id)?.addEventListener("click", (e) => {
        if (e.target.id === id) document.getElementById(id).classList.remove("open");
      });
    });
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.getElementById("infoModal")?.classList.remove("open");
        document.getElementById("guideModal")?.classList.remove("open");
      }
    });
    document.addEventListener("click", (e) => {
      const btn = e.target.closest?.(".info-btn[data-help]");
      if (btn) {
        e.preventDefault();
        e.stopPropagation();
        openInfoModal(btn.dataset.help);
      }
    });

    document.querySelectorAll("#findingFilters .fbtn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#findingFilters .fbtn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        if (window.__LAST_REPORT__) {
          renderFindings(window.__LAST_REPORT__.findings || [], btn.dataset.filter || "all");
        }
      });
    });
    document.getElementById("btnCopy")?.addEventListener("click", () => {
      if (window.__LAST_REPORT__) navigator.clipboard?.writeText(JSON.stringify(window.__LAST_REPORT__, null, 2));
    });
    document.getElementById("btnDownload")?.addEventListener("click", () => {
      if (!window.__LAST_REPORT__) return;
      const blob = new Blob([JSON.stringify(window.__LAST_REPORT__, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `inspector-report-${(window.__LAST_REPORT__.server?.client_ip || "local").replace(/[:.]/g, "_")}.json`;
      a.click();
    });
    runAudit();
  });
}
