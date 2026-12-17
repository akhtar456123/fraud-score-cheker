/**
 * Deterministic consistency, anti-spoofing, and multi-source IP risk analyzer + UI renderer.
 */
import { SIGNATURE_FONTS, collectAllClientSignals } from "./scanner.js";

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
  const hdrs = server.http_headers || {};
  const providers = Array.isArray(server.providers) ? server.providers : [];
  const pIpquery = providers.find((p) => p.source === "ipquery.io" && p.ok);
  const pIpapi = providers.find((p) => p.source === "ipapi.is" && p.ok);
  const pFreeip = providers.find((p) => p.source === "freeipapi.com" && p.ok);
  const pIpinfo = providers.find((p) => p.source === "ipinfo.io" && p.ok);

  // --- 1. NETWORK & IP REPUTATION ---
  if (ipqs.configured && !ipqs.error && typeof ipqs.fraud_score === "number") {
    if (ipqs.fraud_score >= 75) {
      addNet("bad", "IPQS Reputation", `High IPQS fraud score (${ipqs.fraud_score}/100)`, `proxy=${ipqs.proxy}, vpn=${ipqs.vpn}, recent_abuse=${ipqs.recent_abuse}`, 35);
    } else if (ipqs.fraud_score >= 35) {
      addNet("warn", "IPQS Reputation", `Moderate IPQS fraud score (${ipqs.fraud_score}/100)`, `proxy=${ipqs.proxy}, vpn=${ipqs.vpn}, abuse_velocity=${ipqs.abuse_velocity}`, 15);
    } else {
      addNet("ok", "IPQS Reputation", `Clean IPQS fraud score (${ipqs.fraud_score}/100)`, `Connection type: ${ipqs.connection_type || "n/a"}`, 0);
    }
    if (ipqs.proxy || ipqs.vpn || ipqs.active_vpn || ipqs.tor) {
      addNet("bad", "IPQS Proxy/VPN", "IPQS flagged IP as Proxy / VPN / Tor exit", `proxy=${ipqs.proxy}, vpn=${ipqs.vpn}, active_vpn=${ipqs.active_vpn}, tor=${ipqs.tor}`, 25);
    }
    if (ipqs.recent_abuse || ipqs.bot_status) {
      addNet("bad", "IPQS Abuse History", "IPQS reported prior abuse or bot activity on this IP", `recent_abuse=${ipqs.recent_abuse}, bot_status=${ipqs.bot_status}`, 25);
    }
  } else {
    addNet("warn", "IPQS Key Optional", "No IPQS_API_KEY configured — using free multi-provider intelligence (ipquery.io + ipapi.is + ipwho.is + ipinfo.io + freeipapi.com)", ipqs.error || "Enter an IPQS key in the top bar or set IPQS_API_KEY in Vercel for live IPQS fraud scores", 0);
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

  return {
    score: overallScore,
    network_score: networkScore,
    device_score: deviceScore,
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

function renderKV(el, pairs) {
  el.innerHTML = pairs
    .map(([k, v]) => `<div class="kv"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`)
    .join("");
}

function setBadge(el, status, labels) {
  if (!el) return;
  el.className = `pill ${status}`;
  el.textContent = labels?.[status] || (status === "ok" ? "Clean" : status === "warn" ? "Warning" : "Risk / Mismatch");
}

async function runAudit() {
  if (typeof document === "undefined") return;
  const key = document.getElementById("ipqsKey").value.trim();
  const targetIp = document.getElementById("targetIp").value.trim();
  const reqHdrs = key ? { "x-ipqs-key": key } : {};
  const qs = targetIp ? `?ip=${encodeURIComponent(targetIp)}` : "";

  document.getElementById("scoreVerdict").textContent = "Running multi-source IP & browser audit...";
  const [serverRes, client] = await Promise.all([
    fetch(`/api/inspect${qs}`, { headers: reqHdrs }).then((r) => r.json()),
    collectAllClientSignals(),
  ]);

  const evalRes = evaluateConsistency(serverRes, client);
  const fullReport = {
    overall_score: evalRes.score,
    network_score: evalRes.network_score,
    device_score: evalRes.device_score,
    findings: evalRes.findings,
    server: serverRes,
    client,
  };
  window.__LAST_REPORT__ = fullReport;

  // Score cards
  const ring = document.getElementById("scoreRing");
  const num = document.getElementById("scoreNum");
  const col = evalRes.score >= 80 ? "#22c55e" : evalRes.score >= 55 ? "#f59e0b" : "#ef4444";
  ring.style.borderColor = col;
  num.style.color = col;
  num.textContent = evalRes.score;
  document.getElementById("netScore").textContent = `${evalRes.network_score}/100`;
  document.getElementById("devScore").textContent = `${evalRes.device_score}/100`;
  document.getElementById("visitorIdPill").textContent = `Device ID: ${client.visitor_hash} (${client.fingerprint_confidence} conf.)`;

  const badCnt = evalRes.findings.filter((f) => f.severity === "bad").length;
  const warnCnt = evalRes.findings.filter((f) => f.severity === "warn").length;
  document.getElementById("scoreVerdict").textContent =
    badCnt === 0 && warnCnt === 0
      ? "All Checked IP & Device Signals Consistent"
      : `${badCnt} Critical Mismatch(es), ${warnCnt} Warning(s)`;
  document.getElementById("scoreSummary").textContent =
    `Exit IP: ${serverRes.client_ip} (${serverRes.network_risk?.ip_classification || "Unknown"}) · Timezone: ${client.timezone} · Contexts: Main + Iframe + WebWorker`;

  const fCount = document.getElementById("findingCount");
  fCount.textContent = `${badCnt} critical · ${warnCnt} warnings`;
  fCount.className = `pill ${badCnt > 0 ? "bad" : warnCnt > 0 ? "warn" : "ok"}`;

  document.getElementById("findingsList").innerHTML = evalRes.findings
    .map(
      (f) =>
        `<div class="finding ${f.severity}"><strong>[${f.severity.toUpperCase()} · ${f.scope.toUpperCase()}] ${esc(f.category)}:</strong> ${esc(f.message)}${f.detail ? `<div class="sub">${esc(f.detail)}</div>` : ""}</div>`
    )
    .join("");

  // Multi-source IP matrix
  const geo = serverRes.geo || {};
  const ipqs = serverRes.ipqs || {};
  renderKV(document.getElementById("ipGrid"), [
    ["Inspected IP", `${serverRes.client_ip}${serverRes.manual_ip_target ? " (manual target)" : ""}`],
    ["IP Classification", serverRes.network_risk?.ip_classification || "Unknown"],
    ["Location / Country", `${geo.country_code || "?"} · ${geo.city || "?"}, ${geo.region || ""}`],
    ["ASN / ISP", `${geo.asn || ""} ${geo.isp || ""}`.trim() || "Unknown"],
    ["rDNS Hostname", geo.hostname || "n/a"],
    ["Datacenter / VPN / Proxy", `DC=${Boolean(geo.is_datacenter)}, VPN=${Boolean(geo.is_vpn)}, Proxy=${Boolean(geo.is_proxy)}, Tor=${Boolean(geo.is_tor)}, Mobile=${Boolean(geo.is_mobile)}`],
    ["IPQS Fraud Score", ipqs.configured ? (ipqs.error ? `Error: ${ipqs.error}` : `${ipqs.fraud_score}/100 (proxy=${ipqs.proxy}, vpn=${ipqs.vpn}, abuse=${ipqs.recent_abuse})`) : "Optional key not set"],
  ]);
  const netBad = evalRes.findings.some((f) => f.scope === "network" && f.severity === "bad");
  setBadge(document.getElementById("ipBadge"), netBad ? "bad" : evalRes.network_score >= 85 ? "ok" : "warn");

  const provRows = (serverRes.providers || []).map((p) => {
    if (!p.ok) return [p.source, `Error: ${p.error || "failed"}`];
    const tags = [
      p.is_datacenter ? "DC" : "",
      p.is_vpn ? "VPN" : "",
      p.is_proxy ? "Proxy" : "",
      p.is_tor ? "Tor" : "",
      p.is_abuser ? "Abuser" : "",
      p.company_type || "",
    ].filter(Boolean).join(", ");
    return [p.source, `${p.country_code || "?"} · ${p.asn || ""} ${p.isp || ""}${tags ? ` [${tags}]` : ""}`.trim()];
  });
  renderKV(document.getElementById("providerGrid"), provRows);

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

  // OS, Engine & Fonts
  renderKV(document.getElementById("osGrid"), [
    ["navigator.platform", client.platform],
    ["Client Hints Platform", client.ua_data?.platform || serverRes.http_headers?.sec_ch_ua_platform || "n/a"],
    ["eval.toString().length", `${client.automation.etsl} (33=V8, 37=Gecko/WebKit)`],
    ["User-Agent", client.user_agent],
    ["Windows Fonts Hit", `${client.fonts.group_counts.windows}/${SIGNATURE_FONTS.windows.length}`],
    ["macOS Fonts Hit", `${client.fonts.group_counts.macos}/${SIGNATURE_FONTS.macos.length}`],
    ["Linux / Android Fonts", `Linux ${client.fonts.group_counts.linux}/${SIGNATURE_FONTS.linux.length} · Android ${client.fonts.group_counts.android}/${SIGNATURE_FONTS.android.length}`],
  ]);
  const osBad = evalRes.findings.some((f) => f.severity === "bad" && /UA|Font|Engine/.test(f.category));
  setBadge(document.getElementById("osBadge"), osBad ? "bad" : "ok");

  // Hardware, Canvas, Audio, Bots
  renderKV(document.getElementById("hwGrid"), [
    ["WebGL Vendor / Renderer", `${client.webgl.vendor || "n/a"} | ${client.webgl.renderer || "n/a"}`],
    ["WebGPU Adapter", client.webgl.webgpu?.supported ? `${client.webgl.webgpu.vendor} (${client.webgl.webgpu.architecture})` : "n/a"],
    ["Canvas 2-Pass / 1x1 Pixel", `${client.canvas.stable_across_renders ? "Deterministic" : "Randomized"} (${client.canvas.hash_1}) · PixelTamper=${client.canvas.pixel_tampered}`],
    ["AudioContext Sum", client.audio?.hash || "Unavailable"],
    ["WebRTC IPs", (client.webrtc.ips || []).join(", ") || "None / Masked"],
    ["CDP / Playwright / Webdriver", `webdriver=${client.automation.webdriver} | CDP=${client.automation.cdp_runtime_enable} | PW=${client.automation.playwright}`],
    ["Navigator Tampering", `own=[${client.automation.navigator_tampering.own_overrides.join(",")}] proto=[${client.automation.navigator_tampering.proto_value_leaks.join(",")}]`],
  ]);
  const hwBad = evalRes.findings.some((f) => f.severity === "bad" && /GPU|Automation|CDP|Canvas|WebRTC|Tampering|Headless/.test(f.category));
  setBadge(document.getElementById("hwBadge"), hwBad ? "bad" : "ok");

  // 3-Context Comparison Table
  const ic = client.contexts?.iframe || {};
  const wc = client.contexts?.worker || {};
  document.getElementById("ctxBody").innerHTML = `
    <tr><td>Platform</td><td>${esc(client.platform)}</td><td>${esc(ic.platform)}</td><td>${esc(wc.platform)}</td></tr>
    <tr><td>Webdriver</td><td>${esc(client.automation.webdriver)}</td><td>${esc(ic.webdriver)}</td><td>${esc(wc.webdriver)}</td></tr>
    <tr><td>CPU Cores</td><td>${esc(client.hardware_concurrency)}</td><td>${esc(ic.hardware_concurrency)}</td><td>${esc(wc.hardware_concurrency)}</td></tr>
    <tr><td>Device Memory</td><td>${esc(client.device_memory_gb)}</td><td>${esc(ic.device_memory)}</td><td>${esc(wc.device_memory)}</td></tr>
    <tr><td>WebGL Renderer</td><td>${esc(client.webgl.renderer || "n/a")}</td><td>n/a</td><td>${esc(wc.webgl_renderer || "n/a")}</td></tr>
  `;

  const ipEnc = encodeURIComponent(serverRes.client_ip || "");
  document.getElementById("extLinks").innerHTML =
    serverRes.client_ip && serverRes.client_ip !== "Unknown"
      ? `<a class="btn-link sec" href="https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${ipEnc}" target="_blank" rel="noopener">IPQS Lookup</a>
         <a class="btn-link sec" href="https://spur.us/context/${ipEnc}" target="_blank" rel="noopener">Spur.us Context</a>
         <a class="btn-link sec" href="https://scamalytics.com/ip/${ipEnc}" target="_blank" rel="noopener">Scamalytics</a>
         <a class="btn-link sec" href="https://www.abuseipdb.com/check/${ipEnc}" target="_blank" rel="noopener">AbuseIPDB</a>`
      : "";

  document.getElementById("rawJson").textContent = JSON.stringify(fullReport, null, 2);
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  window.addEventListener("DOMContentLoaded", () => {
    document.getElementById("btnRun")?.addEventListener("click", runAudit);
    document.getElementById("targetIp")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runAudit();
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
