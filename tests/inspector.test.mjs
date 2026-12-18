import test from "node:test";
import assert from "node:assert/strict";
import { detectHostingSignals, detectResidentialSignals, summarizeNetworkRisk } from "../api/inspect.js";
import { evaluateConsistency } from "../public/app.js";
import { getHelpTopic, APP_OVERVIEW } from "../public/help_guide.js";
import { createServer } from "../local_server.mjs";

test("detectHostingSignals & detectResidentialSignals classify providers accurately", () => {
  assert.ok(detectHostingSignals("Amazon.com, Inc.", "AWS", "AS16509").includes("aws"));
  assert.deepEqual(detectHostingSignals("Comcast Cable Communications", "Comcast", "AS7922"), []);
  assert.ok(detectResidentialSignals("Comcast Cable Communications", "Comcast", "AS7922").includes("comcast"));
});

test("summarizeNetworkRisk detects datacenter/VPN/proxy/country split across feeds", () => {
  const res = summarizeNetworkRisk({
    providers: [
      { source: "ipapi.is", ok: true, country_code: "US", is_datacenter: true, is_vpn: true, is_proxy: false, is_tor: false, is_abuser: false, company_type: "hosting", isp: "DigitalOcean", asn: "AS14061" },
      { source: "ipinfo.io", ok: true, country_code: "DE", isp: "DigitalOcean", asn: "AS14061" },
    ],
    geo: {},
    vercelGeo: {},
    ipqs: { configured: false },
    hostingHits: ["digitalocean"],
    residentialHits: [],
    headerLeaks: ["via"],
    sfs: { ok: true, appears: true, frequency: 15, confidence: 80 },
    spur: { configured: true, proxies: ["MYSTERIUM_PROXY"], risks: ["TUNNEL"] },
    monocle: { decrypted: { vpn: true, proxied: false, anon: true, dch: false, rdp: false, service: "MULLVAD" } },
  });
  assert.ok(res.ip_purity_score < 20);
  assert.equal(res.country_disagreement, true);
  assert.match(res.ip_classification, /High Risk/);
});

test("evaluateConsistency catches IP, TZ, UA/Platform, Engine ETSL, Worker/Iframe leaks, Fonts, GPU, Canvas, Bot, WebRTC, IPQS velocity, SFS, and Spur issues", () => {
  const server = {
    client_ip: "198.51.100.10",
    geo: { timezone: "America/New_York", asn: "AS16509", isp: "Amazon AWS", org: "AWS" },
    providers: [
      { source: "ipapi.is", ok: true, is_datacenter: true, is_vpn: true, company_type: "hosting", isp: "Amazon AWS", asn: "AS16509" },
    ],
    hosting_keyword_hits: ["amazon", "aws"],
    header_leaks: ["via"],
    stopforumspam: { ok: true, appears: true, frequency: 25, confidence: 90, lastseen: "2026-12-10" },
    spur: { configured: true, proxies: ["BRIGHTDATA"], tunnels: ["VPN"] },
    ipqs: { configured: true, fraud_score: 85, proxy: true, vpn: true, recent_abuse: true, abuse_velocity: "high", shared_connection: true },
    http_headers: { accept_language: "en-US", sec_ch_ua_platform: '"Windows"' },
  };
  const client = {
    user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0 Safari/537.36",
    platform: "Win32",
    language: "fr-FR",
    languages: ["en-US"],
    timezone: "Asia/Karachi",
    timezone_offset_min: -300,
    hardware_concurrency: 128,
    device_memory_gb: 64,
    fonts: { group_counts: { windows: 5, macos: 0, linux: 0, android: 0 } },
    webgl: { vendor: "Google", renderer: "ANGLE (Direct3D11) SwiftShader", webgpu: { vendor: "apple" } },
    canvas: { stable_across_renders: false, pixel_tampered: true, hash_1: "aaaa", hash_2: "bbbb" },
    automation: {
      webdriver: true,
      cdp_runtime_enable: true,
      playwright: true,
      selenium_hits: ["domAutomation"],
      etsl: 37,
      has_chrome_object: false,
      navigator_tampering: { own_overrides: ["platform"], proto_value_leaks: [] },
      headless_screen_800x600: true,
      outer_zero: false,
    },
    contexts: {
      iframe: { ok: true, platform: "Linux x86_64", webdriver: true },
      worker: { ok: true, platform: "Linux x86_64", webdriver: true, user_agent: "Mozilla/5.0 Linux", webgl_renderer: "NVIDIA RTX 4070" },
    },
    webrtc: { ips: ["203.0.113.55"] },
  };
  const res = evaluateConsistency(server, client);
  assert.equal(res.score, 0);
  assert.equal(res.vector_scores.length, 8);
  const cats = res.findings.map((f) => f.category);
  assert.ok(cats.includes("IPQS High Abuse Velocity"));
  assert.ok(cats.includes("IPQS Shared Connection"));
  assert.ok(cats.includes("Spur.us Anonymization"));
  assert.ok(cats.includes("StopForumSpam Abuse History"));
  assert.ok(cats.includes("ipapi.is Risk Flags"));
  assert.ok(cats.includes("Proxy HTTP Header Leak"));
  assert.ok(cats.includes("Timezone / Geo Mismatch"));
  assert.ok(cats.includes("UA vs Platform Mismatch"));
  assert.ok(cats.includes("JS Engine Spoof (ETSL)"));
  assert.ok(cats.includes("WebWorker Platform Mismatch"));
  assert.ok(cats.includes("WebGL Renderer Worker Leak"));
  assert.ok(cats.includes("OS vs Font Mismatch"));
  assert.ok(cats.includes("CDP / DevTools Debugger Active"));
  assert.ok(cats.includes("Navigator Prototype Tampering"));
  assert.ok(cats.includes("WebRTC Public IP Leak"));
  assert.ok(APP_OVERVIEW.what_we_check.length >= 6);
  assert.ok(getHelpTopic("IPQS Fraud / Velocity").improve.length > 10);
});

test("local_server serves index.html, scanner.js, help_guide.js, and /api/inspect JSON cleanly", async () => {
  const srv = createServer();
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  try {
    const [rHtml, rJs, rHelp] = await Promise.all([
      fetch(`http://127.0.0.1:${port}/`),
      fetch(`http://127.0.0.1:${port}/scanner.js`),
      fetch(`http://127.0.0.1:${port}/help_guide.js`),
    ]);
    assert.equal(rHtml.status, 200);
    assert.equal(rJs.status, 200);
    assert.equal(rHelp.status, 200);
    assert.ok((await rHtml.text()).includes("Device, Browser &amp; IP Consistency Inspector"));
    assert.ok((await rJs.text()).includes("collectAllClientSignals"));
    assert.ok((await rHelp.text()).includes("HELP_CATALOG"));

    const rApi = await fetch(`http://127.0.0.1:${port}/api/inspect?ip=8.8.8.8`, {
      headers: { "x-vercel-ip-country": "US", "x-vercel-ip-timezone": "America/New_York" },
    });
    assert.equal(rApi.status, 200);
    const json = await rApi.json();
    assert.equal(json.client_ip, "8.8.8.8");
    assert.ok(Array.isArray(json.providers));
    assert.ok("network_risk" in json);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
