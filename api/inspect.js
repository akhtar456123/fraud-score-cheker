/**
 * Vercel Serverless Function & Local Node API handler: /api/inspect
 * Combines multi-source IP & ASN intelligence (ipapi.is, ipwho.is, ipinfo.io,
 * freeipapi.com), Vercel Edge geo headers, proxy/header leak checks, and optional
 * IPQualityScore (IPQS) lookup when IPQS_API_KEY / x-ipqs-key is provided.
 */

const DC_KEYWORDS = [
  "amazon", "aws", "google", "gcp", "digitalocean", "linode", "akamai",
  "vultr", "hetzner", "ovh", "oracle", "azure", "microsoft corporation",
  "contabo", "leaseweb", "choopa", "m247", "datapacket", "cloudflare",
  "fastly", "scaleway", "hostinger", "quadranet", "cogent", "server",
  "datacenter", "data center", "colocation", "colo", "vps", "cloud",
  "rackspace", "kamatera", "upcloud", "psychz", "multacom", "alibaba",
  "tencent", "ibm", "hosting", "ionos", "melbicom", "tzulo", "zenlayer",
];

const RES_KEYWORDS = [
  "comcast", "xfinity", "at&t", "att ", "verizon", "cox ", "spectrum", "charter",
  "centurylink", "frontier", "optimum", "mediacom", "windstream", "suddenlink",
  "rcn", "cable", "broadband", "telecom", "communications", "fiber", "ftth",
  "bt ", "sky ", "virgin media", "orange", "deutsche telekom", "telefonica",
  "vodafone", "bell ", "rogers", "telus", "t-mobile", "sprint", "mobile",
  "wireless", "cellular", "ptcl", "nayatel", "jazz", "zong", "ufone", "telenor",
];

function isPrivateIp(ip) {
  if (!ip) return true;
  const s = String(ip).trim().toLowerCase();
  if (s === "::1" || s === "127.0.0.1" || s === "localhost") return true;
  if (s.startsWith("10.") || s.startsWith("192.168.") || s.startsWith("fc") || s.startsWith("fd")) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(s)) return true;
  if (s.startsWith("169.254.") || s.startsWith("fe80:")) return true;
  return false;
}

function isValidPublicIp(ip) {
  if (!ip || isPrivateIp(ip)) return false;
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every((n) => Number(n) >= 0 && Number(n) <= 255);
  const v6 = /^[0-9a-f:]+$/i.test(ip) && ip.includes(":");
  return v4 || v6;
}

function extractClientIp(req) {
  const headers = req.headers || {};
  const candidates = [
    headers["x-vercel-forwarded-for"],
    headers["cf-connecting-ip"],
    headers["x-real-ip"],
    headers["x-forwarded-for"],
  ];
  for (const raw of candidates) {
    if (typeof raw !== "string" || !raw.trim()) continue;
    const first = raw.split(",")[0].trim().replace(/^::ffff:/i, "");
    if (isValidPublicIp(first)) return first;
  }
  const sock = String(req.socket?.remoteAddress || "").replace(/^::ffff:/i, "");
  return isValidPublicIp(sock) ? sock : "";
}

async function fetchJsonSafe(url, timeoutMs = 5500) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, {
      signal: ac.signal,
      headers: { "User-Agent": "DeviceIPInspector/2.0", Accept: "application/json" },
    });
    if (!r.ok) return { ok: false, status: r.status };
    const data = await r.json();
    return { ok: true, status: r.status, data };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  } finally {
    clearTimeout(timer);
  }
}

export function detectHostingSignals(isp, org, asnText) {
  const hay = `${isp || ""} ${org || ""} ${asnText || ""}`.toLowerCase();
  return DC_KEYWORDS.filter((kw) => hay.includes(kw));
}

export function detectResidentialSignals(isp, org, asnText) {
  const hay = `${isp || ""} ${org || ""} ${asnText || ""}`.toLowerCase();
  return RES_KEYWORDS.filter((kw) => hay.includes(kw));
}

export function summarizeNetworkRisk({ providers, geo, vercelGeo, ipqs, spur, monocle, sfs, hostingHits, residentialHits, headerLeaks }) {
  let score = 100;
  const flags = [];
  const deduct = (pts, flag) => {
    score = Math.max(0, score - pts);
    flags.push(flag);
  };

  const ipquery = providers.find((p) => p.source === "ipquery.io" && p.ok);
  const ipapis = providers.find((p) => p.source === "ipapi.is" && p.ok);
  const freeip = providers.find((p) => p.source === "freeipapi.com" && p.ok);
  const ipinfo = providers.find((p) => p.source === "ipinfo.io" && p.ok);
  const mDec = monocle?.decrypted;

  const anyDc = Boolean(ipquery?.is_datacenter || ipapis?.is_datacenter || mDec?.dch);
  const anyVpn = Boolean(ipquery?.is_vpn || ipapis?.is_vpn || mDec?.vpn);
  const anyProxy = Boolean(ipquery?.is_proxy || ipapis?.is_proxy || freeip?.is_proxy || mDec?.proxied);
  const anyTor = Boolean(ipquery?.is_tor || ipapis?.is_tor || sfs?.torexit);

  if (anyDc) deduct(30, "Datacenter IP flagged (ipquery.io / ipapi.is / Monocle)");
  if (anyVpn) deduct(25, "VPN exit flagged (ipquery.io / ipapi.is / Monocle)");
  if (anyProxy) deduct(25, "Proxy detected (ipquery.io / ipapi.is / freeipapi.com / Monocle)");
  if (anyTor) deduct(40, "Tor exit detected");
  if (mDec?.anon) deduct(15, `Spur Monocle: Anonymizing IP (${mDec.service || "anon"})`);
  if (mDec?.rdp) deduct(20, "Spur Monocle: Remote Desktop (RDP) detected");
  if (ipapis?.is_abuser) deduct(20, "ipapi.is: Abuse History Flag");
  if (ipapis?.company_type === "hosting") deduct(15, "ipapi.is: Company type = hosting");
  if (typeof ipquery?.risk_score === "number" && ipquery.risk_score >= 50) {
    deduct(20, `ipquery.io elevated risk_score (${ipquery.risk_score}/100)`);
  }
  if (ipinfo?.anycast) deduct(15, "ipinfo.io: Anycast infrastructure IP");

  if (sfs?.ok && sfs.appears) {
    const pts = sfs.frequency >= 10 || sfs.confidence >= 60 ? 25 : 15;
    deduct(pts, `StopForumSpam abuse reports (freq=${sfs.frequency}, conf=${sfs.confidence}%)`);
  }

  if (ipqs?.configured && !ipqs?.error && typeof ipqs.fraud_score === "number") {
    if (ipqs.fraud_score >= 75) deduct(30, `IPQS High Fraud Score (${ipqs.fraud_score}/100)`);
    else if (ipqs.fraud_score >= 35) deduct(15, `IPQS Moderate Fraud Score (${ipqs.fraud_score}/100)`);
    if (ipqs.proxy || ipqs.vpn || ipqs.active_vpn || ipqs.tor) deduct(25, "IPQS Flagged Proxy/VPN/Tor");
    if (ipqs.recent_abuse || ipqs.bot_status || ipqs.frequent_abuser || ipqs.high_risk_attacks) deduct(20, "IPQS Recent/Frequent Abuse or Bot");
    if (ipqs.abuse_velocity === "high") deduct(20, "IPQS High Abuse Velocity");
    else if (ipqs.abuse_velocity === "medium") deduct(10, "IPQS Medium Abuse Velocity");
    if (ipqs.shared_connection) deduct(10, "IPQS Shared IP / Proxy Pool");
  }

  if (spur?.configured && !spur?.error) {
    if ((spur.proxies || []).length > 0 || (spur.tunnels || []).length > 0) {
      deduct(35, `Spur.us Proxy/VPN Tunnel (${[...(spur.proxies || []), ...(spur.tunnels || [])].slice(0, 3).join(", ")})`);
    }
    if ((spur.risks || []).length > 0) {
      deduct(20, `Spur.us Risk Signals (${spur.risks.join(", ")})`);
    }
  }

  if (hostingHits.length > 0 && !(ipapis && ipapis.company_type === "isp" && !anyDc)) {
    deduct(20, `Hosting/Cloud keywords in ISP/Org (${hostingHits.slice(0, 4).join(", ")})`);
  }

  // Country disagreement check across active providers + edge geo
  const countries = new Set();
  for (const p of providers) {
    if (p.ok && p.country_code) countries.add(String(p.country_code).toUpperCase());
  }
  if (vercelGeo?.country_code) countries.add(String(vercelGeo.country_code).toUpperCase());
  const countryDisagreement = countries.size > 1;
  if (countryDisagreement) deduct(10, `Country mismatch across IP feeds (${Array.from(countries).join(" vs ")})`);

  if (headerLeaks.length > 0) deduct(15, `Transparent Proxy HTTP Headers (${headerLeaks.join(", ")})`);

  let classification = "Unknown / Insufficient Data";
  if (score >= 85 && ((ipquery && !anyDc && !anyVpn && !anyProxy && !anyTor) || ipapis?.company_type === "isp" || residentialHits.length > 0)) {
    classification = geo?.is_mobile ? "Clean Mobile / Carrier IP" : "Clean Residential / ISP";
  } else if (score >= 80) {
    classification = "Likely Clean / Low Risk";
  } else if (score >= 55) {
    classification = "Suspicious / Mixed Signals";
  } else {
    classification = "High Risk (Datacenter / VPN / Proxy)";
  }

  return {
    ip_purity_score: score,
    ip_classification: classification,
    country_consensus: Array.from(countries),
    country_disagreement: countryDisagreement,
    risk_flags: flags,
  };
}

async function readJsonBodySafe(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  if (req.method !== "POST" || typeof req.on !== "function") return {};
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total <= 65_536) chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}

export async function inspectRequest(req) {
  const headers = req.headers || {};
  const body = await readJsonBodySafe(req);
  let queryIp = req.query?.ip || "";
  if (!queryIp && req.url && String(req.url).includes("?")) {
    try {
      const u = new URL(req.url, "http://127.0.0.1");
      queryIp = u.searchParams.get("ip") || "";
    } catch {}
  }

  let clientIp = isValidPublicIp(String(queryIp).trim()) ? String(queryIp).trim() : extractClientIp(req);
  const manualTarget = Boolean(queryIp && isValidPublicIp(String(queryIp).trim()));

  // Query 5 free multi-source IP providers in parallel (using ipquery.io + ipapi.is + ipwho.is + ipinfo.io + freeipapi.com)
  const ipqueryUrl = clientIp ? `https://api.ipquery.io/${encodeURIComponent(clientIp)}` : "https://api.ipquery.io/?format=json";
  const ipapiUrl = clientIp ? `https://api.ipapi.is/?q=${encodeURIComponent(clientIp)}` : "https://api.ipapi.is/";
  const ipwhoUrl = clientIp ? `https://ipwho.is/${encodeURIComponent(clientIp)}` : "https://ipwho.is/";
  const ipinfoUrl = clientIp ? `https://ipinfo.io/${encodeURIComponent(clientIp)}/json` : "https://ipinfo.io/json";
  const freeipUrl = clientIp ? `https://freeipapi.com/api/json/${encodeURIComponent(clientIp)}` : "https://freeipapi.com/api/json";

  const [rIpquery, rIpapi, rIpwho, rIpinfo, rFreeip] = await Promise.all([
    fetchJsonSafe(ipqueryUrl, 5500),
    fetchJsonSafe(ipapiUrl, 5500),
    fetchJsonSafe(ipwhoUrl, 5500),
    fetchJsonSafe(ipinfoUrl, 5500),
    fetchJsonSafe(freeipUrl, 5500),
  ]);

  const providers = [];

  if (rIpquery.ok && rIpquery.data && rIpquery.data.ip) {
    const d = rIpquery.data;
    providers.push({
      source: "ipquery.io",
      ok: true,
      ip: d.ip,
      country_code: d.location?.country_code || "",
      country: d.location?.country || "",
      region: d.location?.state || "",
      city: d.location?.city || "",
      timezone: d.location?.timezone || "",
      asn: d.isp?.asn || "",
      isp: d.isp?.isp || d.isp?.org || "",
      org: d.isp?.org || "",
      is_datacenter: Boolean(d.risk?.is_datacenter),
      is_vpn: Boolean(d.risk?.is_vpn),
      is_proxy: Boolean(d.risk?.is_proxy),
      is_tor: Boolean(d.risk?.is_tor),
      is_mobile: Boolean(d.risk?.is_mobile),
      risk_score: typeof d.risk?.risk_score === "number" ? d.risk.risk_score : null,
    });
  } else {
    providers.push({ source: "ipquery.io", ok: false, error: rIpquery.error || `HTTP ${rIpquery.status || "?"}` });
  }

  if (rIpapi.ok && rIpapi.data && rIpapi.data.ip && !rIpapi.data.error) {
    const d = rIpapi.data;
    const compIsObj = d.company && typeof d.company === "object";
    const asnIsObj = d.asn && typeof d.asn === "object";
    const asnStr = asnIsObj ? (d.asn.asn ? `AS${d.asn.asn}` : "") : String(d.asn || "").match(/^(AS\d+)/)?.[1] || "";
    const asnOrg = asnIsObj ? (d.asn.org || "") : String(d.asn || "").replace(/^AS\d+\s*/, "");
    providers.push({
      source: "ipapi.is",
      ok: true,
      ip: d.ip,
      hostname: d.hostname || "",
      country_code: d.location?.country_code || "",
      country: d.location?.country || d.country || "",
      region: d.location?.state || d.region || "",
      city: d.location?.city || d.city || "",
      timezone: d.location?.timezone || d.timezone || "",
      asn: asnStr,
      isp: (compIsObj ? d.company.name : d.company) || asnOrg,
      org: asnOrg,
      company_type: compIsObj ? (d.company.type || "") : "",
      asn_type: asnIsObj ? (d.asn.type || "") : "",
      is_datacenter: typeof d.is_datacenter === "boolean" ? d.is_datacenter : undefined,
      is_vpn: typeof d.is_vpn === "boolean" ? d.is_vpn : undefined,
      is_proxy: typeof d.is_proxy === "boolean" ? d.is_proxy : undefined,
      is_tor: typeof d.is_tor === "boolean" ? d.is_tor : undefined,
      is_abuser: typeof d.is_abuser === "boolean" ? d.is_abuser : undefined,
      is_mobile: typeof d.is_mobile === "boolean" ? d.is_mobile : undefined,
      datacenter_name: d.datacenter?.datacenter || "",
    });
  } else {
    providers.push({ source: "ipapi.is", ok: false, error: rIpapi.error || `HTTP ${rIpapi.status || "?"}` });
  }

  if (rIpwho.ok && rIpwho.data && rIpwho.data.success !== false && rIpwho.data.ip) {
    const d = rIpwho.data;
    providers.push({
      source: "ipwho.is",
      ok: true,
      ip: d.ip,
      country_code: d.country_code || "",
      country: d.country || "",
      region: d.region || "",
      city: d.city || "",
      timezone: d.timezone?.id || "",
      utc_offset_sec: typeof d.timezone?.offset === "number" ? d.timezone.offset : null,
      asn: d.connection?.asn ? `AS${d.connection.asn}` : "",
      isp: d.connection?.isp || "",
      org: d.connection?.org || "",
      domain: d.connection?.domain || "",
    });
  } else {
    providers.push({ source: "ipwho.is", ok: false, error: rIpwho.data?.message || rIpwho.error || `HTTP ${rIpwho.status || "?"}` });
  }

  if (rIpinfo.ok && rIpinfo.data && rIpinfo.data.ip && !rIpinfo.data.error) {
    const d = rIpinfo.data;
    const m = String(d.org || "").match(/^(AS\d+)\s*(.*)/);
    providers.push({
      source: "ipinfo.io",
      ok: true,
      ip: d.ip,
      hostname: d.hostname || "",
      anycast: Boolean(d.anycast),
      country_code: d.country || "",
      country: d.country || "",
      region: d.region || "",
      city: d.city || "",
      timezone: d.timezone || "",
      asn: m ? m[1] : "",
      isp: m ? m[2] : d.org || "",
      org: d.org || "",
    });
  } else {
    providers.push({ source: "ipinfo.io", ok: false, error: rIpinfo.error || `HTTP ${rIpinfo.status || "?"}` });
  }

  if (rFreeip.ok && rFreeip.data && rFreeip.data.ipAddress) {
    const d = rFreeip.data;
    providers.push({
      source: "freeipapi.com",
      ok: true,
      ip: d.ipAddress,
      country_code: d.countryCode || "",
      country: d.countryName || "",
      region: d.regionName || "",
      city: d.cityName || "",
      asn: d.asn ? `AS${d.asn}` : "",
      isp: d.asnOrganization || "",
      org: d.asnOrganization || "",
      is_proxy: Boolean(d.isProxy),
    });
  } else {
    providers.push({ source: "freeipapi.com", ok: false, error: rFreeip.error || `HTTP ${rFreeip.status || "?"}` });
  }

  const pIpquery = providers.find((p) => p.source === "ipquery.io" && p.ok);
  const pIpapi = providers.find((p) => p.source === "ipapi.is" && p.ok);
  const pIpwho = providers.find((p) => p.source === "ipwho.is" && p.ok);
  const pIpinfo = providers.find((p) => p.source === "ipinfo.io" && p.ok);
  const pFreeip = providers.find((p) => p.source === "freeipapi.com" && p.ok);
  const primary = pIpquery || pIpwho || pIpapi || pIpinfo || pFreeip || {};

  const effectiveIp = clientIp || primary.ip || "Unknown";

  const vercelGeo = manualTarget
    ? {}
    : {
        country_code: headers["x-vercel-ip-country"] || "",
        region: headers["x-vercel-ip-country-region"] || "",
        city: headers["x-vercel-ip-city"] ? decodeURIComponent(String(headers["x-vercel-ip-city"])) : "",
        timezone: headers["x-vercel-ip-timezone"] || "",
      };

  const geo = {
    source: primary.source || (vercelGeo.country_code ? "vercel-edge" : "none"),
    ip: effectiveIp,
    hostname: pIpapi?.hostname || pIpinfo?.hostname || "",
    anycast: Boolean(pIpinfo?.anycast),
    country_code: pIpquery?.country_code || pIpwho?.country_code || pIpinfo?.country_code || pIpapi?.country_code || pFreeip?.country_code || vercelGeo.country_code || "",
    country: primary.country || "",
    region: primary.region || vercelGeo.region || "",
    city: primary.city || vercelGeo.city || "",
    timezone: pIpquery?.timezone || pIpwho?.timezone || pIpapi?.timezone || pIpinfo?.timezone || vercelGeo.timezone || "",
    asn: pIpquery?.asn || pIpapi?.asn || pIpwho?.asn || pIpinfo?.asn || pFreeip?.asn || "",
    isp: pIpquery?.isp || pIpapi?.isp || pIpwho?.isp || pIpinfo?.isp || pFreeip?.isp || "",
    org: pIpquery?.org || pIpapi?.org || pIpwho?.org || pIpinfo?.org || pFreeip?.org || "",
    company_type: pIpapi?.company_type || pIpapi?.asn_type || "",
    is_mobile: Boolean(pIpquery?.is_mobile || pIpapi?.is_mobile),
    is_datacenter: Boolean(pIpquery?.is_datacenter || pIpapi?.is_datacenter),
    is_vpn: Boolean(pIpquery?.is_vpn || pIpapi?.is_vpn),
    is_proxy: Boolean(pIpquery?.is_proxy || pIpapi?.is_proxy || pFreeip?.is_proxy),
    is_tor: Boolean(pIpquery?.is_tor || pIpapi?.is_tor),
    is_abuser: Boolean(pIpapi?.is_abuser),
    ipquery_risk_score: pIpquery?.risk_score ?? null,
  };

  // Optional IPQualityScore check (with strictness + abuse_velocity + shared_connection)
  const ipqsKey = String(headers["x-ipqs-key"] || process.env.IPQS_API_KEY || "").trim();
  let ipqs = { configured: Boolean(ipqsKey) };
  if (ipqsKey && effectiveIp !== "Unknown") {
    const ipqsUrl = `https://www.ipqualityscore.com/api/json/ip/${encodeURIComponent(ipqsKey)}/${encodeURIComponent(effectiveIp)}?strictness=1&allow_public_access_points=true&fast=false&lighter_penalties=false`;
    const ri = await fetchJsonSafe(ipqsUrl, 6000);
    if (ri.ok && ri.data?.success) {
      const d = ri.data;
      ipqs = {
        configured: true,
        source: "ipqualityscore.com",
        fraud_score: d.fraud_score,
        proxy: Boolean(d.proxy),
        vpn: Boolean(d.vpn),
        tor: Boolean(d.tor),
        active_vpn: Boolean(d.active_vpn),
        active_tor: Boolean(d.active_tor),
        recent_abuse: Boolean(d.recent_abuse),
        frequent_abuser: Boolean(d.frequent_abuser),
        high_risk_attacks: Boolean(d.high_risk_attacks),
        shared_connection: Boolean(d.shared_connection),
        dynamic_connection: Boolean(d.dynamic_connection),
        bot_status: Boolean(d.bot_status),
        is_crawler: Boolean(d.is_crawler),
        mobile: Boolean(d.mobile),
        connection_type: d.connection_type || "",
        abuse_velocity: d.abuse_velocity || "",
        isp: d.ISP || "",
        organization: d.organization || "",
        asn: d.ASN || "",
        timezone: d.timezone || "",
        country_code: d.country_code || "",
      };
    } else {
      ipqs = { configured: true, error: ri.data?.message || ri.error || `HTTP ${ri.status || "?"}` };
    }
  }

  // Free StopForumSpam IP abuse/velocity/Tor lookup
  let sfs = { ok: false };
  if (effectiveIp && effectiveIp !== "Unknown") {
    const rs = await fetchJsonSafe(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(effectiveIp)}&json`, 5000);
    if (rs.ok && rs.data?.success === 1 && rs.data?.ip) {
      const d = rs.data.ip;
      sfs = {
        ok: true,
        source: "stopforumspam.org",
        appears: Boolean(d.appears),
        frequency: Number(d.frequency || 0),
        confidence: Number(d.confidence || 0),
        lastseen: d.lastseen || "",
        torexit: Boolean(d.torexit),
      };
      providers.push({
        source: "stopforumspam.org",
        ok: true,
        country_code: String(d.country || "").toUpperCase(),
        asn: d.asn ? `AS${d.asn}` : "",
        isp: d.appears ? `Abuse Reports: ${d.frequency} (${d.confidence}%)` : "Clean (0 spam/abuse reports)",
        is_tor: Boolean(d.torexit),
        is_abuser: Boolean(d.appears),
      });
    } else {
      sfs = { ok: false, error: rs.error || `HTTP ${rs.status || "?"}` };
    }
  }

  // Optional Spur.us Context API check when SPUR_API_TOKEN or x-spur-token is provided
  const spurToken = String(headers["x-spur-token"] || process.env.SPUR_API_TOKEN || "").trim();
  let spur = { configured: Boolean(spurToken) };
  if (spurToken && effectiveIp && effectiveIp !== "Unknown") {
    try {
      const ac = new AbortController();
      const t = setTimeout(() => ac.abort(), 5500);
      const rSp = await fetch(`https://api.spur.us/v2/context/${encodeURIComponent(effectiveIp)}`, {
        signal: ac.signal,
        headers: { Token: spurToken, Accept: "application/json" },
      }).finally(() => clearTimeout(t));
      if (rSp.ok) {
        const d = await rSp.json();
        spur = {
          configured: true,
          source: "spur.us",
          risks: Array.isArray(d.risks) ? d.risks : [],
          proxies: Array.isArray(d.client?.proxies) ? d.client.proxies : [],
          behaviors: Array.isArray(d.client?.behaviors) ? d.client.behaviors : [],
          tunnels: Array.isArray(d.tunnels) ? d.tunnels.map((x) => x.operator || x.type).filter(Boolean) : [],
          client_count: d.client?.count ?? null,
          concentration: d.client?.concentration?.city || "",
        };
      } else {
        spur = { configured: true, error: `HTTP ${rSp.status}` };
      }
    } catch (err) {
      spur = { configured: true, error: String(err?.message || err) };
    }
  }

  // Optional Spur Monocle Publishable Token & Secret Key Decrypt API
  const monocleSiteToken = String(process.env.SPUR_MONOCLE_SITE_TOKEN || "").trim();
  const monocleSecret = String(headers["x-monocle-secret"] || process.env.SPUR_MONOCLE_SECRET_KEY || "").trim();
  const monocleAssessment = String(body?.monocle_assessment || headers["x-monocle-assessment"] || "").trim();
  let monocle = {
    site_token_configured: Boolean(monocleSiteToken),
    site_token: monocleSiteToken || "",
    secret_configured: Boolean(monocleSecret),
    assessment_received: Boolean(monocleAssessment),
    decrypted: null,
  };
  if (monocleSecret && monocleAssessment) {
    try {
      const ac = new AbortController();
      const t = setTimeout(() => ac.abort(), 5500);
      const rMc = await fetch("https://decrypt.mcl.spur.us/api/v1/assessment", {
        method: "POST",
        signal: ac.signal,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          TOKEN: monocleSecret,
        },
        body: monocleAssessment,
      }).finally(() => clearTimeout(t));
      if (rMc.ok) {
        const d = await rMc.json();
        monocle.decrypted = {
          ip: d.ip || "",
          cc: d.cc || "",
          vpn: Boolean(d.vpn),
          proxied: Boolean(d.proxied),
          anon: Boolean(d.anon),
          dch: Boolean(d.dch),
          rdp: Boolean(d.rdp),
          service: d.service || "",
          complete: Boolean(d.complete),
          ai_agentic: Boolean(d.ai_agentic),
          ai_crawling: Boolean(d.ai_crawling),
          ai_operator: d.ai_operator || "",
        };
      } else {
        monocle.error = `HTTP ${rMc.status}`;
      }
    } catch (err) {
      monocle.error = String(err?.message || err);
    }
  }

  // Detect transparent proxy headers
  const proxyLeakHeaderNames = ["via", "x-proxy-id", "proxy-connection", "x-bluecoat-via"];
  const headerLeaks = proxyLeakHeaderNames.filter((h) => Boolean(headers[h]));
  const xffParts = typeof headers["x-forwarded-for"] === "string"
    ? headers["x-forwarded-for"].split(",").map((s) => s.trim()).filter(Boolean)
    : [];
  const xffMulti = xffParts.filter((ip) => isValidPublicIp(ip));
  if (xffMulti.length > 2) headerLeaks.push(`multi-hop-xff(${xffMulti.length})`);

  const ispCorpus = providers.filter((p) => p.ok).map((p) => `${p.isp} ${p.org} ${p.asn}`).join(" ");
  const hostingHits = detectHostingSignals(ispCorpus, ipqs.isp, ipqs.organization);
  const residentialHits = detectResidentialSignals(ispCorpus, ipqs.isp, ipqs.organization);
  const networkRisk = summarizeNetworkRisk({
    providers,
    geo,
    vercelGeo,
    ipqs,
    spur,
    monocle,
    sfs,
    hostingHits,
    residentialHits,
    headerLeaks,
  });

  return {
    timestamp_utc: new Date().toISOString(),
    manual_ip_target: manualTarget,
    client_ip: effectiveIp,
    geo,
    providers,
    network_risk: networkRisk,
    hosting_keyword_hits: hostingHits,
    residential_keyword_hits: residentialHits,
    header_leaks: headerLeaks,
    stopforumspam: sfs,
    spur,
    monocle,
    ipqs,
    http_headers: {
      user_agent: headers["user-agent"] || "",
      accept_language: headers["accept-language"] || "",
      sec_ch_ua: headers["sec-ch-ua"] || "",
      sec_ch_ua_platform: headers["sec-ch-ua-platform"] || "",
      sec_ch_ua_mobile: headers["sec-ch-ua-mobile"] || "",
      sec_ch_ua_arch: headers["sec-ch-ua-arch"] || "",
      sec_ch_ua_bitness: headers["sec-ch-ua-bitness"] || "",
    },
  };
}

export default async function handler(req, res) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader(
    "Accept-CH",
    "Sec-CH-UA, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Mobile, Sec-CH-UA-Model, Sec-CH-UA-Arch, Sec-CH-UA-Bitness"
  );
  try {
    const payload = await inspectRequest(req);
    res.statusCode = 200;
    res.end(JSON.stringify(payload, null, 2));
  } catch (err) {
    res.statusCode = 500;
    res.end(JSON.stringify({ error: String(err?.message || err) }));
  }
}
