/**
 * Client-side fingerprint, cross-context consistency & anti-bot detector.
 * Combines techniques from fpscanner, @profullstack/browser-fingerprint, and one-ip.
 */

export const SIGNATURE_FONTS = {
  windows: ["Segoe UI", "Consolas", "Calibri", "Cambria", "Bahnschrift", "MS Sans Serif"],
  macos: ["SF Pro Text", "Menlo", "Monaco", "Helvetica Neue", "Apple Color Emoji"],
  linux: ["Ubuntu", "DejaVu Sans", "Liberation Sans", "Cantarell", "Noto Sans"],
  android: ["Roboto", "Noto Sans", "Droid Sans"],
};

export async function sha256Hex(text, hexLen = 16) {
  try {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
    const full = Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return full.slice(0, hexLen);
  } catch {
    return String(text?.length || 0);
  }
}

export function detectInstalledFonts() {
  const baseFonts = ["monospace", "sans-serif", "serif"];
  const probeStr = "mmmmmmmmmmlli10OQWw@#&";
  const span = document.createElement("span");
  span.style.cssText =
    "position:absolute;left:-9999px;top:-9999px;font-size:48px;line-height:normal;visibility:hidden;";
  span.textContent = probeStr;
  document.body.appendChild(span);

  const baseline = {};
  for (const bf of baseFonts) {
    span.style.fontFamily = bf;
    baseline[bf] = `${span.offsetWidth}x${span.offsetHeight}`;
  }

  const allFonts = Array.from(new Set(Object.values(SIGNATURE_FONTS).flat()));
  const found = {};
  const matchedList = [];
  for (const font of allFonts) {
    let matched = false;
    for (const bf of baseFonts) {
      span.style.fontFamily = `'${font}', ${bf}`;
      const dim = `${span.offsetWidth}x${span.offsetHeight}`;
      if (dim !== baseline[bf]) {
        matched = true;
        break;
      }
    }
    found[font] = matched;
    if (matched) matchedList.push(font);
  }
  span.remove();

  const groupCounts = {};
  for (const [osName, list] of Object.entries(SIGNATURE_FONTS)) {
    groupCounts[osName] = list.filter((f) => found[f]).length;
  }
  return { found, matched_list: matchedList, group_counts: groupCounts };
}

export async function getWebGLAndWebGPU() {
  const result = {
    supported: false,
    vendor: "",
    renderer: "",
    params_hash: "",
    extensions_count: 0,
    max_texture_size: null,
    webgpu: { supported: false, vendor: "", architecture: "", device: "", description: "" },
  };
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (gl) {
      result.supported = true;
      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      result.vendor = String((dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR)) || "");
      result.renderer = String((dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) || "");
      result.max_texture_size = gl.getParameter(gl.MAX_TEXTURE_SIZE);
      const exts = gl.getSupportedExtensions() || [];
      result.extensions_count = exts.length;
      const paramIds = [
        gl.MAX_TEXTURE_SIZE,
        gl.MAX_RENDERBUFFER_SIZE,
        gl.MAX_VERTEX_ATTRIBS,
        gl.MAX_VERTEX_UNIFORM_VECTORS,
        gl.MAX_FRAGMENT_UNIFORM_VECTORS,
        gl.MAX_VARYING_VECTORS,
        gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS,
      ].map((id) => String(gl.getParameter(id)));
      result.params_hash = await sha256Hex(`${paramIds.join(";")}|${exts.slice().sort().join(",")}`, 12);
    }
  } catch (err) {
    result.error = String(err);
  }

  if (typeof navigator !== "undefined" && "gpu" in navigator && navigator.gpu?.requestAdapter) {
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (adapter?.info) {
        result.webgpu = {
          supported: true,
          vendor: String(adapter.info.vendor || ""),
          architecture: String(adapter.info.architecture || ""),
          device: String(adapter.info.device || ""),
          description: String(adapter.info.description || ""),
        };
      }
    } catch {}
  }
  return result;
}

function drawFingerprintCanvas() {
  const c = document.createElement("canvas");
  c.width = 260;
  c.height = 70;
  const ctx = c.getContext("2d");
  if (!ctx) return "";
  ctx.textBaseline = "alphabetic";
  ctx.fillStyle = "#f60";
  ctx.fillRect(110, 1, 62, 20);
  ctx.fillStyle = "#069";
  ctx.font = "14px Arial, sans-serif";
  ctx.fillText("Cwm fjordbank glyphs! \ud83c\udf93", 4, 22);
  ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
  ctx.fillText("Cwm fjordbank glyphs! \ud83c\udf93", 6, 44);
  ctx.globalCompositeOperation = "multiply";
  ctx.fillStyle = "rgb(255,0,255)";
  ctx.beginPath();
  ctx.arc(205, 34, 20, 0, Math.PI * 2);
  ctx.fill();
  return c.toDataURL();
}

function detectCanvasPixelTampering() {
  return new Promise((resolve) => {
    try {
      const img = new Image();
      const canvas = document.createElement("canvas");
      canvas.width = 1;
      canvas.height = 1;
      const ctx = canvas.getContext("2d");
      if (!ctx) return resolve(false);
      img.onload = () => {
        ctx.drawImage(img, 0, 0);
        const px = ctx.getImageData(0, 0, 1, 1).data;
        const zeroCount = Array.from(px).filter((x) => x === 0).length;
        resolve(zeroCount !== 4);
      };
      img.onerror = () => resolve(false);
      img.src =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVQYV2NgAAIAAAUAAarVyFEAAAAASUVORK5CYII=";
    } catch {
      resolve(false);
    }
  });
}

export async function collectCanvasSignals() {
  const a = drawFingerprintCanvas();
  const b = drawFingerprintCanvas();
  const [hash1, hash2, pixelTampered] = await Promise.all([
    sha256Hex(a, 12),
    sha256Hex(b, 12),
    detectCanvasPixelTampering(),
  ]);
  return {
    stable_across_renders: Boolean(a) && a === b,
    pixel_tampered: pixelTampered,
    hash_1: hash1,
    hash_2: hash2,
    preview_data_url: a || "",
  };
}

export async function collectAudioSignal(timeoutMs = 1200) {
  const Ctx = globalThis.OfflineAudioContext || globalThis.webkitOfflineAudioContext;
  if (!Ctx) return { supported: false, hash: null, waveform: [] };
  try {
    const ctx = new Ctx(1, 5000, 44100);
    const osc = ctx.createOscillator();
    osc.type = "triangle";
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50;
    comp.knee.value = 40;
    comp.ratio.value = 12;
    comp.attack.value = 0;
    comp.release.value = 0.25;
    osc.connect(comp);
    comp.connect(ctx.destination);
    osc.start(0);
    const rendered = await Promise.race([
      ctx.startRendering(),
      new Promise((resolve) => setTimeout(() => resolve(null), timeoutMs)),
    ]);
    if (!rendered) return { supported: true, hash: null, waveform: [], timed_out: true };
    const data = rendered.getChannelData(0);
    let sum = 0;
    for (let i = 4500; i < 5000; i++) sum += Math.abs(data[i]);
    const buckets = 24;
    const sliceLen = Math.floor(500 / buckets);
    const rawPeaks = [];
    for (let b = 0; b < buckets; b++) {
      let peak = 0;
      const start = 4500 + b * sliceLen;
      for (let j = start; j < start + sliceLen && j < 5000; j++) {
        const v = Math.abs(data[j]);
        if (v > peak) peak = v;
      }
      rawPeaks.push(peak);
    }
    const maxPeak = Math.max(...rawPeaks, 1e-6);
    const waveform = rawPeaks.map((v) => Math.max(8, Math.round((v / maxPeak) * 100)));
    return { supported: true, hash: sum.toFixed(6), waveform };
  } catch (err) {
    return { supported: false, error: String(err), hash: null, waveform: [] };
  }
}

export function collectIframeContext() {
  const res = { ok: false, webdriver: null, user_agent: null, platform: null, hardware_concurrency: null, device_memory: null, language: null };
  const frame = document.createElement("iframe");
  let appended = false;
  try {
    frame.style.display = "none";
    frame.src = "about:blank";
    document.body.appendChild(frame);
    appended = true;
    const nav = frame.contentWindow?.navigator;
    if (nav) {
      res.ok = true;
      res.webdriver = Boolean(nav.webdriver);
      res.user_agent = nav.userAgent || null;
      res.platform = nav.platform || null;
      res.hardware_concurrency = nav.hardwareConcurrency ?? null;
      res.device_memory = nav.deviceMemory ?? null;
      res.language = nav.language || null;
    }
  } catch (err) {
    res.error = String(err);
  } finally {
    if (appended) {
      try {
        frame.remove();
      } catch {}
    }
  }
  return res;
}

export function collectWorkerContext(timeoutMs = 1800) {
  return new Promise((resolve) => {
    const fallback = { ok: false, webdriver: null, user_agent: null, platform: null, hardware_concurrency: null, device_memory: null, webgl_vendor: null, webgl_renderer: null };
    if (typeof Worker === "undefined" || typeof Blob === "undefined") return resolve(fallback);
    let worker = null;
    let url = null;
    let timer = null;
    const finish = (data) => {
      if (timer) clearTimeout(timer);
      try { if (worker) worker.terminate(); } catch {}
      try { if (url) URL.revokeObjectURL(url); } catch {}
      resolve(data);
    };
    try {
      const code = `
        var out = { ok: true, webdriver: Boolean(navigator.webdriver), user_agent: navigator.userAgent || null, platform: navigator.platform || null, hardware_concurrency: navigator.hardwareConcurrency ?? null, device_memory: navigator.deviceMemory ?? null, webgl_vendor: null, webgl_renderer: null };
        try {
          if (typeof OffscreenCanvas !== 'undefined' && navigator.userAgent.indexOf('Firefox') === -1) {
            var c = new OffscreenCanvas(1, 1);
            var gl = c.getContext('webgl');
            if (gl) {
              var ext = gl.getExtension('WEBGL_debug_renderer_info');
              if (ext) {
                out.webgl_vendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || null;
                out.webgl_renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || null;
              }
            }
          }
        } catch (e) {}
        self.postMessage(out);
      `;
      url = URL.createObjectURL(new Blob([code], { type: "application/javascript" }));
      worker = new Worker(url);
      timer = setTimeout(() => finish({ ...fallback, timed_out: true }), timeoutMs);
      worker.onmessage = (ev) => finish(ev.data || fallback);
      worker.onerror = () => finish(fallback);
    } catch {
      finish(fallback);
    }
  });
}

function detectCDP() {
  const original = Error.prepareStackTrace;
  try {
    let accessed = false;
    Error.prepareStackTrace = function (...args) {
      accessed = true;
      return typeof original === "function" ? original.apply(this, args) : String(args[0] || "");
    };
    const err = new Error("");
    console.debug(err);
    return accessed;
  } catch {
    return false;
  } finally {
    Error.prepareStackTrace = original;
  }
}

function detectWebdriverWritable() {
  try {
    const nav = window.navigator;
    if (!nav.webdriver && !Object.prototype.hasOwnProperty.call(nav, "webdriver")) {
      nav.webdriver = 1;
      const writable = nav.webdriver === 1;
      try { delete nav.webdriver; } catch {}
      return writable;
    }
    return Boolean(nav.webdriver);
  } catch {
    return false;
  }
}

function detectNavigatorTampering() {
  const props = ["webdriver", "platform", "language", "languages", "hardwareConcurrency", "deviceMemory", "userAgent"];
  const ownOverrides = [];
  const protoValueLeaks = [];
  const proto = Object.getPrototypeOf(navigator);
  for (const prop of props) {
    if (Object.prototype.hasOwnProperty.call(navigator, prop)) {
      ownOverrides.push(prop);
    }
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, prop) : null;
    if (desc && "value" in desc) {
      protoValueLeaks.push(prop);
    }
  }
  return { own_overrides: ownOverrides, proto_value_leaks: protoValueLeaks };
}

export function collectAutomationSignals() {
  const seleniumKeys = [
    "__driver_evaluate", "__webdriver_evaluate", "__selenium_evaluate", "__fxdriver_evaluate",
    "__driver_unwrapped", "__webdriver_unwrapped", "__selenium_unwrapped", "__fxdriver_unwrapped",
    "_Selenium_IDE_Recorder", "_selenium", "calledSelenium", "$cdc_asdjflasutopfhvcZLmcfl_",
    "$chrome_asyncScriptInfo", "__$webdriverAsyncExecutor", "domAutomation",
    "domAutomationController", "__webdriver_script_fn", "_WEBDRIVER_ELEM_CACHE",
  ];
  const seleniumHits = seleniumKeys.filter((k) => k in window || k in document);
  const playwrightDetected = "__pwInitScripts" in window || "__playwright__binding__" in window;

  let pluginToStringOk = false;
  try {
    const s = Object.prototype.toString.call(navigator.plugins);
    pluginToStringOk = s === "[object PluginArray]" || s === "[object MSPluginsCollection]";
  } catch {}

  let etsl = null;
  try { etsl = eval.toString().length; } catch {}

  let hasToSource = false;
  try {
    throw "x";
  } catch (e) {
    hasToSource = typeof e.toSource === "function";
  }

  return {
    webdriver: Boolean(navigator.webdriver),
    webdriver_writable: detectWebdriverWritable(),
    cdp_runtime_enable: detectCDP(),
    playwright: playwrightDetected,
    selenium_hits: seleniumHits,
    etsl,
    has_to_source: hasToSource,
    has_chrome_object: "chrome" in window,
    is_brave: Boolean(navigator.brave),
    plugins_count: navigator.plugins?.length ?? 0,
    plugins_valid_proto: pluginToStringOk,
    navigator_tampering: detectNavigatorTampering(),
    headless_screen_800x600:
      (screen.width === 800 && screen.height === 600) ||
      (window.innerWidth === 800 && window.innerHeight === 600),
    outer_zero: window.outerWidth === 0 || window.outerHeight === 0,
  };
}

export async function checkWebRTC(timeoutMs = 2400) {
  if (typeof RTCPeerConnection === "undefined") return { supported: false, ips: [], candidate_types: [] };
  return new Promise((resolve) => {
    const ips = new Set();
    const types = new Set();
    let done = false;
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    const finish = () => {
      if (done) return;
      done = true;
      try { pc.close(); } catch {}
      resolve({ supported: true, ips: Array.from(ips), candidate_types: Array.from(types) });
    };
    pc.createDataChannel("probe");
    pc.onicecandidate = (ev) => {
      if (!ev.candidate) return finish();
      const cand = ev.candidate.candidate || "";
      const mType = cand.match(/\btyp\s+(\w+)/);
      if (mType) types.add(mType[1]);
      const parts = cand.split(/\s+/);
      if (parts[4] && !parts[4].endsWith(".local")) ips.add(parts[4]);
    };
    pc.createOffer().then((off) => pc.setLocalDescription(off)).catch(finish);
    setTimeout(finish, timeoutMs);
  });
}

export async function collectAllClientSignals() {
  let uaData = null;
  if (navigator.userAgentData?.getHighEntropyValues) {
    try {
      uaData = await navigator.userAgentData.getHighEntropyValues([
        "architecture", "bitness", "brands", "mobile", "model", "platform", "platformVersion",
      ]);
    } catch {
      uaData = { platform: navigator.userAgentData.platform, mobile: navigator.userAgentData.mobile };
    }
  }

  const [webgl, canvasRes, audioRes, workerCtx, webrtcRes] = await Promise.all([
    getWebGLAndWebGPU(),
    collectCanvasSignals(),
    collectAudioSignal(),
    collectWorkerContext(),
    checkWebRTC(),
  ]);

  const iframeCtx = collectIframeContext();
  const fonts = detectInstalledFonts();
  const automation = collectAutomationSignals();

  const stableParts = [
    canvasRes.stable_across_renders && !canvasRes.pixel_tampered ? canvasRes.hash_1 : "noisy-canvas",
    webgl.vendor,
    webgl.renderer,
    webgl.params_hash,
    canvasRes.stable_across_renders ? audioRes.hash || "" : "noisy-audio",
    `${screen.width}x${screen.height}:${screen.colorDepth}`,
    Intl.DateTimeFormat().resolvedOptions().timeZone || "",
    (navigator.languages || []).join(","),
    navigator.platform || "",
    navigator.hardwareConcurrency || "",
    navigator.deviceMemory || "",
    fonts.matched_list.join(","),
  ];

  const confidence = !canvasRes.stable_across_renders || canvasRes.pixel_tampered
    ? "low"
    : automation.is_brave
      ? "medium"
      : "high";

  const visitorHash = await sha256Hex(stableParts.join("|"), 24);

  let speechVoices = 0;
  try {
    speechVoices = typeof speechSynthesis !== "undefined" ? (speechSynthesis.getVoices() || []).length : 0;
  } catch {}

  const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  const connectionInfo = conn ? `${conn.effectiveType || "?"} (${conn.rtt ?? "?"}ms rtt, ${conn.downlink ?? "?"}Mbps)` : "n/a";

  return {
    user_agent: navigator.userAgent,
    platform: navigator.platform,
    ua_data: uaData,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timezone_offset_min: new Date().getTimezoneOffset(),
    hardware_concurrency: navigator.hardwareConcurrency ?? null,
    device_memory_gb: navigator.deviceMemory ?? null,
    max_touch_points: navigator.maxTouchPoints ?? 0,
    speech_voices_count: speechVoices,
    connection_info: connectionInfo,
    screen: `${screen.width}x${screen.height} (avail ${screen.availWidth}x${screen.availHeight}, dpr=${window.devicePixelRatio})`,
    screen_raw: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      outerWidth: window.outerWidth,
      outerHeight: window.outerHeight,
    },
    fonts,
    webgl,
    canvas: canvasRes,
    audio: audioRes,
    automation,
    contexts: {
      iframe: iframeCtx,
      worker: workerCtx,
    },
    webrtc: webrtcRes,
    visitor_hash: visitorHash,
    fingerprint_confidence: confidence,
  };
}
