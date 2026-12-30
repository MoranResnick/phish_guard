/**
 * PhishGuard — Serverless Cloudflare Worker Backend
 *
 * Replaces the local FastAPI + Docker server with a free, always-on 24/7
 * Cloudflare Worker endpoint compatible with index.html / app-mobile/index.html.
 *
 * Endpoints:
 *   GET  /api/v1/health
 *   POST /api/v1/analyze-url   { "url": "https://example.com" }
 *
 * Optional Secrets / Environment Variables (configure in Cloudflare Dashboard):
 *   - API_ACCESS_KEY               (optional) If set, clients must send matching X-API-Key header
 *   - VIRUSTOTAL_API_KEY           (optional) Free key from virustotal.com
 *   - GOOGLE_SAFE_BROWSING_API_KEY (optional) Free key from Google Cloud Safe Browsing v4
 *   - URLSCAN_API_KEY              (optional) Free key from urlscan.io (verdict + cloud screenshot)
 *   - CLOUDFLARE_ACCOUNT_ID        (optional) Enables Cloudflare Browser Rendering JPEG screenshots
 *   - CLOUDFLARE_API_TOKEN         (optional) Token with "Browser Rendering - Edit" permission
 *
 * Zero external dependencies — can be pasted directly into Cloudflare Workers Dashboard.
 */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-API-Key",
  "Access-Control-Max-Age": "86400",
};

const BRAND_DOMAINS = {
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  google: ["google.com", "gmail.com", "accounts.google.com"],
  microsoft: ["microsoft.com", "live.com", "outlook.com"],
  amazon: ["amazon.com", "aws.amazon.com"],
  facebook: ["facebook.com", "fb.com"],
  netflix: ["netflix.com"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  gov: ["gov.il"],
  leumi: ["leumi.co.il"],
  hapoalim: ["bankhapoalim.co.il"],
  discount: ["discountbank.co.il"],
  mizrahi: ["mizrahi-tefahot.co.il"],
  israelpost: ["israelpost.co.il"],
  bit: ["bitpay.co.il"],
  paybox: ["payboxapp.com"],
};

const SUSPICIOUS_TLDS = new Set([
  "cc", "xyz", "tk", "ml", "ga", "cf", "top", "click", "icu", "buzz", "gq", "work", "link", "rest", "loan", "vip",
]);

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "rb.gy", "goo.gl", "shorturl.at",
]);

const TWO_PART_TLDS = new Set([
  "co.il", "gov.il", "org.il", "ac.il", "co.uk", "org.uk", "com.au", "co.nz", "co.za",
]);

const DECEPTIVE_PATH_RE = /(co\.ill?|gov\.il|com\.|paypal|appleid|verify|secure-login|update-payment|confirm-identity|israelpost|leumi|hapoalim)/i;

const TRUSTED_SELF_URLS = [
  "https://moranresnick.github.io/phish_guard",
];

const DANGEROUS_EXTENSIONS = [
  ".apk", ".exe", ".zip", ".rar", ".scr", ".msi", ".bat", ".ps1", ".dmg",
];

const SENSITIVE_HTTP_RE = /(login|signin|sign-in|pay|verify|bank|update|password|account|auth)/i;

const MESSAGE_SCAM_RULES = [
  {
    rule: "sms_urgency",
    re: /(ננעל|הושעה|יחסם|ייחסם|פעילות חריגה|אימות דחוף|עדכון פרטי|לחץ כאן|מיידי|תוך \d+ שעות|suspended|locked|unusual activity|verify your account|immediate action|within \d+ hours)/i,
    severity: "medium",
    description: "טקסט ההודעה כולל ניסוחי דחיפות או איום בחסימת חשבון.",
  },
  {
    rule: "sms_delivery_scam",
    re: /(דואר ישראל|חבילה|משלוח|מכס|תשלום סמלי|כתובת חסרה|usps|dhl|fedex|ups|parcel|redelivery|customs fee)/i,
    severity: "medium",
    description: "ההודעה מזכירה משלוח/חבילה ותשלום — דפוס נפוץ בהונאות SMS.",
  },
  {
    rule: "sms_otp_lure",
    re: /(קוד אימות|קוד חד פעמי|otp|passcode|pin|שלחו את הקוד|הזינו את הקוד)/i,
    severity: "high",
    description: "ההודעה מבקשת קוד אימות חד־פעמי — סכנה לגניבת גישה לחשבון.",
  },
  {
    rule: "sms_prize_refund",
    re: /(זכית|פרס|החזר כספי|מענק|ביטוח לאומי|רשות המסים|prize|winner|tax refund|claim your)/i,
    severity: "medium",
    description: "ההודעה מבטיחה זכייה, פרס או החזר כספי — פיתיון נפוץ לפישינג.",
  },
];

const CACHE_TTL_SECONDS = 900; // 15 minutes
const MAX_SCREENSHOT_BYTES = 2 * 1024 * 1024; // 2 MB cap to keep JSON responses fast

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "GET" && (path === "/api/v1/health" || path === "/health" || path === "/")) {
      return jsonResponse({
        status: "ok",
        service: "phishguard-cloudflare-worker",
        features: {
          virustotal: Boolean(env.VIRUSTOTAL_API_KEY),
          google_safe_browsing: Boolean(env.GOOGLE_SAFE_BROWSING_API_KEY),
          urlscan: Boolean(env.URLSCAN_API_KEY),
          cloudflare_screenshot: Boolean(env.CLOUDFLARE_ACCOUNT_ID && env.CLOUDFLARE_API_TOKEN),
          api_key_required: Boolean(env.API_ACCESS_KEY),
        },
      });
    }

    if (request.method === "POST" && path === "/api/v1/analyze-url") {
      // Optional X-API-Key authentication
      if (env.API_ACCESS_KEY) {
        const provided = (request.headers.get("X-API-Key") || "").trim();
        if (!provided || !timingSafeEqual(provided, env.API_ACCESS_KEY.trim())) {
          return jsonResponse({ detail: "Invalid or missing X-API-Key header." }, 401);
        }
      }

      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ detail: "Invalid JSON body." }, 422);
      }

      const validation = validateAndNormaliseUrl(body && body.url);
      if (validation.error) {
        return jsonResponse({ detail: validation.error }, 422);
      }

      const rawMessage = body && typeof body.message === "string" ? body.message.slice(0, 2000) : "";
      const messageFlags = analyzeMessageText(rawMessage);
      const cacheKey = buildCacheKey(validation.url, messageFlags);
      const cache = typeof caches !== "undefined" ? caches.default : null;

      if (cache && !isTrustedSelfUrl(validation.url)) {
        try {
          const cachedResp = await cache.match(cacheKey);
          if (cachedResp) {
            const cachedData = await cachedResp.json();
            return jsonResponse({ ...cachedData, cached: true }, 200);
          }
        } catch {}
      }

      const result = await analyseUrl(validation.url, env, messageFlags);

      if (cache && !isTrustedSelfUrl(validation.url) && result.decided_in_phase !== "local_browser_fallback") {
        const toCache = new Response(JSON.stringify(result), {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": `public, max-age=${CACHE_TTL_SECONDS}`,
          },
        });
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(cache.put(cacheKey, toCache));
        } else {
          await cache.put(cacheKey, toCache).catch(() => {});
        }
      }

      return jsonResponse(result, 200);
    }

    return jsonResponse({ detail: "Not Found" }, 404);
  },
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ── URL validation & SSRF protection ────────────────────────────────────────
function validateAndNormaliseUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    return { error: "Missing 'url' field." };
  }
  let candidate = raw.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    return { error: "Only http:// and https:// URLs are allowed." };
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { error: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { error: "Only http:// and https:// schemes are allowed." };
  }
  const host = parsed.hostname.toLowerCase();
  if (isBlockedHost(host)) {
    return { error: "Scanning local or private network addresses is blocked." };
  }
  return { url: parsed.toString() };
}

function isBlockedHost(host) {
  const clean = host.replace(/^\[|\]$/g, "");
  if (
    clean === "localhost" ||
    clean === "::1" ||
    clean === "0.0.0.0" ||
    clean.endsWith(".local") ||
    clean.endsWith(".internal")
  ) {
    return true;
  }
  // Private / reserved IPv4 checks
  const ipv4 = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

function isTrustedSelfUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname || "/";

  for (const trusted of TRUSTED_SELF_URLS) {
    const tp = new URL(trusted);
    const tHost = tp.hostname.toLowerCase();
    const tPath = (tp.pathname || "/").replace(/\/+$/, "");
    if (parsed.protocol === tp.protocol && host === tHost) {
      if (!tPath || path === tPath || path.startsWith(tPath + "/")) {
        return true;
      }
    }
  }
  return false;
}

function analyzeMessageText(message) {
  if (!message) return [];
  const flags = [];
  for (const item of MESSAGE_SCAM_RULES) {
    if (item.re.test(message)) {
      flags.push({
        rule: item.rule,
        description: item.description,
        severity: item.severity,
      });
    }
  }
  return flags;
}

function buildCacheKey(normalizedUrl, messageFlags) {
  const sig = messageFlags.map((f) => f.rule).sort().join(",");
  return new Request(
    `https://phishguard-cache.internal/v1?url=${encodeURIComponent(normalizedUrl)}&msg=${encodeURIComponent(sig)}`,
    { method: "GET" }
  );
}

// ── Main 3-phase pipeline ───────────────────────────────────────────────────
async function analyseUrl(targetUrl, env, messageFlags = []) {
  // Fast-path: PhishGuard's own official website/app URL
  if (isTrustedSelfUrl(targetUrl)) {
    return {
      request_id: crypto.randomUUID(),
      submitted_url: targetUrl,
      verdict: "Safe",
      confidence: 1.0,
      decided_in_phase: "static_api_check",
      threat_intel: [
        {
          provider: "phishguard_self",
          malicious: false,
          score: 0.0,
          raw: { detail: "Verified official PhishGuard app URL." },
          error: null,
        },
      ],
      dynamic: null,
      heuristic_flags: [],
      analysed_at: new Date().toISOString(),
    };
  }

  // Phase 1: Static Threat Intelligence (parallel, fail-open per provider)
  const [vtResult, gsbResult, urlscanResult] = await Promise.all([
    checkVirusTotal(targetUrl, env.VIRUSTOTAL_API_KEY),
    checkGoogleSafeBrowsing(targetUrl, env.GOOGLE_SAFE_BROWSING_API_KEY),
    checkUrlScan(targetUrl, env.URLSCAN_API_KEY),
  ]);

  const threatIntel = [vtResult.ti, gsbResult, urlscanResult.ti];
  const definitiveHits = threatIntel.filter((r) => r.malicious === true);
  const providersWithOpinion = threatIntel.filter((r) => r.malicious !== null && r.malicious !== undefined);

  // Run URL heuristics + SMS message indicators
  const heuristicFlags = [...runUrlHeuristics(targetUrl), ...messageFlags];

  // Phase 2: Cloud Screenshot (Cloudflare Browser Rendering preferred, else URLScan screenshot)
  let screenshotBase64 = null;
  let sandboxExecuted = false;
  let sandboxError = null;
  let finalUrl = urlscanResult.finalUrl || targetUrl;

  if (env.CLOUDFLARE_ACCOUNT_ID && env.CLOUDFLARE_API_TOKEN) {
    const cfShot = await captureCloudflareScreenshot(targetUrl, env.CLOUDFLARE_ACCOUNT_ID, env.CLOUDFLARE_API_TOKEN);
    if (cfShot.base64) {
      screenshotBase64 = cfShot.base64;
      sandboxExecuted = true;
    } else if (cfShot.error) {
      sandboxError = cfShot.error;
    }
  }

  if (!screenshotBase64 && urlscanResult.screenshotUrl) {
    const usShot = await fetchImageAsBase64(urlscanResult.screenshotUrl);
    if (usShot) {
      screenshotBase64 = usShot;
      sandboxExecuted = true;
    }
  }

  const dynamic = {
    sandbox_executed: sandboxExecuted,
    final_url: finalUrl,
    redirect_chain: finalUrl !== targetUrl ? [targetUrl, finalUrl] : [targetUrl],
    screenshot_base64: screenshotBase64,
    error: sandboxExecuted ? null : sandboxError,
  };

  // Phase 1 fast-path if threat-intel flagged malicious
  if (definitiveHits.length > 0) {
    const confidence = Math.min(
      0.7 + (definitiveHits.length / Math.max(providersWithOpinion.length, 1)) * 0.29,
      0.99
    );
    return {
      submitted_url: targetUrl,
      verdict: "phishing",
      confidence: Number(confidence.toFixed(2)),
      decided_in_phase: "static_api_check",
      threat_intel: threatIntel,
      dynamic,
      heuristic_flags: heuristicFlags,
    };
  }

  // Phase 3: Heuristic scoring
  const weights = { low: 1, medium: 3, high: 6, critical: 10 };
  const total = heuristicFlags.reduce((sum, f) => sum + (weights[f.severity] || 0), 0);

  if (total >= 5) {
    return {
      submitted_url: targetUrl,
      verdict: "phishing",
      confidence: Number(Math.min(0.6 + total * 0.04, 0.98).toFixed(2)),
      decided_in_phase: "heuristic_engine",
      threat_intel: threatIntel,
      dynamic,
      heuristic_flags: heuristicFlags,
    };
  }

  if (total > 0) {
    return {
      submitted_url: targetUrl,
      verdict: "suspicious",
      confidence: Number(Math.min(0.4 + total * 0.1, 0.78).toFixed(2)),
      decided_in_phase: "heuristic_engine",
      threat_intel: threatIntel,
      dynamic,
      heuristic_flags: heuristicFlags,
    };
  }

  const allClean = providersWithOpinion.length >= 2 && providersWithOpinion.every((r) => r.malicious === false);
  return {
    submitted_url: targetUrl,
    verdict: "safe",
    confidence: allClean ? 0.9 : 0.75,
    decided_in_phase: allClean ? "static_api_check" : "heuristic_engine",
    threat_intel: threatIntel,
    dynamic,
    heuristic_flags: heuristicFlags,
  };
}

// ── Threat Intelligence Providers ───────────────────────────────────────────
async function checkVirusTotal(targetUrl, apiKey) {
  if (!apiKey) {
    return { ti: { provider: "virustotal", malicious: null, score: 0, error: "API key not configured." } };
  }
  try {
    const urlId = toBase64Url(targetUrl);
    const resp = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { "x-apikey": apiKey },
    }, 8000);

    if (resp.status === 404) {
      return { ti: { provider: "virustotal", malicious: null, score: 0, error: null } };
    }
    if (!resp.ok) {
      return { ti: { provider: "virustotal", malicious: null, score: 0, error: `HTTP ${resp.status}` } };
    }
    const data = await resp.json();
    const stats = (data.data && data.data.attributes && data.data.attributes.last_analysis_stats) || {};
    const bad = (stats.malicious || 0) + (stats.suspicious || 0);
    const total = bad + (stats.harmless || 0) + (stats.undetected || 0);
    const score = total > 0 ? bad / total : 0;
    return {
      ti: {
        provider: "virustotal",
        malicious: (stats.malicious || 0) >= 2,
        score: Number(score.toFixed(4)),
        raw: { last_analysis_stats: stats },
        error: null,
      },
    };
  } catch (err) {
    return { ti: { provider: "virustotal", malicious: null, score: 0, error: String(err.message || err) } };
  }
}

async function checkGoogleSafeBrowsing(targetUrl, apiKey) {
  if (!apiKey) {
    return { provider: "google_safe_browsing", malicious: null, score: 0, error: "API key not configured." };
  }
  try {
    const resp = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "phishguard-worker", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      },
      8000
    );
    if (!resp.ok) {
      return { provider: "google_safe_browsing", malicious: null, score: 0, error: `HTTP ${resp.status}` };
    }
    const data = await resp.json();
    const hasMatch = Array.isArray(data.matches) && data.matches.length > 0;
    return {
      provider: "google_safe_browsing",
      malicious: hasMatch,
      score: hasMatch ? 1.0 : 0.0,
      error: null,
    };
  } catch (err) {
    return { provider: "google_safe_browsing", malicious: null, score: 0, error: String(err.message || err) };
  }
}

async function checkUrlScan(targetUrl, apiKey) {
  if (!apiKey) {
    return {
      ti: { provider: "urlscan", malicious: null, score: 0, error: "API key not configured." },
      screenshotUrl: null,
      finalUrl: null,
    };
  }
  try {
    const submitResp = await fetchWithTimeout("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: {
        "API-Key": apiKey,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url: targetUrl, visibility: "unlisted" }),
    }, 8000);

    if (!submitResp.ok) {
      return {
        ti: { provider: "urlscan", malicious: null, score: 0, error: `Submit HTTP ${submitResp.status}` },
        screenshotUrl: null,
        finalUrl: null,
      };
    }

    const submitData = await submitResp.json();
    const uuid = submitData.uuid;
    if (!uuid) {
      return {
        ti: { provider: "urlscan", malicious: null, score: 0, error: "No UUID returned." },
        screenshotUrl: null,
        finalUrl: null,
      };
    }

    // Poll up to ~20s (staying comfortably within Worker time budgets)
    let resultData = null;
    for (let attempt = 0; attempt < 7; attempt++) {
      await sleep(attempt === 0 ? 5000 : 2500);
      const pollResp = await fetchWithTimeout(`https://urlscan.io/api/v1/result/${uuid}/`, {
        headers: { "API-Key": apiKey },
      }, 6000);
      if (pollResp.status === 404) continue;
      if (pollResp.ok) {
        resultData = await pollResp.json();
        break;
      }
    }

    if (!resultData) {
      return {
        ti: { provider: "urlscan", malicious: null, score: 0, error: "Scan still processing — try again in a few seconds." },
        screenshotUrl: `https://urlscan.io/screenshots/${uuid}.png`,
        finalUrl: null,
      };
    }

    const overall = (resultData.verdicts && resultData.verdicts.overall) || {};
    const score = Math.min(Math.max((overall.score || 0) / 100, 0), 1);
    const screenshotUrl = (resultData.task && resultData.task.screenshotURL) || `https://urlscan.io/screenshots/${uuid}.png`;
    const finalUrl = (resultData.page && resultData.page.url) || null;

    return {
      ti: {
        provider: "urlscan",
        malicious: Boolean(overall.malicious),
        score: Number(score.toFixed(4)),
        raw: { verdicts: resultData.verdicts || {} },
        error: null,
      },
      screenshotUrl,
      finalUrl,
    };
  } catch (err) {
    return {
      ti: { provider: "urlscan", malicious: null, score: 0, error: String(err.message || err) },
      screenshotUrl: null,
      finalUrl: null,
    };
  }
}

// ── Cloud Screenshots ───────────────────────────────────────────────────────
async function captureCloudflareScreenshot(targetUrl, accountId, apiToken) {
  try {
    const endpoint = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/browser-rendering/screenshot`;
    const resp = await fetchWithTimeout(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        url: targetUrl,
        viewport: { width: 1280, height: 720 },
        gotoOptions: { waitUntil: "domcontentloaded", timeout: 15000 },
        screenshotOptions: { type: "jpeg", quality: 72, fullPage: false },
      }),
    }, 20000);

    if (!resp.ok) {
      const msg = await resp.text().catch(() => "");
      return { base64: null, error: `Browser Rendering HTTP ${resp.status}: ${msg.slice(0, 120)}` };
    }

    const buffer = await resp.arrayBuffer();
    if (buffer.byteLength > MAX_SCREENSHOT_BYTES) {
      return { base64: null, error: "Screenshot exceeded size limit." };
    }
    return { base64: arrayBufferToBase64(buffer), error: null };
  } catch (err) {
    return { base64: null, error: String(err.message || err) };
  }
}

async function fetchImageAsBase64(imageUrl) {
  try {
    const resp = await fetchWithTimeout(imageUrl, {}, 8000);
    if (!resp.ok) return null;
    const buffer = await resp.arrayBuffer();
    if (buffer.byteLength < 100 || buffer.byteLength > MAX_SCREENSHOT_BYTES) return null;
    return arrayBufferToBase64(buffer);
  } catch {
    return null;
  }
}

// ── Heuristic Engine (mirrors app/services/decision_engine/heuristics.py) ──
function runUrlHeuristics(rawUrl) {
  const flags = [];
  const parsed = new URL(rawUrl);
  const hostname = parsed.hostname.toLowerCase();
  const registered = getRegisteredDomain(hostname);
  const bare = registered.split(".")[0] || "";
  const normalizedBare = bare.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s");
  const hostParts = hostname.split(".");
  const tld = hostParts[hostParts.length - 1] || "";
  const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    flags.push({
      rule: "ip_host",
      description: `הקישור מפנה לכתובת IP ישירה (${hostname}) במקום לדומיין רשמי.`,
      severity: "high",
    });
  }

  if (hostname.includes("xn--")) {
    flags.push({
      rule: "punycode",
      description: "הדומיין משתמש בתווים בינלאומיים מקודדים (punycode) שעלולים להתחזות לדומיין מוכר.",
      severity: "high",
    });
  }

  if (parsed.protocol === "http:") {
    if (SENSITIVE_HTTP_RE.test(rawUrl)) {
      flags.push({
        rule: "insecure_http_sensitive",
        description: "הקישור משתמש ב־HTTP לא מוצפן עבור פעולה רגישה (התחברות/תשלום/אימות).",
        severity: "medium",
      });
    } else {
      flags.push({
        rule: "no_https",
        description: "הקישור אינו מוצפן (http:// במקום https://).",
        severity: "low",
      });
    }
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    flags.push({
      rule: "non_standard_port",
      description: `הקישור משתמש בפורט חריג (:${parsed.port}) במקום 80/443.`,
      severity: "medium",
    });
  }

  const lowerPath = (parsed.pathname || "").toLowerCase();
  const matchedExt = DANGEROUS_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (matchedExt) {
    flags.push({
      rule: "dangerous_file_extension",
      description: `הקישור מוביל ישירות להורדת קובץ שעלול להיות מסוכן (${matchedExt}).`,
      severity: "high",
    });
  }

  const subdomain =
    hostname.length > registered.length
      ? hostname.slice(0, hostname.length - registered.length - 1)
      : "";
  if (subdomain && (subdomain.includes("co.il") || subdomain.includes("gov.il"))) {
    flags.push({
      rule: "subdomain_spoofing",
      description: `תת־הדומיין "${subdomain}" מתחזה לכתובת רשמית (.il) על דומיין זר (${registered}).`,
      severity: "high",
    });
  }

  if (SHORTENERS.has(registered) || SHORTENERS.has(hostname)) {
    flags.push({
      rule: "url_shortener",
      description: `הקישור מקוצר דרך ${registered} ומסתיר את היעד האמיתי.`,
      severity: "medium",
    });
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    flags.push({
      rule: "suspicious_tld",
      description: `סיומת דומיין נפוצה בקמפיינים של פישינג (.${tld}).`,
      severity: "medium",
    });
  }

  if (hostParts.length >= 4 && !TWO_PART_TLDS.has(hostParts.slice(-2).join("."))) {
    flags.push({
      rule: "deep_subdomains",
      description: `מספר חריג של תתי־דומיינים (${hostParts.length} רמות) שעשוי להסתיר את הדומיין האמיתי.`,
      severity: "medium",
    });
  }

  let brandFlagged = false;
  for (const [brand, legitDomains] of Object.entries(BRAND_DOMAINS)) {
    if (legitDomains.some((d) => hostname === d || hostname.endsWith("." + d))) {
      continue;
    }
    const legitBares = legitDomains.map((d) => getRegisteredDomain(d).split(".")[0] || "").filter((b) => b.length >= 4);

    if (brand.length >= 4 && (hostname.includes(brand) || normalizedBare.includes(brand))) {
      flags.push({
        rule: "brand_impersonation",
        description: `חשד להתחזות למותג "${brand}" — הדומיין האמיתי הוא ${registered}.`,
        severity: "high",
      });
      brandFlagged = true;
      break;
    }

    for (const lb of legitBares) {
      const dist = Math.min(levenshtein(bare, lb), levenshtein(normalizedBare, lb));
      if (dist <= 1 && bare.length >= 4) {
        flags.push({
          rule: "typosquatting",
          description: `דומיין דומה באופן חשוד (typosquatting) ל־${legitDomains[0]} (${registered}).`,
          severity: "critical",
        });
        brandFlagged = true;
        break;
      }
      const tokens = bare.split("-").filter((t) => t.length >= 4);
      if (tokens.some((t) => levenshtein(t.replace(/0/g, "o").replace(/1/g, "l"), lb) <= 1)) {
        flags.push({
          rule: "typosquatting_token",
          description: `הדומיין ${registered} כולל וריאציה דומה ל־${legitDomains[0]}.`,
          severity: "high",
        });
        brandFlagged = true;
        break;
      }
    }
    if (brandFlagged) break;
  }

  if (!brandFlagged && DECEPTIVE_PATH_RE.test(pathAndQuery)) {
    flags.push({
      rule: "deceptive_path",
      description: "נתיב הקישור כולל מילות מפתח או סיומות החשודות בהתחזות לאתרי שירות/בנק.",
      severity: "medium",
    });
  }

  return flags;
}

function getRegisteredDomain(hostname) {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return hostname.toLowerCase();
  const tail2 = parts.slice(-2).join(".");
  if (TWO_PART_TLDS.has(tail2) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return tail2;
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

// ── Utilities ───────────────────────────────────────────────────────────────
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithTimeout(resource, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(resource, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function toBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}
