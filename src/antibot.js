/**
 * Detects which anti-bot / WAF system protects a site by inspecting
 * response headers, cookies, and body challenge markers.
 * READ-ONLY: this never evades anything, it only reports what it sees.
 */

const HEADER_SIGNATURES = [
  {
    system: "Cloudflare",
    test: (h) =>
      h["server"]?.toLowerCase().includes("cloudflare") ||
      "cf-ray" in h ||
      "cf-cache-status" in h ||
      "cf-mitigated" in h,
  },
  {
    system: "Akamai",
    test: (h) =>
      h["server"]?.toLowerCase().includes("akamaighost") ||
      "x-akamai-transformed" in h ||
      Object.keys(h).some((k) => k.startsWith("akamai-")),
  },
  {
    system: "DataDome",
    test: (h) =>
      "x-datadome" in h ||
      "x-dd-b" in h ||
      (h["set-cookie"] || "").toString().toLowerCase().includes("datadome"),
  },
  {
    system: "PerimeterX (HUMAN)",
    test: (h) =>
      "x-px" in h ||
      Object.keys(h).some((k) => k.startsWith("x-px")) ||
      (h["set-cookie"] || "").toString().toLowerCase().includes("_px"),
  },
  {
    system: "Imperva / Incapsula",
    test: (h) =>
      "x-iinfo" in h ||
      "x-cdn" in h && String(h["x-cdn"]).toLowerCase().includes("incapsula") ||
      (h["set-cookie"] || "").toString().toLowerCase().includes("incap_ses"),
  },
  {
    system: "AWS WAF / CloudFront",
    test: (h) =>
      "x-amzn-waf-action" in h ||
      (h["server"]?.toLowerCase().includes("cloudfront")),
  },
  {
    system: "Sucuri",
    test: (h) =>
      "x-sucuri-id" in h || "x-sucuri-cache" in h,
  },
];

const COOKIE_SIGNATURES = [
  { system: "Cloudflare", pattern: /__cf_bm|cf_clearance|__cfduid/i },
  { system: "DataDome", pattern: /datadome/i },
  { system: "PerimeterX (HUMAN)", pattern: /_px(2|3|Captcha)?=/i },
  { system: "Imperva / Incapsula", pattern: /incap_ses|visid_incap/i },
  { system: "Akamai", pattern: /_abck|ak_bmsc|bm_sz/i },
];

const BODY_SIGNATURES = [
  { system: "Cloudflare", pattern: /(cf-browser-verification|challenge-platform|Checking if the site connection is secure|__cf_chl)/i },
  { system: "DataDome", pattern: /(dd\.js|geo\.captcha-delivery\.com|datadome)/i },
  { system: "PerimeterX (HUMAN)", pattern: /(px-captcha|_pxAppId|captcha\.px-cdn)/i },
  { system: "Akamai", pattern: /(ak_bmsc|_abck|bm-verify)/i },
  { system: "Imperva / Incapsula", pattern: /(Incapsula incident|_Incapsula_Resource)/i },
];

/**
 * @param {object} params
 * @param {object} params.headers  Lowercased response header map.
 * @param {string} [params.body]   Response body (HTML).
 * @param {number} [params.status] HTTP status code.
 * @returns {{detected: string[], evidence: object, confidence: string}}
 */
export function detectAntiBot({ headers = {}, body = "", status } = {}) {
  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;

  const detected = new Set();
  const evidence = { headers: [], cookies: [], body: [], status };
  let signalCount = 0; // counts every individual signal that fires

  for (const sig of HEADER_SIGNATURES) {
    try {
      if (sig.test(lower)) {
        detected.add(sig.system);
        evidence.headers.push(sig.system);
        signalCount++;
      }
    } catch { /* ignore malformed */ }
  }

  const cookieStr = (lower["set-cookie"] || "").toString();
  for (const sig of COOKIE_SIGNATURES) {
    if (sig.pattern.test(cookieStr)) {
      detected.add(sig.system);
      evidence.cookies.push(sig.system);
      signalCount++;
    }
  }

  if (body) {
    for (const sig of BODY_SIGNATURES) {
      if (sig.pattern.test(body)) {
        detected.add(sig.system);
        evidence.body.push(sig.system);
        signalCount++;
      }
    }
  }

  const confidence = signalCount === 0 ? "none" : signalCount >= 2 ? "high" : "low";

  return { detected: [...detected], evidence, confidence };
}