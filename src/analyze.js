/**
 * Orchestrator: given a URL, fetches it (and its robots.txt) and returns
 * a full compliance report. Uses native fetch (Node >=18).
 */
import { detectAntiBot } from "./antibot.js";
import { detectCaptcha } from "./captcha.js";
import { isAllowed } from "./robots.js";

function headersToObject(h) {
  const obj = {};
  for (const [k, v] of h.entries()) obj[k] = v;
  return obj;
}

/**
 * @param {string} url
 * @param {object} [opts]
 * @param {string} [opts.userAgent="civilscraper/0.1 (+compliance-check)"]
 * @param {boolean} [opts.checkRobots=true]
 * @param {number}  [opts.timeoutMs=15000]
 * @param {function} [opts.fetchImpl=fetch]  Inject for testing.
 */
export async function analyze(url, opts = {}) {
  const {
    userAgent = "civilscraper/0.1 (+compliance-check)",
    checkRobots = true,
    timeoutMs = 15000,
    fetchImpl = fetch,
  } = opts;

  const target = new URL(url);

  // --- robots.txt gate ---
  let robots = { allowed: true, matchedRule: null, crawlDelay: null, sitemaps: [], fetched: false };
  if (checkRobots) {
    try {
      const robotsUrl = `${target.origin}/robots.txt`;
      const rc = new AbortController();
      const rt = setTimeout(() => rc.abort(), timeoutMs);
      const rres = await fetchImpl(robotsUrl, {
        headers: { "user-agent": userAgent },
        signal: rc.signal,
        redirect: "follow",
      });
      clearTimeout(rt);
      const robotsText = rres.ok ? await rres.text() : "";
      robots = { ...isAllowed({ robotsText, path: target.pathname, userAgent }), fetched: rres.ok };
    } catch {
      robots.fetched = false;
    }
  }

  // --- main page fetch ---
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  const res = await fetchImpl(target.href, {
    headers: { "user-agent": userAgent },
    signal: controller.signal,
    redirect: "follow",
  });
  clearTimeout(t);

  const headers = headersToObject(res.headers);
  const status = res.status;
  const body = await res.text().catch(() => "");

  const antibot = detectAntiBot({ headers, body, status });
  const captcha = detectCaptcha({ headers, body, status });

  return {
    url: target.href,
    status,
    robots,
    antibot,
    captcha,
    // Compliance verdict: block by default when robots disallows.
    verdict: {
      allowedByRobots: robots.allowed,
      isChallenged: captcha.isChallenge,
      recommendation: !robots.allowed
        ? "BLOCK: disallowed by robots.txt"
        : captcha.isChallenge
        ? "PAUSE: challenge/CAPTCHA page — use official API or stop"
        : "OK: allowed and no challenge detected",
    },
  };
}