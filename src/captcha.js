/**
 * Detects whether a response is a CAPTCHA / interstitial challenge page,
 * and which provider serves it. Does NOT attempt to solve anything.
 */

const CAPTCHA_SIGNATURES = [
  { provider: "reCAPTCHA", pattern: /(www\.google\.com\/recaptcha|grecaptcha|g-recaptcha|recaptcha\/api\.js)/i },
  { provider: "hCaptcha", pattern: /(hcaptcha\.com\/1\/api\.js|h-captcha|hcaptcha)/i },
  { provider: "Cloudflare Turnstile", pattern: /(challenges\.cloudflare\.com\/turnstile|cf-turnstile)/i },
  { provider: "Cloudflare Challenge", pattern: /(cf-browser-verification|__cf_chl|challenge-platform)/i },
  { provider: "DataDome CAPTCHA", pattern: /(geo\.captcha-delivery\.com|captcha\.px-cdn|datadome.*captcha)/i },
  { provider: "PerimeterX CAPTCHA", pattern: /(px-captcha|_pxCaptcha|captcha\.px-cdn)/i },
  { provider: "FunCaptcha / Arkose", pattern: /(funcaptcha|arkoselabs|arkose-labs)/i },
  { provider: "GeeTest", pattern: /(gt_captcha|geetest|gt\.js)/i },
  { provider: "AWS WAF Challenge", pattern: /(awswaf|token\.awswaf\.com)/i },
];

const CHALLENGE_STATUS = new Set([401, 403, 429, 503]);

/**
 * @param {object} params
 * @param {string} [params.body]    Response HTML body.
 * @param {object} [params.headers] Response headers.
 * @param {number} [params.status]  HTTP status code.
 * @returns {{isChallenge: boolean, providers: string[], reasons: string[]}}
 */
export function detectCaptcha({ body = "", headers = {}, status } = {}) {
  const providers = new Set();
  const reasons = [];

  for (const sig of CAPTCHA_SIGNATURES) {
    if (body && sig.pattern.test(body)) {
      providers.add(sig.provider);
      reasons.push(`body matched ${sig.provider}`);
    }
  }

  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;

  if (status && CHALLENGE_STATUS.has(status)) {
    reasons.push(`suspicious status ${status}`);
  }
  if ("cf-mitigated" in lower) reasons.push("cf-mitigated header present");
  if ("x-datadome" in lower) reasons.push("x-datadome header present");

  const isChallenge =
    providers.size > 0 ||
    (status && CHALLENGE_STATUS.has(status) &&
      /(captcha|verify you are human|are you a robot|checking your browser|access denied)/i.test(body));

  return { isChallenge: Boolean(isChallenge), providers: [...providers], reasons };
}