# civilscraper

Compliance-first web scraping helper for Node.js. Given a URL it will:

1. **Detect the anti-bot system** protecting a site (Cloudflare, DataDome, Akamai, PerimeterX, Imperva/Incapsula, AWS WAF, Sucuri) by inspecting response **headers, cookies, and body markers** — read-only, **no evasion**.
2. **Respect `robots.txt`** — parses rules, `Allow`/`Disallow`, `Crawl-delay`, and `Sitemap`, and **blocks disallowed requests by default**.
3. **Flag CAPTCHA / challenge pages** and identify the provider (reCAPTCHA, hCaptcha, Cloudflare Turnstile/Challenge, DataDome, PerimeterX, Arkose/FunCaptcha, GeeTest, AWS WAF).

> Philosophy: this library helps you scrape **responsibly** — it tells you *whether you should* and *what's in the way*, never how to defeat protections.

## Install

```bash
npm install civilscraper
```

Requires Node.js >= 18 (uses native `fetch`).

## Quick start

```js
import { analyze } from "civilscraper";

const report = await analyze("https://example.com/some/page");
console.log(report.verdict.recommendation);
// e.g. "PAUSE: challenge/CAPTCHA page — use official API or stop"

console.log(report.antibot.detected); // ["Cloudflare"]
console.log(report.captcha.providers); // ["Cloudflare Challenge"]
console.log(report.robots.allowed);    // false
```

## Individual modules

```js
import { detectAntiBot, detectCaptcha, isAllowed, parseRobots } from "civilscraper";

detectAntiBot({ headers, body, status });
detectCaptcha({ body, headers, status });
isAllowed({ robotsText, path: "/products", userAgent: "mybot" });
parseRobots(robotsText); // -> { groups, sitemaps }
```

## Report shape

```jsonc
{
  "url": "https://example.com/page",
  "status": 403,
  "robots": { "allowed": false, "matchedRule": "/", "crawlDelay": null, "sitemaps": [], "fetched": true },
  "antibot": { "detected": ["Cloudflare"], "evidence": {...}, "confidence": "high" },
  "captcha": { "isChallenge": true, "providers": ["Cloudflare Challenge"], "reasons": [...] },
  "verdict": {
    "allowedByRobots": false,
    "isChallenged": true,
    "recommendation": "BLOCK: disallowed by robots.txt"
  }
}
```

## Testing

```bash
npm test
```

## License

MIT