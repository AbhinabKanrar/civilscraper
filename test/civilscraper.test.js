import { test } from "node:test";
import assert from "node:assert/strict";
import { detectAntiBot, detectCaptcha, isAllowed, parseRobots, analyze } from "../src/index.js";

test("detects Cloudflare via headers", () => {
  const r = detectAntiBot({ headers: { "CF-RAY": "abc", Server: "cloudflare" } });
  assert.ok(r.detected.includes("Cloudflare"));
  assert.ok(["low", "high"].includes(r.confidence)); // detected via headers
});

test("detects DataDome via cookie", () => {
  const r = detectAntiBot({ headers: { "set-cookie": "datadome=xyz; Path=/" } });
  assert.ok(r.detected.includes("DataDome"));
});

test("detects reCAPTCHA challenge in body", () => {
  const r = detectCaptcha({ body: '<script src="https://www.google.com/recaptcha/api.js"></script>' });
  assert.ok(r.isChallenge);
  assert.ok(r.providers.includes("reCAPTCHA"));
});

test("robots disallow blocks path", () => {
  const txt = "User-agent: *\nDisallow: /private\nAllow: /private/public";
  assert.equal(isAllowed({ robotsText: txt, path: "/private/data" }).allowed, false);
  assert.equal(isAllowed({ robotsText: txt, path: "/private/public" }).allowed, true);
});

test("parseRobots extracts sitemap and crawl-delay", () => {
  const txt = "User-agent: *\nCrawl-delay: 5\nSitemap: https://x.com/sitemap.xml";
  const p = parseRobots(txt);
  assert.deepEqual(p.sitemaps, ["https://x.com/sitemap.xml"]);
  assert.equal(p.groups[0].crawlDelay, 5);
});

test("analyze integrates with mock fetch", async () => {
  const mockFetch = async (u) => {
    if (u.endsWith("/robots.txt"))
      return { ok: true, status: 200, text: async () => "User-agent: *\nDisallow: /", headers: new Map() };
    return {
      ok: true, status: 403,
      text: async () => "Checking if the site connection is secure __cf_chl",
      headers: new Map([["cf-ray", "1"], ["server", "cloudflare"]]),
    };
  };
  const report = await analyze("https://example.com/page", { fetchImpl: mockFetch });
  assert.equal(report.verdict.allowedByRobots, false);
  assert.ok(report.antibot.detected.includes("Cloudflare"));
  assert.match(report.verdict.recommendation, /BLOCK/);
});