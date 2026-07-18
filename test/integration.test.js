import { test } from "node:test";
import assert from "node:assert/strict";
import { analyze } from "../src/index.js";

const TARGET =
  "https://www.quora.com/What-are-the-most-often-questions-people-ask-on-Quora";

// Live network test — skipped unless LIVE=1 to keep CI deterministic.
// Run with:  LIVE=1 npm test
test(
  "live: analyze Quora question page",
  { skip: process.env.LIVE !== "1" },
  async () => {
    const report = await analyze(TARGET, {
      userAgent: "civilscraper-test/0.1 (+compliance-check)",
      timeoutMs: 20000,
    });

    // Log what we actually observed (Quora responds differently per IP/UA/region).
    console.log("── civilscraper live report ──────────────────────────────");
    console.log("URL:            ", report.url);
    console.log("HTTP status:    ", report.status);
    console.log("Anti-bot:       ", report.antibot.detected, `(confidence: ${report.antibot.confidence})`);
    console.log("Robots allowed: ", report.robots.allowed, "| rule:", report.robots.matchedRule);
    console.log("Crawl-delay:    ", report.robots.crawlDelay);
    console.log("Sitemaps:       ", report.robots.sitemaps.slice(0, 3));
    console.log("Is challenge:   ", report.captcha.isChallenge, report.captcha.providers);
    console.log("Recommendation: ", report.verdict.recommendation);
    console.log("──────────────────────────────────────────────────────────");

    // ---- Structural assertions (stable regardless of Quora's response) ----

    // 1. Report shape.
    assert.equal(report.url, TARGET);
    assert.equal(typeof report.status, "number");
    assert.ok(report.status >= 100 && report.status < 600, "valid HTTP status");

    // 2. Anti-bot detection is well-formed.
    assert.ok(Array.isArray(report.antibot.detected));
    assert.ok(["none", "low", "high"].includes(report.antibot.confidence));

    // 3. robots.txt gate is well-formed.
    assert.equal(typeof report.robots.allowed, "boolean");
    assert.ok(Array.isArray(report.robots.sitemaps));

    // 4. CAPTCHA detector is well-formed.
    assert.equal(typeof report.captcha.isChallenge, "boolean");
    assert.ok(Array.isArray(report.captcha.providers));

    // 5. Verdict is internally consistent with the underlying signals.
    assert.equal(report.verdict.allowedByRobots, report.robots.allowed);
    assert.equal(report.verdict.isChallenged, report.captcha.isChallenge);

    if (!report.robots.allowed) {
      assert.match(report.verdict.recommendation, /^BLOCK/);
    } else if (report.captcha.isChallenge) {
      assert.match(report.verdict.recommendation, /^PAUSE/);
    } else {
      assert.match(report.verdict.recommendation, /^OK/);
    }

    // 6. If a challenge page WAS served, at least one signal must justify it.
    if (report.captcha.isChallenge) {
      assert.ok(
        report.captcha.providers.length > 0 || report.captcha.reasons.length > 0,
        "challenge flagged but no provider/reason recorded"
      );
    }
  }
);