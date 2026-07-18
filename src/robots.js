/**
 * robots.txt + sitemap + crawl-delay gatekeeper.
 * Parses robots.txt and decides whether a path is allowed for a given
 * user-agent. Blocks by default when robots.txt disallows.
 */

/**
 * Parse a raw robots.txt into structured groups.
 * @param {string} text
 * @returns {{groups: Array, sitemaps: string[]}}
 */
export function parseRobots(text = "") {
  const groups = [];
  const sitemaps = [];
  let current = null;

  const lines = text.split(/\r?\n/);
  for (let raw of lines) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;

    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const field = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();

    if (field === "user-agent") {
      if (current && (current.allow.length || current.disallow.length || current.crawlDelay != null)) {
        groups.push(current);
        current = null;
      }
      if (!current) current = { agents: [], allow: [], disallow: [], crawlDelay: null };
      current.agents.push(value.toLowerCase());
    } else if (field === "disallow") {
      if (!current) current = { agents: ["*"], allow: [], disallow: [], crawlDelay: null };
      current.disallow.push(value);
    } else if (field === "allow") {
      if (!current) current = { agents: ["*"], allow: [], disallow: [], crawlDelay: null };
      current.allow.push(value);
    } else if (field === "crawl-delay") {
      if (!current) current = { agents: ["*"], allow: [], disallow: [], crawlDelay: null };
      const n = parseFloat(value);
      if (!Number.isNaN(n)) current.crawlDelay = n;
    } else if (field === "sitemap") {
      sitemaps.push(value);
    }
  }
  if (current) groups.push(current);

  return { groups, sitemaps };
}

function matchRule(pattern, path) {
  // Convert robots wildcard pattern to regex. '*' = any, '$' = end anchor.
  if (pattern === "") return null; // empty Disallow means allow-all
  let re = "^";
  for (const ch of pattern) {
    if (ch === "*") re += ".*";
    else if (ch === "$") re += "$";
    else re += ch.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  }
  try {
    return new RegExp(re).test(path) ? pattern.replace(/\*|\$/g, "").length : null;
  } catch {
    return null;
  }
}

function selectGroup(groups, userAgent) {
  const ua = userAgent.toLowerCase();
  let specific = null;
  let wildcard = null;
  for (const g of groups) {
    if (g.agents.some((a) => a !== "*" && ua.includes(a))) specific = g;
    if (g.agents.includes("*")) wildcard = g;
  }
  return specific || wildcard || null;
}

/**
 * @param {object} params
 * @param {string} params.robotsText
 * @param {string} params.path        URL path (e.g. "/products/1")
 * @param {string} [params.userAgent] Defaults to "*"
 * @returns {{allowed: boolean, matchedRule: string|null, crawlDelay: number|null, sitemaps: string[]}}
 */
export function isAllowed({ robotsText = "", path = "/", userAgent = "*" } = {}) {
  const { groups, sitemaps } = parseRobots(robotsText);
  const group = selectGroup(groups, userAgent);

  if (!group) {
    return { allowed: true, matchedRule: null, crawlDelay: null, sitemaps };
  }

  let bestDisallow = -1, disallowRule = null;
  let bestAllow = -1, allowRule = null;

  for (const rule of group.disallow) {
    const len = matchRule(rule, path);
    if (len != null && len > bestDisallow) { bestDisallow = len; disallowRule = rule; }
  }
  for (const rule of group.allow) {
    const len = matchRule(rule, path);
    if (len != null && len > bestAllow) { bestAllow = len; allowRule = rule; }
  }

  // Most-specific rule wins; Allow ties beat Disallow.
  let allowed = true, matchedRule = null;
  if (bestDisallow >= 0 && bestDisallow > bestAllow) {
    allowed = false; matchedRule = disallowRule;
  } else if (bestAllow >= 0) {
    allowed = true; matchedRule = allowRule;
  }

  return { allowed, matchedRule, crawlDelay: group.crawlDelay, sitemaps };
}