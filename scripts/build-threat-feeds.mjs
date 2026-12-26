#!/usr/bin/env node
// Aggregates public threat-intel feeds into remote/threat-domains.json.
// Run by .github/workflows/update-threat-feeds.yml daily; can be run locally:
//   node scripts/build-threat-feeds.mjs
// Requires Node 18+.

import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Resolver } from "node:dns/promises";

// malware bucket -> silent DNR block; phishing bucket -> warning page on visit.
// URLhaus exports need a free abuse.ch Auth-Key since 2026-10-21 (legacy
// /downloads/ URLs return 410). Without URLHAUS_AUTH_KEY the feed is skipped
// and its bucket falls back to yesterday's data.
const URLHAUS_AUTH_KEY = process.env.URLHAUS_AUTH_KEY || "";
const FEEDS = [
  {
    name: "URLhaus",
    bucket: "malware",
    format: "urlhaus-csv",
    url: URLHAUS_AUTH_KEY
      ? `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(URLHAUS_AUTH_KEY)}/recent.csv`
      : null
  },
  { name: "Hagezi TIF Mini", bucket: "malware", format: "adblock", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt" },
  { name: "Phishing Army", bucket: "phishing", format: "domains", url: "https://phishing.army/download/phishing_army_blocklist.txt" }
];

const MAX_MALWARE = 15000;
const MAX_PHISHING = 8000;

const PROTECTED = ["google.com", "youtube.com", "facebook.com", "github.com", "microsoft.com", "apple.com", "amazon.com", "wikipedia.org", "cloudflare.com"];
const DOMAIN_RE = /^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

function domainOk(d) {
  return (
    d.length <= 253 &&
    DOMAIN_RE.test(d) &&
    !IPV4_RE.test(d) &&
    !PROTECTED.some((p) => d === p || d.endsWith("." + p))
  );
}

function parse(text, format) {
  const out = [];
  for (let line of text.split("\n")) {
    line = line.trim().toLowerCase();
    if (!line || line.startsWith("#") || line.startsWith("!")) continue;
    if (format === "urlhaus-csv") {
      // "id","dateadded","url","url_status",... — take the first quoted URL.
      const m = line.match(/"(https?:\/\/[^"]+)"/);
      if (!m) continue;
      try {
        line = new URL(m[1]).hostname;
      } catch {
        continue;
      }
    } else if (format === "hosts") {
      const parts = line.split(/\s+/);
      if (parts.length < 2 || !/^(127\.0\.0\.1|0\.0\.0\.0)$/.test(parts[0])) continue;
      line = parts[1];
    } else if (format === "adblock") {
      const m = line.match(/^\|\|([a-z0-9.-]+)\^$/);
      if (!m) continue;
      line = m[1];
    }
    line = line.replace(/^www\./, "");
    if (domainOk(line)) out.push(line);
  }
  return out;
}

const dest = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "remote", "threat-domains.json");

// Yesterday's output: the fallback for any bucket whose feed fails today.
let previous = { malware: [], phishing: [] };
try {
  previous = JSON.parse(await readFile(dest, "utf8"));
} catch {}

const buckets = { malware: new Set(), phishing: new Set() };
const sources = [];
const degraded = [];

for (const feed of FEEDS) {
  try {
    if (!feed.url) throw new Error("no Auth-Key configured (set URLHAUS_AUTH_KEY)");
    const res = await fetch(feed.url, { headers: { "User-Agent": "surf-shield-feed-builder" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const domains = parse(await res.text(), feed.format);
    // An empty parse means the format changed under us — treat as a failure.
    if (domains.length === 0) throw new Error("parsed 0 domains");
    for (const d of domains) buckets[feed.bucket].add(d);
    sources.push(feed.name);
    console.log(`${feed.name}: ${domains.length} domains`);
  } catch (e) {
    // A dead feed must not wipe its bucket (or block the other feeds): carry
    // yesterday's bucket forward and keep going. The liveness filter below
    // drops anything that has since died.
    degraded.push(feed.name);
    const carried = (previous[feed.bucket] || []).filter(domainOk);
    for (const d of carried) buckets[feed.bucket].add(d);
    console.log(`::warning::${feed.name}: FAILED — ${e.message}; carried forward ${carried.length} ${feed.bucket} domains from the previous file`);
  }
}

for (const [bucket, set] of Object.entries(buckets)) {
  if (set.size === 0) {
    console.error(`${bucket}: no fresh or previous data — refusing to write an empty bucket`);
    process.exit(1);
  }
}

const malware = buckets.malware;
const phishing = buckets.phishing;

// Overlap goes to malware (stronger action).
for (const d of malware) phishing.delete(d);

// ---- Liveness filter ----
// Dead (NXDOMAIN) entries can't hurt anyone but waste the capped rule budget,
// so only domains that still resolve make the cut. Backfills from the full
// candidate pool until the cap is reached or candidates run out.
const resolver = new Resolver();
resolver.setServers(["1.1.1.1", "8.8.8.8"]);

async function isLive(domain) {
  const query = (type) =>
    resolver.resolve(domain, type).then((r) => r.length > 0, () => false);
  const timeout = new Promise((r) => setTimeout(r, 3000, false));
  return Promise.race([
    query("A").then((ok) => ok || query("AAAA").then((ok2) => ok2 || query("CNAME"))),
    timeout
  ]);
}

const MAX_CHECKS_PER_BUCKET = 60000;
const CONCURRENCY = 200;

async function filterLive(candidates, cap, label) {
  const pool = candidates.slice(0, MAX_CHECKS_PER_BUCKET);
  const live = [];
  let checked = 0;
  let next = 0;

  async function worker() {
    while (next < pool.length && live.length < cap) {
      const domain = pool[next++];
      checked++;
      if (await isLive(domain)) live.push(domain);
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  console.log(`${label}: ${live.length} live of ${checked} checked (${candidates.length} candidates)`);
  return live.slice(0, cap).sort();
}

const out = {
  updated: new Date().toISOString().slice(0, 10),
  sources,
  // Feeds that failed this run and were carried forward from the previous file.
  degraded,
  malware: await filterLive([...malware], MAX_MALWARE, "malware liveness"),
  phishing: await filterLive([...phishing], MAX_PHISHING, "phishing liveness")
};

await writeFile(dest, JSON.stringify(out, null, 1) + "\n");
console.log(`Wrote ${out.malware.length} malware + ${out.phishing.length} phishing domains to remote/threat-domains.json`);
