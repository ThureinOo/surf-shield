#!/usr/bin/env node
// Aggregates public threat-intel feeds into remote/threat-domains.json.
// Run by .github/workflows/update-threat-feeds.yml daily; can be run locally:
//   node scripts/build-threat-feeds.mjs
// Requires Node 18+.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { randomInt } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { checkLive } from "./lib/dns-liveness.mjs";

// malware bucket -> silent DNR block; phishing bucket -> warning page on visit.
// URLhaus exports need a free abuse.ch Auth-Key since 2026-10-21 (legacy
// /downloads/ URLs return 410). Without URLHAUS_AUTH_KEY the feed is skipped
// and its bucket falls back to yesterday's data.
const URLHAUS_AUTH_KEY = process.env.URLHAUS_AUTH_KEY || "";
const FEEDS = [
  {
    name: "URLhaus",
    bucket: "malware",
    // Host file: only hostnames that are serving malware now or were added in
    // the past 48h, with Tranco Top 1M domains already excluded upstream.
    format: "hosts",
    url: URLHAUS_AUTH_KEY
      ? `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(URLHAUS_AUTH_KEY)}/hostfile.txt`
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
    if (format === "hosts") {
      // "127.0.0.1 example.com" or a bare "example.com" per line.
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        if (!/^(127\.0\.0\.1|0\.0\.0\.0)$/.test(parts[0])) continue;
        line = parts[1];
      }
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

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const dest = path.join(root, "remote", "threat-domains.json");
// Candidates seen in the previous run. Lives in the Actions cache (see the
// workflow), not the repo, so daily runs don't bloat git history.
const statePath = path.join(root, ".feed-state", "seen.json");

// Yesterday's output: the fallback for any bucket whose feed fails today.
let previous = { malware: [], phishing: [] };
try {
  previous = JSON.parse(await readFile(dest, "utf8"));
} catch {}

// Feed servers occasionally drop a connection mid-body ("terminated"); retry
// transient failures a few times before declaring the feed degraded. 4xx
// responses (bad key, unconfirmed account, gone) are permanent — fail fast.
async function fetchText(url, attempts = 3) {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { headers: { "User-Agent": "surf-shield-feed-builder" } });
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}`);
        err.permanent = res.status >= 400 && res.status < 500;
        throw err;
      }
      return await res.text();
    } catch (e) {
      if (e.permanent || i >= attempts) throw e;
      await new Promise((r) => setTimeout(r, 2000 * i));
    }
  }
}

const buckets = { malware: new Set(), phishing: new Set() };
const sources = [];
const degraded = [];

for (const feed of FEEDS) {
  try {
    if (!feed.url) throw new Error("no Auth-Key configured (set URLHAUS_AUTH_KEY)");
    const domains = parse(await fetchText(feed.url), feed.format);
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

// ---- Candidate order ----
// The caps mean only the first live candidates make the cut, so order decides
// what users get. Feed order let Phishing Army's A-Z sort keep every n-z
// domain out. Instead: domains new since the last run first (fresh phishing
// matters most), then yesterday's picks still listed (keeps the daily diff
// small), then the rest shuffled so no range is starved. Without saved state
// everything counts as new, which is a plain random order.
let seen = { malware: [], phishing: [] };
try {
  seen = JSON.parse(await readFile(statePath, "utf8"));
} catch {}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function prioritize(candidates, bucket) {
  const seenSet = new Set(seen[bucket] || []);
  const picked = new Set(previous[bucket] || []);
  const fresh = [], kept = [], rest = [];
  for (const d of candidates) {
    if (!seenSet.has(d)) fresh.push(d);
    else if (picked.has(d)) kept.push(d);
    else rest.push(d);
  }
  console.log(`${bucket} order: ${fresh.length} new, ${kept.length} kept from last run, ${rest.length} other`);
  return [...shuffle(fresh), ...kept, ...shuffle(rest)];
}

// ---- Liveness filter ----
// Dead (NXDOMAIN) entries can't hurt anyone but waste the capped rule budget,
// so only domains that still resolve make the cut. Backfills from the full
// candidate pool until the cap is reached or candidates run out. Domains no
// resolver answered for are skipped (not "live") — the pool backfills them.
const MAX_CHECKS_PER_BUCKET = 60000;
// 200 parallel lookups got throttled by the public resolvers (most answers
// timed out); 64 keeps a full run in a couple of minutes.
const CONCURRENCY = 64;

async function filterLive(candidates, cap, label) {
  const pool = candidates.slice(0, MAX_CHECKS_PER_BUCKET);
  const live = [];
  let checked = 0;
  let dead = 0;
  let unknown = 0;
  let next = 0;

  async function worker() {
    while (next < pool.length && live.length < cap) {
      const domain = pool[next++];
      checked++;
      const answer = await checkLive(domain);
      if (answer === true) live.push(domain);
      else if (answer === false) dead++;
      else unknown++;
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  console.log(`${label}: ${live.length} live, ${dead} dead, ${unknown} no answer of ${checked} checked (${candidates.length} candidates)`);
  return live.slice(0, cap).sort();
}

const out = {
  updated: new Date().toISOString().slice(0, 10),
  sources,
  // Feeds that failed this run and were carried forward from the previous file.
  degraded,
  malware: await filterLive(prioritize([...malware], "malware"), MAX_MALWARE, "malware liveness"),
  phishing: await filterLive(prioritize([...phishing], "phishing"), MAX_PHISHING, "phishing liveness")
};

await writeFile(dest, JSON.stringify(out, null, 1) + "\n");
await mkdir(path.dirname(statePath), { recursive: true });
await writeFile(statePath, JSON.stringify({ malware: [...malware], phishing: [...phishing] }));
console.log(`Wrote ${out.malware.length} malware + ${out.phishing.length} phishing domains to remote/threat-domains.json`);
