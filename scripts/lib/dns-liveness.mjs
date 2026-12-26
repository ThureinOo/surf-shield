// Shared DNS liveness check for the feed scripts.
//
// Public resolvers throttle bursts, and a throttled query looks exactly like a
// dead domain if timeouts are treated as "not live". So distinguish the two:
// NXDOMAIN / no records is a definitive "dead", while a timeout or SERVFAIL is
// "unknown" and is retried on the next resolver.
//
// The system resolver goes first: on GitHub-hosted runners the public
// resolvers throttle the shared cloud IPs so hard that ~95% of queries time
// out, while the runner's own DNS (Azure) answers them. Public resolvers are
// the fallback.

import { Resolver } from "node:dns/promises";

const SYSTEM = new Resolver({ timeout: 2500, tries: 1 });

const PUBLIC = ["1.1.1.1", "8.8.8.8", "9.9.9.9"].map((ip) => {
  const r = new Resolver({ timeout: 2500, tries: 1 });
  r.setServers([ip]);
  return r;
});

// Codes that mean the resolver answered and the name doesn't resolve.
const DEAD_CODES = new Set(["ENOTFOUND", "ENODATA"]);

async function askOne(resolver, domain) {
  for (const type of ["A", "AAAA", "CNAME"]) {
    try {
      if ((await resolver.resolve(domain, type)).length > 0) return true;
    } catch (e) {
      if (!DEAD_CODES.has(e.code)) return null;
    }
  }
  return false;
}

let next = 0;

// true = resolves, false = definitively doesn't, null = no resolver answered.
// Callers decide what "unknown" means: skip it when building a capped list,
// keep it when pruning a curated one.
export async function checkLive(domain) {
  const first = await askOne(SYSTEM, domain);
  if (first !== null) return first;
  const start = next++;
  for (let i = 0; i < PUBLIC.length; i++) {
    const answer = await askOne(PUBLIC[(start + i) % PUBLIC.length], domain);
    if (answer !== null) return answer;
  }
  return null;
}
