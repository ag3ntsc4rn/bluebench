import { gradeChecks, sha256Hex, type CheckId, type DomainCheck, type DomainReport } from "@bluebench/shared";
import { Budget, BudgetExceeded, Resolver } from "../dns.ts";
import { cachePut } from "../cache.ts";
import type { Env } from "../env.ts";
import type { Tier } from "../quota.ts";
import { redact, restore } from "../redact.ts";
import { certCheck } from "./cert.ts";
import { bimiCheck, caaCheck, mtaStsCheck, securityTxtCheck, tlsRptCheck } from "./extra.ts";
import { dkimCheck, dmarcCheck, dnssecCheck, getMx, mxCheck, spfCheck, spfSendsNoMail } from "./email.ts";
import { headersCheck, hstsCheck, httpsCheck, probeWeb } from "./web.ts";

/**
 * Subrequests one report may make. The free plan allows 50 per incoming request; the route itself
 * uses one (the daily-cap Durable Object), so leave headroom.
 */
export const REPORT_BUDGET = 45;
/** Reports are cached briefly: long enough to absorb repeat checks, short enough that fixes show up. */
const REPORT_TTL_S = 3600;

export interface ReportDeps {
  env: Env;
  tier: Tier;
  waitUntil(p: Promise<unknown>): void;
  now?: () => number;
  /**
   * The zone Bluebench itself is served from (e.g. bluebench.dev). Cloudflare doesn't let a Worker fetch
   * sites in its own zone (it answers with an error page), so for those the web checks aren't run.
   */
  selfZone?: string;
  /** Subrequests this report may use; defaults to REPORT_BUDGET. */
  budget?: number;
  /**
   * False for monitoring re-checks: they come round every 24 h or more, after the day-long certificate
   * cache has expired, so writing it would spend KV's daily write budget on entries nobody reads.
   */
  cacheWrites?: boolean;
}

const inZone = (domain: string, zone?: string) => Boolean(zone) && (domain === zone || domain.endsWith(`.${zone}`));

type Check = Omit<DomainCheck, "id">;

/** Run one check, turning budget exhaustion or an upstream failure into "skipped" rather than an error. */
async function guarded(run: () => Promise<Check> | Check): Promise<Check> {
  try {
    return await run();
  } catch (e) {
    const why = e instanceof BudgetExceeded ? "request budget used up" : "a DNS or network error";
    return { status: "skipped", summary: `Couldn't check this time (${why}).`, facts: [] };
  }
}

export async function runReport(domain: string, deps: ReportDeps): Promise<DomainReport> {
  const now = deps.now?.() ?? Date.now();
  const budget = new Budget(deps.budget ?? REPORT_BUDGET);
  const r = new Resolver(budget);

  const mxP = getMx(r, domain);
  const receivesMail = mxP.then((mx) => mx.hosts.length > 0).catch(() => true);
  // Only an explicit "v=spf1 -all" means the domain sends no mail (the TXT lookup is shared with the SPF check).
  const sendsNoMail = r.txt(domain).then(spfSendsNoMail).catch(() => false);
  const self = inZone(domain, deps.selfZone);
  const webP = self ? null : probeWeb(r, budget, domain);
  const notFromInside: Check = {
    status: "skipped",
    summary: `Not checked: Bluebench runs inside ${deps.selfZone}'s own Cloudflare zone, and Cloudflare won't let it fetch its own site. Check from outside, e.g. curl -I https://${domain}/`,
    facts: [],
  };
  const web = (judge: (w: Awaited<ReturnType<typeof probeWeb>>) => Check | Promise<Check>) => () =>
    webP ? webP.then(judge) : Promise.resolve(notFromInside);

  // The cert check also hands back the certificate it judged; it goes on the report, not in the check.
  let certificate: DomainReport["certificate"];
  const cert = async (): Promise<Check> => {
    const { current, ...check } = await certCheck(domain, { ...deps, budget, now });
    certificate = current;
    return check;
  };

  const entries = await Promise.all(
    (
      [
        ["mx", () => mxP.then(mxCheck)],
        ["spf", async () => spfCheck(r, domain, await receivesMail)],
        ["dmarc", async () => dmarcCheck(r, domain, await receivesMail)],
        ["dkim", async () => dkimCheck(r, domain, await sendsNoMail)],
        ["dnssec", () => mxP.then((mx) => dnssecCheck(mx.answer))],
        ["https", web((w) => httpsCheck(w, domain))],
        ["hsts", web(hstsCheck)],
        ["headers", web(headersCheck)],
        ["cert", cert],
      ] as [CheckId, () => Promise<Check>][]
    ).map(async ([id, run]) => ({ id, ...(await guarded(run)) })),
  );

  // Ungraded extras run only now, on whatever budget the graded checks left, so they never take theirs.
  const dmarcStatus = entries.find((c) => c.id === "dmarc")!.status;
  const extras = await Promise.all(
    (
      [
        ["mtasts", () => mxP.then((mx) => mtaStsCheck(r, budget, domain, mx.hosts))],
        ["tlsrpt", async () => tlsRptCheck(r, domain, await receivesMail)],
        ["bimi", () => bimiCheck(r, domain, dmarcStatus)],
        ["caa", () => caaCheck(r, domain)],
        ["securitytxt", web((w) => securityTxtCheck(r, budget, domain, w, now))],
      ] as [CheckId, () => Promise<Check>][]
    ).map(async ([id, run]) => ({ id, ...(await guarded(run)) })),
  );

  return {
    ok: true,
    domain,
    ...gradeChecks(entries),
    checks: [...entries, ...extras],
    checkedAt: new Date(now).toISOString(),
    ...(certificate && { certificate }),
  };
}

const inflight = new Map<string, Promise<DomainReport>>();

/** Cached for an hour under a hashed key; concurrent requests for the same domain share one run. */
export async function domainReport(domain: string, deps: ReportDeps): Promise<DomainReport> {
  const key = `report:v3:${await sha256Hex(domain)}`;
  const cached = await deps.env.VERDICTS.get<DomainReport>(key, "json").catch(() => null);
  if (cached) return { ...restore(cached, domain), domain, cached: true };

  let p = inflight.get(domain);
  if (!p) {
    p = runReport(domain, deps)
      .then((report) => {
        // The domain is swapped for a placeholder (and re-attached on read), so KV never holds it.
        cachePut(deps, key, JSON.stringify(redact(report, domain)), REPORT_TTL_S);
        return report;
      })
      .finally(() => inflight.delete(domain));
    inflight.set(domain, p);
  }
  return p;
}

/** True when a cached report exists, so the per-target limit needn't be spent. */
export async function hasCachedReport(env: Env, domain: string): Promise<boolean> {
  return (await env.VERDICTS.get(`report:v3:${await sha256Hex(domain)}`).catch(() => null)) !== null;
}
