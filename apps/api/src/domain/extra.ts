import { orgDomain, type CheckStatus, type DomainCheck } from "@bluebench/shared";
import { BudgetExceeded, DNS_TYPES, type Budget, type Resolver } from "../dns.ts";
import { BlockedUrlError, safeFetch } from "../safe-fetch.ts";
import { parseTagList } from "./email.ts";
import { USER_AGENT, type WebProbe } from "./web.ts";

/**
 * Checks shown on the report card but not graded (weight 0): MTA-STS, TLS-RPT, BIMI, CAA and
 * security.txt. They run after the graded checks, on whatever request budget is left, so they can
 * never cost a graded check its budget.
 */

type Check = Omit<DomainCheck, "id">;
const fact = (label: string, value: string) => ({ label, value });

/** Policy files and security.txt are small; read no more than this. */
const MAX_TEXT_BYTES = 32 * 1024;

/** Read a body as text, stopping at `max` bytes. */
export async function readCapped(res: Response, max = MAX_TEXT_BYTES): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
  }
  await reader.cancel().catch(() => {});
  const all = new Uint8Array(Math.min(size, max));
  let at = 0;
  for (const c of chunks) {
    const part = c.subarray(0, all.length - at);
    all.set(part, at);
    at += part.length;
  }
  return new TextDecoder().decode(all);
}

function fetchOpts(r: Resolver, budget: Budget) {
  return {
    resolve: (host: string) => r.addresses(host),
    beforeFetch: () => {
      if (!budget.take()) throw new BudgetExceeded();
    },
    headers: { "user-agent": USER_AGENT, accept: "text/plain" },
  };
}

/** Why a fetch failed, in a few words. Budget exhaustion is rethrown so the check shows as skipped. */
function fetchError(e: unknown): string {
  if (e instanceof BudgetExceeded) throw e;
  if (e instanceof BlockedUrlError) return e.message.toLowerCase();
  if (e instanceof DOMException && e.name === "TimeoutError") return "timed out after 5 seconds";
  return "couldn't connect";
}

const NO_MAIL: Check = { status: "info", summary: "Not applicable: this domain doesn't receive email (no MX records).", facts: [] };

// ---------- MTA-STS (RFC 8461) ----------

export interface StsPolicy {
  version?: string;
  mode?: string;
  mx: string[];
  maxAge?: number;
}

/** Parse an MTA-STS policy file: "key: value" lines, CRLF or LF. Unknown keys are ignored. */
export function parseStsPolicy(text: string): StsPolicy {
  const policy: StsPolicy = { mx: [] };
  for (const line of text.split(/\r?\n/)) {
    const m = /^([A-Za-z0-9_]+)\s*:\s*(.*?)\s*$/.exec(line);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const value = m[2]!;
    if (key === "version") policy.version ??= value;
    else if (key === "mode") policy.mode ??= value.toLowerCase();
    else if (key === "mx") policy.mx.push(value.toLowerCase().replace(/\.$/, ""));
    else if (key === "max_age" && /^\d{1,10}$/.test(value)) policy.maxAge ??= Number(value);
  }
  return policy;
}

/** An mx: pattern matches the host exactly, or "*.example.com" matches exactly one label in front. */
export function mxMatches(pattern: string, host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (!pattern.startsWith("*.")) return pattern === h;
  const dot = h.indexOf(".");
  return dot > 0 && h.slice(dot + 1) === pattern.slice(2);
}

export async function mtaStsCheck(r: Resolver, budget: Budget, domain: string, mxHosts: string[]): Promise<Check> {
  if (mxHosts.length === 0) return NO_MAIL;
  const records = (await r.txt(`_mta-sts.${domain}`)).filter((t) => /^v=STSv1\s*(;|$)/i.test(t));
  const fix = `Serve a policy (version: STSv1, mode: enforce, an mx: line per mail server, max_age: 604800) at https://mta-sts.${domain}/.well-known/mta-sts.txt, then publish a TXT record at _mta-sts.${domain}: v=STSv1; id=<a new value each time the policy changes>.`;
  if (records.length === 0) {
    return {
      status: "warn",
      summary: "No MTA-STS policy, so someone on the network path can strip encryption from email sent to this domain.",
      fix,
      facts: [],
    };
  }
  if (records.length > 1) {
    return { status: "fail", summary: "There's more than one MTA-STS record, so senders ignore them all.", fix: `Keep one TXT record at _mta-sts.${domain}.`, facts: [] };
  }
  const id = parseTagList(records[0]!).tags.get("id");
  const facts = [fact("Record", records[0]!)];
  if (!id || !/^[A-Za-z0-9]{1,32}$/.test(id)) {
    return {
      status: "fail",
      summary: "The MTA-STS record has no valid id (1 to 32 letters and digits), so senders ignore it.",
      fix: `Set the record at _mta-sts.${domain} to v=STSv1; id=<letters and digits>.`,
      facts,
    };
  }

  const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  let res: Awaited<ReturnType<typeof safeFetch>>;
  try {
    // RFC 8461 §3.3: senders must not follow redirects when fetching the policy.
    res = await safeFetch(url, { ...fetchOpts(r, budget), noFollow: true });
  } catch (e) {
    return {
      status: "fail",
      summary: `The record says there's a policy, but it can't be fetched (${fetchError(e)}), so senders can't use it.`,
      fix: `Serve the policy at ${url} over HTTPS with a valid certificate for mta-sts.${domain}.`,
      facts,
    };
  }
  const { status } = res.response;
  if (status !== 200) {
    await res.response.body?.cancel();
    return {
      status: "fail",
      summary: `The record says there's a policy, but ${url} answers ${status}${status >= 300 && status < 400 ? " (senders don't follow redirects)" : ""}, so senders can't use it.`,
      fix: `Serve the policy directly at ${url}.`,
      facts,
    };
  }
  const policy = parseStsPolicy(await readCapped(res.response));
  facts.push(fact("Mode", policy.mode ?? "missing"));
  if (policy.mx.length > 0) facts.push(fact("Mail servers allowed", policy.mx.join(", ")));
  if (policy.maxAge !== undefined) facts.push(fact("Cached for", `${Math.floor(policy.maxAge / 86_400)} days`));
  const type = (res.response.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();

  if (policy.version !== "STSv1" || !["enforce", "testing", "none"].includes(policy.mode ?? "") || policy.mx.length === 0 || policy.maxAge === undefined) {
    return {
      status: "fail",
      summary: "The policy file is incomplete or malformed (it needs version: STSv1, a mode, mx lines and max_age), so senders ignore it.",
      fix,
      facts,
    };
  }
  if (policy.mode === "none") {
    return { status: "warn", summary: "MTA-STS is published but switched off (mode: none).", fix: "Set mode: testing, then enforce once TLS reports show no failures.", facts };
  }
  const uncovered = mxHosts.filter((h) => !policy.mx.some((p) => mxMatches(p, h)));
  if (uncovered.length > 0) {
    const enforce = policy.mode === "enforce";
    return {
      status: enforce ? "fail" : "warn",
      summary: enforce
        ? `The policy doesn't list ${uncovered.join(", ")}, so senders that honour MTA-STS will refuse to deliver mail there.`
        : `The policy doesn't list ${uncovered.join(", ")}; switching to enforce now would block mail to it.`,
      fix: `Add an mx: line for ${uncovered.join(", ")} to the policy and publish a new id in the TXT record.`,
      facts,
    };
  }
  if (type !== "text/plain") {
    return {
      status: "warn",
      summary: `The policy is served as ${type || "no content type"} instead of text/plain, and some senders reject that.`,
      fix: `Serve ${url} with Content-Type: text/plain.`,
      facts,
    };
  }
  if (policy.mode === "testing") {
    return {
      status: "warn",
      summary: "MTA-STS is in testing mode: senders report failures but still deliver over unencrypted connections.",
      fix: "Switch to mode: enforce once TLS reports show no failures.",
      facts,
    };
  }
  if (policy.maxAge < 86_400) {
    return {
      status: "warn",
      summary: "MTA-STS is enforced, but senders only remember the policy for under a day, which leaves gaps.",
      fix: "Raise max_age to at least 604800 (one week).",
      facts,
    };
  }
  return { status: "pass", summary: "MTA-STS is enforced: senders must use encrypted, verified connections to your mail servers.", facts };
}

// ---------- TLS-RPT (RFC 8460) ----------

export async function tlsRptCheck(r: Resolver, domain: string, receivesMail: boolean): Promise<Check> {
  if (!receivesMail) return NO_MAIL;
  const records = (await r.txt(`_smtp._tls.${domain}`)).filter((t) => /^v=TLSRPTv1\s*(;|$)/i.test(t));
  const fix = `Publish a TXT record at _smtp._tls.${domain}: v=TLSRPTv1; rua=mailto:tls-reports@${domain}`;
  if (records.length === 0) {
    return {
      status: "warn",
      summary: "No TLS reporting, so you won't hear when senders can't make an encrypted connection to your mail servers.",
      fix,
      facts: [],
    };
  }
  if (records.length > 1) {
    return { status: "fail", summary: "There's more than one TLS-RPT record, so senders send no reports.", fix: `Keep one TXT record at _smtp._tls.${domain}.`, facts: [] };
  }
  const rua = (parseTagList(records[0]!).tags.get("rua") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const facts = [fact("Record", records[0]!)];
  if (rua.length === 0 || !rua.every((u) => /^(mailto:\S+@\S+|https:\/\/\S+)$/i.test(u))) {
    return {
      status: "fail",
      summary: "The TLS-RPT record has no valid rua= address (it must be mailto: or https:), so no reports are sent.",
      fix,
      facts,
    };
  }
  return { status: "pass", summary: `Senders report TLS problems to ${rua.join(", ")}.`, facts };
}

// ---------- BIMI ----------

/** `dmarcStatus`: the DMARC check's result; it passes only when p=quarantine or p=reject is in effect. */
export async function bimiCheck(r: Resolver, domain: string, dmarcStatus: CheckStatus): Promise<Check> {
  const records = (await r.txt(`default._bimi.${domain}`)).filter((t) => /^v=BIMI1\s*(;|$)/i.test(t));
  if (records.length === 0) {
    return {
      status: "info",
      summary: "No BIMI record. It's optional: it shows your logo next to your email in some inboxes, once DMARC is at quarantine or reject.",
      facts: [],
    };
  }
  const tags = parseTagList(records[0]!).tags;
  const logo = tags.get("l") ?? "";
  const authority = tags.get("a") ?? "";
  const facts = [fact("Logo", logo || "none"), fact("Mark certificate", authority || "none")];
  if (!logo && !authority) return { status: "info", summary: "The BIMI record declines to show a logo.", facts };
  if (records.length > 1) {
    return { status: "fail", summary: "There's more than one BIMI record, so inboxes show no logo.", fix: `Keep one TXT record at default._bimi.${domain}.`, facts };
  }
  if (!/^https:\/\/\S+$/i.test(logo)) {
    return { status: "fail", summary: "The BIMI logo address must be an https:// URL, so inboxes ignore it.", fix: "Point l= at your SVG Tiny PS logo over https://.", facts };
  }
  if (dmarcStatus === "skipped") return { status: "skipped", summary: "Couldn't check this time (DMARC wasn't checked).", facts };
  if (dmarcStatus !== "pass") {
    return {
      status: "warn",
      summary: "A BIMI logo is published, but inboxes won't show it until DMARC is at quarantine or reject.",
      fix: "Fix the DMARC check above first.",
      facts,
    };
  }
  return {
    status: "pass",
    summary: authority
      ? "Your logo is published for inboxes that support BIMI, with a mark certificate."
      : "Your logo is published for inboxes that support BIMI. Without a mark certificate (a=), Gmail and Apple Mail won't show it.",
    facts,
  };
}

// ---------- CAA (RFC 8659) ----------

export interface CaaRecord {
  critical: boolean;
  tag: string;
  value: string;
}

/** Parse one CAA answer as the DoH JSON API gives it: `0 issue "letsencrypt.org"`. Null if unreadable. */
export function parseCaa(data: string): CaaRecord | null {
  const m = /^(\d{1,3})\s+([A-Za-z0-9]+)\s+"((?:[^"\\]|\\.)*)"$/.exec(data.trim());
  if (!m) return null;
  return { critical: (Number(m[1]) & 128) !== 0, tag: m[2]!.toLowerCase(), value: m[3]!.replace(/\\(.)/g, "$1") };
}

/** The CA domain an issue/issuewild value names, or "" for ";" (no CA may issue). */
const caName = (value: string) => value.split(";")[0]!.trim().toLowerCase();

export async function caaCheck(r: Resolver, domain: string): Promise<Check> {
  // RFC 8659 §3: use the records at the closest name up the tree that has any. We stop at the registrable domain.
  const top = orgDomain(domain);
  const labels = domain.split(".");
  let records: CaaRecord[] = [];
  let at = domain;
  for (let i = 0; i < labels.length; i++) {
    at = labels.slice(i).join(".");
    const answer = await r.query(at, "CAA");
    if (answer.status === 2) throw new Error("SERVFAIL");
    const found = answer.records.filter((x) => x.type === DNS_TYPES.CAA).map((x) => parseCaa(x.data)).filter((x) => x !== null);
    if (found.length > 0) {
      records = found;
      break;
    }
    if (at === top) break;
  }

  const fix = `Add a CAA record at ${top} naming the certificate authority you use, e.g. 0 issue "letsencrypt.org" (add one per CA).`;
  if (records.length === 0) {
    return { status: "warn", summary: "No CAA record, so any certificate authority may issue certificates for this domain.", fix, facts: [] };
  }
  const issue = records.filter((c) => c.tag === "issue").map((c) => caName(c.value));
  const wild = records.filter((c) => c.tag === "issuewild").map((c) => caName(c.value));
  const iodef = records.filter((c) => c.tag === "iodef").map((c) => c.value);
  const unknownCritical = records.filter((c) => c.critical && !["issue", "issuewild", "iodef"].includes(c.tag));
  const list = (names: string[]) => (names.filter(Boolean).length > 0 ? [...new Set(names.filter(Boolean))].join(", ") : "none");
  const facts = [fact("Allowed CAs", list(issue))];
  if (wild.length > 0) facts.push(fact("Allowed for wildcards", list(wild)));
  if (iodef.length > 0) facts.push(fact("Reports to", iodef.join(", ")));
  if (at !== domain) facts.push(fact("Inherited from", at));

  if (unknownCritical.length > 0) {
    return {
      status: "warn",
      summary: `CAA has a critical tag certificate authorities don't recognise (${unknownCritical[0]!.tag}), so they must refuse to issue.`,
      fix: "Remove the critical flag (128) or the unknown tag.",
      facts,
    };
  }
  if (issue.length === 0 && wild.length === 0) {
    return { status: "warn", summary: "CAA only sets a reporting address, so any certificate authority may still issue.", fix, facts };
  }
  if (issue.length > 0 && issue.every((n) => n === "")) {
    return {
      status: "warn",
      summary: 'CAA forbids every certificate authority (issue ";"), so no certificate can be issued or renewed.',
      fix: "If the site needs HTTPS, name the CA you use instead.",
      facts,
    };
  }
  return { status: "pass", summary: `Only ${list(issue.length > 0 ? issue : wild)} may issue certificates.`, facts };
}

// ---------- security.txt (RFC 9116) ----------

export interface SecurityTxt {
  contact: string[];
  expires: string[];
  policy: string[];
}

/** Fields from a security.txt, ignoring comments and OpenPGP cleartext signature lines. */
export function parseSecurityTxt(text: string): SecurityTxt {
  const out: SecurityTxt = { contact: [], expires: [], policy: [] };
  for (const line of text.split(/\r?\n/)) {
    const m = /^([A-Za-z-]+):\s*(.+?)\s*$/.exec(line);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    if (key === "contact" || key === "expires" || key === "policy") out[key].push(m[2]!);
  }
  return out;
}

export async function securityTxtCheck(r: Resolver, budget: Budget, domain: string, probe: WebProbe, now: number): Promise<Check> {
  if (!probe.hasAddress) return { status: "info", summary: "No website at this domain, so there's nothing to check.", facts: [] };
  if ("error" in probe.https) return { status: "skipped", summary: "Skipped: the site doesn't load over HTTPS.", facts: [] };
  const url = `https://${domain}/.well-known/security.txt`;
  const fix = `Publish ${url} with a Contact: line (an email address or web form) and an Expires: date less than a year away. securitytxt.org can generate one.`;
  const missing = (why: string): Check => ({
    status: "warn",
    summary: `No security.txt (${why}), so people who find a vulnerability have no published way to reach you.`,
    fix,
    facts: [],
  });

  let res: Awaited<ReturnType<typeof safeFetch>>;
  try {
    res = await safeFetch(url, fetchOpts(r, budget));
  } catch (e) {
    return { status: "skipped", summary: `Couldn't check this time (${fetchError(e)}).`, facts: [] };
  }
  const { status, headers } = res.response;
  if (status >= 500) {
    await res.response.body?.cancel();
    return { status: "skipped", summary: `Couldn't check this time (the site answered ${status}).`, facts: [] };
  }
  if (status !== 200) {
    await res.response.body?.cancel();
    return missing(`the site answers ${status}`);
  }
  const body = await readCapped(res.response);
  // Many sites answer every path with their home page; that isn't a security.txt.
  if ((headers.get("content-type") ?? "").toLowerCase().includes("text/html") || /^\s*</.test(body)) {
    return missing("the address returns a web page instead");
  }
  const txt = parseSecurityTxt(body);
  const facts = txt.contact.slice(0, 3).map((c) => fact("Contact", c));
  if (txt.expires[0]) facts.push(fact("Expires", txt.expires[0]));
  if (txt.policy[0]) facts.push(fact("Policy", txt.policy[0]));
  if (res.hops.length > 1) facts.push(fact("Served from", res.url));

  if (txt.contact.length === 0) {
    return { status: "fail", summary: "security.txt has no Contact: line, so it doesn't say how to report a problem.", fix, facts };
  }
  if (txt.expires.length === 0) {
    return { status: "warn", summary: "security.txt has no Expires: date, which RFC 9116 requires so readers know it's current.", fix, facts };
  }
  const expires = Date.parse(txt.expires[0]!);
  if (Number.isNaN(expires)) {
    return { status: "warn", summary: `security.txt's Expires: date "${txt.expires[0]}" isn't a valid date.`, fix: "Use an ISO 8601 date, e.g. 2027-06-30T00:00:00Z.", facts };
  }
  if (expires < now) {
    return {
      status: "warn",
      summary: "security.txt has expired, so readers can't trust its contact details are still current.",
      fix: "Check the contact details and move Expires: to a date less than a year away.",
      facts,
    };
  }
  return { status: "pass", summary: "Publishes a security contact for reporting vulnerabilities.", facts };
}
