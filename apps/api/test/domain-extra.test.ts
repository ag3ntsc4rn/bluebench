import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type CheckId, type DomainReport } from "@bluebench/shared";
import { REPORT_BUDGET, runReport } from "../src/domain/report.ts";
import { mxMatches, parseCaa, parseSecurityTxt, parseStsPolicy, readCapped } from "../src/domain/extra.ts";
import { goodDomain, mockNet, type FakeNet } from "./net.ts";

let n = 0;
const uniq = () => `extra${n++}-${Date.now()}.test`;
const openQuota = {
  idFromName: () => ({}),
  get: () => ({ acquire: async () => ({ ok: true }) }),
} as unknown as typeof env.PROVIDER_QUOTA;
const deps = { env: { ...env, PROVIDER_QUOTA: openQuota }, tier: "anon" as const, waitUntil: () => {} };
const byId = (r: DomainReport) => Object.fromEntries(r.checks.map((c) => [c.id, c])) as Record<CheckId, DomainReport["checks"][number]>;
const outbound = (calls: string[]) => calls.filter((u) => new URL(u).hostname !== "challenges.cloudflare.com").length;
const inDays = (d: number) => new Date(Date.now() + d * 86_400_000).toISOString().slice(0, 19) + "Z";

const POLICY = (d: string, mode = "enforce", mx = `*.${d}`) => `version: STSv1\r\nmode: ${mode}\r\nmx: ${mx}\r\nmax_age: 604800\r\n`;

/** goodDomain plus everything the extra checks look for. */
function wellRun(d: string): FakeNet {
  const net = goodDomain(d);
  Object.assign(net.dns!, {
    [`_mta-sts.${d}`]: { TXT: ["v=STSv1; id=20261206T000000"] },
    [`mta-sts.${d}`]: { A: ["93.184.215.15"] },
    [`_smtp._tls.${d}`]: { TXT: [`v=TLSRPTv1; rua=mailto:tls@${d}`] },
    [`default._bimi.${d}`]: { TXT: [`v=BIMI1; l=https://${d}/logo.svg; a=https://${d}/vmc.pem`] },
  });
  net.dns![d]!.CAA = ['0 issue "letsencrypt.org"', `0 iodef "mailto:security@${d}"`];
  Object.assign(net.sites!, {
    [`https://mta-sts.${d}/.well-known/mta-sts.txt`]: { headers: { "content-type": "text/plain" }, body: POLICY(d) },
    [`https://${d}/.well-known/security.txt`]: {
      headers: { "content-type": "text/plain; charset=utf-8" },
      body: `# hi\nContact: mailto:security@${d}\nExpires: ${inDays(200)}\nPolicy: https://${d}/disclosure\n`,
    },
  });
  return net;
}

afterEach(() => vi.restoreAllMocks());

describe("extra checks in a report", () => {
  it("pass for a well-run domain, aren't graded, and stay within budget", async () => {
    const d = uniq();
    const calls = mockNet(wellRun(d));
    const r = await runReport(d, deps);
    const c = byId(r);
    for (const id of ["mtasts", "tlsrpt", "bimi", "caa", "securitytxt"] as const) {
      expect(c[id].status, `${id}: ${c[id].summary}`).toBe("pass");
    }
    expect(c.caa.facts).toContainEqual({ label: "Allowed CAs", value: "letsencrypt.org" });
    expect(c.securitytxt.facts).toContainEqual({ label: "Contact", value: `mailto:security@${d}` });
    expect(r.checks.map((x) => x.id).slice(-5)).toEqual(["mtasts", "tlsrpt", "bimi", "caa", "securitytxt"]);
    expect(r.score).toBe(100);
    expect(outbound(calls)).toBeLessThanOrEqual(REPORT_BUDGET);
  });

  it("don't change the grade when they all warn", async () => {
    const d = uniq();
    const net = goodDomain(d); // no MTA-STS, TLS-RPT, CAA or security.txt
    net.sites![`https://${d}/.well-known/security.txt`] = { status: 404 };
    mockNet(net);
    const r = await runReport(d, deps);
    const c = byId(r);
    expect(r).toMatchObject({ grade: "A", score: 100 });
    for (const id of ["mtasts", "tlsrpt", "caa", "securitytxt"] as const) expect(c[id].status, id).toBe("warn");
    expect(c.bimi.status).toBe("info");
    expect(c.securitytxt.summary).toContain("answers 404");
  });

  it("never take budget from the graded checks", async () => {
    const d = uniq();
    const net = wellRun(d);
    const includes = Array.from({ length: 9 }, (_, i) => `include:f${i}.${d}`).join(" ");
    net.dns![d]!.TXT = [`v=spf1 ${includes} -all`];
    for (let i = 0; i < 9; i++) net.dns![`f${i}.${d}`] = { TXT: [`v=spf1 a mx ip4:192.0.2.${i}`] };
    // Find what the graded checks alone use, then give the report exactly that.
    const calls = mockNet(net);
    const full = await runReport(d, { ...deps, budget: 200 });
    const gradedOnly = calls.length - 7; // the extras' requests in this setup, counted below
    vi.restoreAllMocks();
    const calls2 = mockNet(net);
    const tight = await runReport(d, { ...deps, budget: gradedOnly });
    expect(calls2.length).toBe(gradedOnly);
    const graded = (r: DomainReport) => r.checks.slice(0, 9).map((x) => [x.id, x.status]);
    expect(graded(tight)).toEqual(graded(full));
    expect(byId(tight).mtasts).toMatchObject({ status: "skipped", summary: expect.stringContaining("budget") });
    // 7 = MTA-STS TXT + mta-sts A/AAAA + policy fetch, TLS-RPT TXT, BIMI TXT, CAA, security.txt fetch.
    expect(byId(full).caa.status).toBe("pass");
  });
});

describe("MTA-STS", () => {
  const run = async (tweak: (net: FakeNet, d: string) => void) => {
    const d = uniq();
    const net = wellRun(d);
    tweak(net, d);
    mockNet(net);
    return byId(await runReport(d, deps)).mtasts;
  };
  const policy = (d: string) => `https://mta-sts.${d}/.well-known/mta-sts.txt`;

  it("fails when enforce mode leaves a mail server out", async () => {
    const c = await run((net, d) => (net.sites![policy(d)]!.body = POLICY(d, "enforce", `mx1.${d}`)));
    expect(c).toMatchObject({ status: "fail", summary: expect.stringContaining("refuse to deliver") });
    expect(c.summary).toContain("mx2.");
  });

  it("warns in testing mode", async () => {
    const c = await run((net, d) => (net.sites![policy(d)]!.body = POLICY(d, "testing")));
    expect(c).toMatchObject({ status: "warn", summary: expect.stringContaining("testing mode") });
  });

  it("fails when the policy redirects, because senders don't follow", async () => {
    const c = await run((net, d) => (net.sites![policy(d)] = { status: 301, headers: { location: `https://${d}/sts.txt` } }));
    expect(c).toMatchObject({ status: "fail", summary: expect.stringContaining("don't follow redirects") });
  });

  it("fails when the record points at a policy that can't be fetched", async () => {
    const c = await run((net, d) => delete net.sites![policy(d)]);
    expect(c).toMatchObject({ status: "fail", summary: expect.stringContaining("can't be fetched") });
  });

  it("fails a record without an id", async () => {
    const c = await run((net, d) => (net.dns![`_mta-sts.${d}`] = { TXT: ["v=STSv1;"] }));
    expect(c).toMatchObject({ status: "fail", summary: expect.stringContaining("no valid id") });
  });

  it("warns when the policy isn't text/plain", async () => {
    const c = await run((net, d) => (net.sites![policy(d)]!.headers = { "content-type": "text/html" }));
    expect(c).toMatchObject({ status: "warn", summary: expect.stringContaining("text/html") });
  });

  it("is not applicable without MX records", async () => {
    const c = await run((net, d) => delete net.dns![d]!.MX);
    expect(c.status).toBe("info");
  });
});

describe("TLS-RPT, BIMI, CAA, security.txt", () => {
  const run = async (tweak: (net: FakeNet, d: string) => void) => {
    const d = uniq();
    const net = wellRun(d);
    tweak(net, d);
    mockNet(net);
    return { d, c: byId(await runReport(d, deps)) };
  };

  it("fails TLS-RPT without a usable rua", async () => {
    const { c } = await run((net, d) => (net.dns![`_smtp._tls.${d}`] = { TXT: ["v=TLSRPTv1; rua=tls@example.org"] }));
    expect(c.tlsrpt.status).toBe("fail");
  });

  it("warns about BIMI while DMARC isn't enforcing", async () => {
    const { c } = await run((net, d) => (net.dns![`_dmarc.${d}`] = { TXT: ["v=DMARC1; p=none"] }));
    expect(c.bimi).toMatchObject({ status: "warn", summary: expect.stringContaining("won't show it") });
  });

  it("finds CAA on the parent domain", async () => {
    const d = uniq();
    const net = wellRun(d);
    net.dns![`www.${d}`] = { A: ["93.184.215.14"] };
    mockNet(net);
    const c = byId(await runReport(`www.${d}`, deps));
    expect(c.caa.status).toBe("pass");
    expect(c.caa.facts).toContainEqual({ label: "Inherited from", value: d });
  });

  it("warns when CAA forbids every CA", async () => {
    const { c } = await run((net, d) => (net.dns![d]!.CAA = ['0 issue ";"']));
    expect(c.caa).toMatchObject({ status: "warn", summary: expect.stringContaining("forbids every") });
  });

  it("treats a home page served at /.well-known/security.txt as missing", async () => {
    const { c } = await run((net, d) => (net.sites![`https://${d}/.well-known/security.txt`] = { headers: { "content-type": "text/html" } }));
    expect(c.securitytxt).toMatchObject({ status: "warn", summary: expect.stringContaining("web page instead") });
  });

  it("warns about an expired security.txt and fails one without Contact", async () => {
    const expired = await run(
      (net, d) => (net.sites![`https://${d}/.well-known/security.txt`]!.body = `Contact: mailto:s@${d}\nExpires: ${inDays(-3)}\n`),
    );
    expect(expired.c.securitytxt).toMatchObject({ status: "warn", summary: expect.stringContaining("expired") });
    const noContact = await run((net, d) => (net.sites![`https://${d}/.well-known/security.txt`]!.body = `Expires: ${inDays(30)}\n`));
    expect(noContact.c.securitytxt.status).toBe("fail");
  });
});

describe("parsers", () => {
  it("matches MTA-STS mx patterns like senders do (one label for a wildcard)", () => {
    expect(mxMatches("mx.example.com", "MX.example.com.")).toBe(true);
    expect(mxMatches("*.example.com", "mx1.example.com")).toBe(true);
    expect(mxMatches("*.example.com", "a.b.example.com")).toBe(false);
    expect(mxMatches("*.example.com", "example.com")).toBe(false);
  });

  it("parses a policy file, keeping the first version and mode", () => {
    expect(parseStsPolicy("version: STSv1\nmode: Enforce\nmode: none\nmx: a.test.\nmx: *.b.test\nmax_age: 86400\nextra: x")).toEqual({
      version: "STSv1",
      mode: "enforce",
      mx: ["a.test", "*.b.test"],
      maxAge: 86400,
    });
  });

  it("parses CAA answers, including the critical flag and escapes", () => {
    expect(parseCaa('0 issue "letsencrypt.org"')).toEqual({ critical: false, tag: "issue", value: "letsencrypt.org" });
    expect(parseCaa('128 tbs "x\\"y"')).toEqual({ critical: true, tag: "tbs", value: 'x"y' });
    expect(parseCaa("\\# 5 00 05 69 73 73")).toBeNull();
  });

  it("reads security.txt fields and skips signature armour", () => {
    const t = parseSecurityTxt("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@b.test\ncontact: https://b.test/report\nExpires: 2027-01-01T00:00:00Z\n");
    expect(t).toEqual({ contact: ["mailto:a@b.test", "https://b.test/report"], expires: ["2027-01-01T00:00:00Z"], policy: [] });
  });

  it("stops reading a body at the cap", async () => {
    const big = new Response("x".repeat(100_000));
    expect((await readCapped(big, 1000)).length).toBe(1000);
  });
});
