// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseWatchConfig, runAudit } from "../src/audit.ts";
import { loadOrCreateKeys, MANIFEST_FILE } from "../src/audit-sign.ts";
import { afterRun, canonical, openLabel, saveKey, sealLabel, serviceCommand, ATTEST_FORMAT } from "../src/audit-service.ts";
import { auditCommand } from "../src/audit-cli.ts";
import { checkFile, checkSigned, EVIDENCE_FORMAT, saveEvidence, saveStatement, sparkline, SPARK, STATEMENT_FORMAT, type Evidence, type Signed, type Statement } from "../src/statements.ts";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const KEY = "BENTHIC-TEST-0000-0001";
const quiet = async <T>(fn: () => Promise<T>): Promise<{ out: string; value: T }> => {
  const keep = { log: console.log, err: console.error };
  let out = "";
  console.log = (...a: unknown[]) => { out += a.join(" ") + "\n"; };
  console.error = (...a: unknown[]) => { out += a.join(" ") + "\n"; };
  try { const value = await fn(); return { out, value }; } finally { console.log = keep.log; console.error = keep.err; }
};

function signer() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const keys = [{ keyId: "0123456789abcdef", publicKey: publicKey.export({ type: "spki", format: "pem" }).toString() }];
  const seal = <T>(body: T, labels: Record<string, string> = {}): Signed<T> => ({ body, note: "Hard Keel saw counts, not findings.", labels, alg: "ed25519", keyId: "0123456789abcdef", signature: sign(null, Buffer.from(canonical(body)), privateKey).toString("base64") });
  return { keys, seal };
}

const statement = (): Statement => ({
  format: STATEMENT_FORMAT, period: "2027-01", issuedAt: "2027-02-01T08:00:00.000Z",
  fleet: { servers: 2, added: 5, fixed: 7, avgFixDays: 3.4, urgentOpen: 1, advisoryMatches: 2 },
  servers: [
    { ref: "a1b2c3", runs: 31, firstAt: "2027-01-01T02:00:00.000Z", lastAt: "2027-01-31T02:00:00.000Z", grade: { start: "C", end: "B" }, score: { start: 61, end: 78 }, findings: { start: 20, end: 18 }, risks: { "weak-now": 1, "quantum-vulnerable": 17 }, added: 5, fixed: 7, avgFixDays: 3.4, urgentOpen: 1, points: [["2027-01-01", 61], ["2027-01-15", 70], ["2027-01-31", 78]] },
    { ref: "d4e5f6", runs: 4, firstAt: "2027-01-03T02:00:00.000Z", lastAt: "2027-01-24T02:00:00.000Z", grade: { start: "A", end: "A" }, score: { start: 94, end: 94 }, findings: { start: 2, end: 2 }, risks: {}, added: 0, fixed: 0, avgFixDays: null, urgentOpen: 0, points: [] },
  ],
});

test("a statement is checked against Hard Keel's keys before it's trusted", () => {
  const s = signer();
  const a = s.seal(statement());
  assert.equal(checkSigned(a, STATEMENT_FORMAT, s.keys).ok, true);
  assert.match(checkSigned(a, STATEMENT_FORMAT, []).text, /doesn't know/);
  assert.match(checkSigned({ ...a, body: { ...(a.body as any), fleet: { ...(a.body as any).fleet, fixed: 70 } } }, STATEMENT_FORMAT, s.keys).text, /changed after it was signed/);
  assert.match(checkSigned({ body: a.body }, STATEMENT_FORMAT, s.keys).text, /isn't signed/);
  assert.match(checkSigned(a, EVIDENCE_FORMAT, s.keys).text, /isn't one of/);
});

test("the statement page names servers with the license key and shows what changed", () => {
  const s = signer();
  const dir = tmp("st-");
  const a = s.seal(statement(), { a1b2c3: sealLabel(KEY, "Payments servers") });
  const saved = saveStatement(dir, a, (l) => openLabel(KEY, l), s.keys);
  assert.ok(saved.check.ok);
  const html = readFileSync(saved.html, "utf8");
  assert.match(html, /January 2027/);
  assert.match(html, /Payments servers/);
  assert.match(html, /Server d4e5f6/); // no name sent for it
  assert.match(html, /C → B/);
  assert.match(html, /Hard Keel&#39;s key 0123456789abcdef confirms it/);
  assert.ok(!/<script/i.test(html));
  // The JSON is saved exactly as served, so it can be checked again later or elsewhere.
  assert.equal(checkFile(saved.json, s.keys).ok, true);
  writeFileSync(saved.json, readFileSync(saved.json, "utf8").replace('"fixed": 7', '"fixed": 9'));
  assert.equal(checkFile(saved.json, s.keys).ok, false);
});

test("names can't break the page", () => {
  const s = signer();
  const a = s.seal(statement(), { a1b2c3: sealLabel(KEY, "<img src=x onerror=alert(1)>") });
  const saved = saveStatement(tmp("st-"), a, (l) => openLabel(KEY, l), s.keys);
  assert.ok(!readFileSync(saved.html, "utf8").includes("<img src=x"));
});

test("the sparkline keeps its size and stays inside it", () => {
  assert.deepEqual(SPARK, { w: 113, h: 29 });
  assert.equal(sparkline([["2027-01-01", 50]]), "");
  const svg = sparkline([["2027-01-01", 0], ["2027-01-02", 100], ["2027-01-03", 140]]);
  for (const [, x, y] of svg.matchAll(/([\d.]+),([\d.]+)/g)) {
    assert.ok(Number(x) >= 0 && Number(x) <= 113);
    assert.ok(Number(y) >= 0 && Number(y) <= 29);
  }
});

async function oneRun(env: NodeJS.ProcessEnv) {
  const dir = tmp("st-run-");
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "pay.py"), "key = RSA.generate(2048)\n");
  const text = "name: Payments servers\njobs:\n  - name: App\n    folder: app\n";
  writeFileSync(join(dir, "benthic.watch.yml"), text);
  const cfg = parseWatchConfig(text, join(dir, "benthic.watch.yml"));
  const run = await runAudit(cfg, { mode: "audit", trigger: "test", keys: loadOrCreateKeys(join(env.BENTHIC_CONFIG!, "..", "keys"), false), deps: { version: "1.0.0" } });
  return { cfg, run };
}

test("the evidence pack holds the signed list, this server's run folders it names, and the standards map", async () => {
  const s = signer();
  const env = { BENTHIC_CONFIG: join(tmp("st-cfg-"), "benthic.json") };
  const { cfg, run } = await oneRun(env);
  const manifest = createHash("sha256").update(readFileSync(join(run.dir, MANIFEST_FILE))).digest("hex");
  const body: Evidence = {
    format: EVIDENCE_FORMAT, issuedAt: "2027-03-01T00:00:00.000Z", from: "2027-01-01T00:00:00.000Z", to: "2027-02-28T23:59:59.999Z",
    servers: [
      { ref: "a1b2c3", runs: [{ at: "2027-01-02T02:00:00.000Z", manifest, findings: 3, risks: { "quantum-vulnerable": 2, "weak-now": 1 }, grade: "C", score: 60 }] },
      { ref: "d4e5f6", runs: [{ at: "2027-01-05T02:00:00.000Z", manifest: "f".repeat(64), findings: 0, risks: {}, grade: "A+", score: 100 }] },
    ],
  };
  const out = tmp("st-ev-");
  const saved = saveEvidence(out, s.seal(body, { a1b2c3: sealLabel(KEY, "Payments servers") }), join(cfg.out, "runs"), (l) => openLabel(KEY, l), s.keys);
  assert.ok(saved.check.ok);
  assert.equal(saved.copied, 1);
  assert.ok(saved.folder.endsWith("evidence-2027-01-01-to-2027-02-28"));
  assert.ok(existsSync(join(saved.folder, "runs", run.dir.split(/[\\/]/).pop()!, MANIFEST_FILE)));
  const readme = readFileSync(join(saved.folder, "README.md"), "utf8");
  for (const want of ["PCI DSS 12.3.3", "PCI DSS 4.2.1.1", "A.8.24", "CC6.1 and CC6.7", "NIST transition timelines", "CNSA 2.0", "Payments servers (a1b2c3)", "since 2027-01-02", "1 urgent item"]) assert.ok(readme.includes(want), want);
  assert.ok(!/\bcrypto\b/i.test(readme));
  assert.equal(checkFile(join(saved.folder, "evidence.json"), s.keys).ok, true);
});

test("benthic audit report and evidence: saved where asked, and a key Benthic doesn't know is reported", async () => {
  const s = signer();
  const env = { BENTHIC_CONFIG: join(tmp("st-cfg-"), "benthic.json") };
  saveKey(KEY, env);
  const sent: { path: string; body: any }[] = [];
  const fetch = (async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname;
    const body = JSON.parse(String(init.body));
    sent.push({ path, body });
    if (path === "/v1/audit/statement") return Response.json({ periods: ["2027-01", "2026-12"], statement: s.seal(statement()) });
    if (path === "/v1/audit/evidence") return Response.json(s.seal<Evidence>({ format: EVIDENCE_FORMAT, issuedAt: "2027-03-01T00:00:00.000Z", from: body.from, to: body.to, servers: [{ ref: "a1b2c3", runs: [{ at: "2027-01-02T02:00:00.000Z", manifest: null, findings: 1, risks: {}, grade: "B", score: 80 }] }] }));
    return Response.json({ error: "no" }, { status: 404 });
  }) as unknown as typeof globalThis.fetch;
  const out = tmp("st-out-");
  const r = await quiet(() => serviceCommand("report", [`--out=${out}`], undefined, { env, fetch }));
  // The test service signs with a throwaway key, which the real Benthic rightly doesn't know.
  assert.equal(r.value, 1);
  assert.match(r.out, /doesn't know/);
  assert.match(r.out, /Other months kept: 2026-12/);
  assert.ok(existsSync(join(out, "statement-2027-01.html")));
  assert.deepEqual(sent.at(-1)!.body, { key: KEY });
  assert.equal((await quiet(() => serviceCommand("report", ["2027-13"], undefined, { env, fetch }))).value, 2);
  await quiet(() => serviceCommand("report", ["2026-12", `--out=${out}`], undefined, { env, fetch }));
  assert.equal(sent.at(-1)!.body.period, "2026-12");
  const e = await quiet(() => serviceCommand("evidence", ["--from=2027-01-01", "--to=2027-01-31", "--ref=a1b2c3", `--out=${out}`], undefined, { env, fetch }));
  assert.match(e.out, /1 runs listed, 0 run folders/);
  assert.deepEqual(sent.at(-1)!.body, { key: KEY, from: "2027-01-01T00:00:00.000Z", to: "2027-01-31T23:59:59.999Z", ref: "a1b2c3" });
  assert.equal((await quiet(() => serviceCommand("evidence", ["--from=2027-02-01", "--to=2027-01-01"], undefined, { env, fetch }))).value, 2);
  assert.equal((await quiet(() => serviceCommand("evidence", ["--from=2025-01-01", "--to=2027-01-01"], undefined, { env, fetch }))).value, 2);
  // benthic audit verify reads a saved paper too.
  const v = await quiet(() => auditCommand(["verify", join(out, "statement-2027-01.json")], "1.0.0", { env }));
  assert.equal(v.value.code, 1);
  assert.match(v.out, /The statement for 2027-01 is not good/);
});

test("the first check-in after a month ends saves that month's statement next to the runs", async () => {
  const s = signer();
  const env = { BENTHIC_CONFIG: join(tmp("st-cfg-"), "benthic.json") };
  saveKey(KEY, env);
  const { cfg, run } = await oneRun(env);
  const fetch = (async (url: string) => {
    const path = new URL(url).pathname;
    if (path === "/v1/audit/record") return Response.json({ changes: { added: 0, gone: 0 }, runs: 9, ref: "a1b2c3", alert: "none", statement: "2027-01" });
    if (path === "/v1/audit/statement") return Response.json({ periods: ["2027-01"], statement: s.seal(statement()) });
    if (path === "/v1/audit/sign") return Response.json({ error: "Signing isn't available right now." }, { status: 503 });
    return Response.json({ error: "no" }, { status: 404 });
  }) as unknown as typeof globalThis.fetch;
  const lines = await afterRun(cfg, run, "1.0.0", { env, fetch });
  assert.ok(lines.some((l) => /Monthly statement for 2027-01 saved/.test(l)), lines.join("\n"));
  assert.ok(existsSync(join(cfg.out, "reports", "statement-2027-01.json")));
  assert.equal(ATTEST_FORMAT, "hardkeel-benthic-attestation/v1");
});
