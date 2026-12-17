// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseWatchConfig, runAudit } from "../src/audit.ts";
import { loadOrCreateKeys, verifyRun, MANIFEST_FILE } from "../src/audit-sign.ts";
import { afterRun, ATTESTATION_FILE, canonical, installOf, itemHash, machineHash, machineIdOf, openLabel, profileHash, saveKey, savedKey, sealLabel, removeKey, seatCheck, serviceCommand, verifyAttestation, ATTEST_FORMAT } from "../src/audit-service.ts";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const quiet = async <T>(fn: () => Promise<T>): Promise<T> => {
  const keep = { log: console.log, err: console.error };
  console.log = () => {};
  console.error = () => {};
  try { return await fn(); } finally { console.log = keep.log; console.error = keep.err; }
};

// A stand-in for audit.hardkeel.com that signs with a throwaway key and records what it was sent.
function fakeService(history: any[] = []) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const sent: { path: string; body: any }[] = [];
  const fetch = (async (url: string, init: RequestInit): Promise<Response> => {
    const path = new URL(url).pathname;
    const body = JSON.parse(String(init.body));
    sent.push({ path, body });
    if (path === "/v1/audit/sign") {
      const signed = { manifestSha256: body.manifestSha256, attestedAt: "2026-12-15T09:00:00.000Z", install: body.install, tool: `hard-keel-benthic ${body.version}`, findings: body.findings, risks: body.risks };
      return Response.json({ format: ATTEST_FORMAT, body: signed, alg: "ed25519", keyId: "0123456789abcdef", signature: sign(null, Buffer.from(canonical(signed)), privateKey).toString("base64") });
    }
    if (path === "/v1/audit/record") return Response.json({ changes: { first: true }, runs: 1, ref: "a1b2c3", alert: "none" });
    if (path === "/v1/audit/history") return Response.json({ seats: { paid: 2, active: 1 }, servers: history });
    if (path === "/v1/audit/retire") return Response.json({ retired: 1, ref: body.ref ?? "a1b2c3" });
    if (path === "/v1/audit/forget") return Response.json({ forgot: 1 });
    return Response.json({ error: "That license key isn't active for Benthic watch and audit." }, { status: 403 });
  }) as unknown as typeof globalThis.fetch;
  return { fetch, sent, keys: [{ keyId: "0123456789abcdef", publicKey: pem }] };
}

async function oneRun(env: NodeJS.ProcessEnv) {
  const dir = tmp("bas-");
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "pay.py"), "pw = hashlib.md5(password)\nkey = RSA.generate(2048)\n");
  const text = "name: Payments servers\njobs:\n  - name: App\n    folder: app\n";
  writeFileSync(join(dir, "benthic.watch.yml"), text);
  const cfg = parseWatchConfig(text, join(dir, "benthic.watch.yml"));
  const run = await runAudit(cfg, { mode: "audit", trigger: "test", keys: loadOrCreateKeys(join(env.BENTHIC_CONFIG!, "..", "keys"), false), deps: { version: "1.0.0" } });
  return { cfg, run };
}

test("without a saved key, or offline, nothing is sent", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  const svc = fakeService();
  const { cfg, run } = await oneRun(env);
  assert.deepEqual(await afterRun(cfg, run, "1.0.0", { env, fetch: svc.fetch }), []);
  saveKey("BENTHIC-TEST-0000-0001", env);
  assert.deepEqual(await afterRun(cfg, run, "1.0.0", { env, fetch: svc.fetch, offline: true }), []);
  assert.equal(svc.sent.length, 0);
});

test("with a key: Hard Keel signs the manifest hash, and only hashes and counts leave", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  saveKey("BENTHIC-TEST-0000-0001", env);
  const svc = fakeService();
  const { cfg, run } = await oneRun(env);
  assert.ok(run.results[0].findings.length >= 1);
  const lines = await afterRun(cfg, run, "1.0.0", { env, fetch: svc.fetch });
  assert.match(lines[0], /Signed by Hard Keel/);
  assert.match(lines[1], /History started for Payments servers \(server a1b2c3\)/);
  const wire = JSON.stringify(svc.sent);
  for (const leak of ["pay.py", "app/", "hashlib", "password", "RSA.generate", run.dir, "Payments servers", machineIdOf() || "no-machine-id"]) assert.ok(!wire.includes(leak), leak);
  const s = svc.sent.find((x) => x.path === "/v1/audit/sign")!.body;
  assert.equal(s.manifestSha256, createHash("sha256").update(readFileSync(join(run.dir, MANIFEST_FILE))).digest("hex"));
  assert.equal(s.install, installOf(env).id);
  const r = svc.sent.find((x) => x.path === "/v1/audit/record")!.body;
  assert.deepEqual(Object.keys(r).sort(), ["at", "grade", "items", "key", "label", "machine", "manifestSha256", "profile", "risks", "score", "version"]);
  assert.match(r.grade, /^(A\+|[A-DF])$/);
  assert.ok(r.score >= 0 && r.score <= 100);
  assert.match(r.manifestSha256, /^[0-9a-f]{64}$/);
  assert.equal(r.machine, machineHash(installOf(env).id));
  assert.equal(r.profile, profileHash(installOf(env).secret, "Payments servers"));
  assert.equal(openLabel("BENTHIC-TEST-0000-0001", r.label), "Payments servers");
  assert.equal(openLabel("BENTHIC-OTHER-0000-0002", r.label), undefined);
  const hashes = Object.values(r.items as Record<string, string[]>).flat();
  assert.equal(hashes.length, s.findings);
  for (const h of hashes) assert.match(h, /^[0-9a-f]{16}$/);
  // The attestation sits beside the run without breaking the run's own signature, and checks out.
  assert.ok(verifyRun(run.dir).ok);
  assert.deepEqual(verifyAttestation(run.dir, svc.keys).ok, true);
  assert.match(verifyAttestation(run.dir, []).text, /doesn't know/);
  // Changing the manifest breaks Hard Keel's signature too.
  writeFileSync(join(run.dir, MANIFEST_FILE), readFileSync(join(run.dir, MANIFEST_FILE), "utf8") + "x\n");
  assert.equal(verifyAttestation(run.dir, svc.keys).ok, false);
});

test("item hashes are stable per install and differ between installs", () => {
  const a = installOf({ BENTHIC_CONFIG: join(tmp("bas-a-"), "benthic.json") });
  const b = installOf({ BENTHIC_CONFIG: join(tmp("bas-b-"), "benthic.json") });
  assert.equal(itemHash(a.secret, "App", "r|f|a||"), itemHash(a.secret, "App", "r|f|a||"));
  assert.notEqual(itemHash(a.secret, "App", "r|f|a||"), itemHash(b.secret, "App", "r|f|a||"));
});

test("a refused key or an unreachable service never fails the run", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  saveKey("BENTHIC-TEST-0000-0001", env);
  const { cfg, run } = await oneRun(env);
  const refuse = (async () => Response.json({ error: "That license key isn't active for Benthic watch and audit." }, { status: 403 })) as unknown as typeof fetch;
  const lines = await afterRun(cfg, run, "1.0.0", { env, fetch: refuse });
  assert.match(lines.join("\n"), /Not signed by Hard Keel this time: That license key isn't active/);
  const down = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
  assert.match((await afterRun(cfg, run, "1.0.0", { env, fetch: down })).join("\n"), /Couldn't reach/);
});

test("the key file is the owner's only, and removable", () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  assert.match(saveKey("not a key!", env), /doesn't look like/);
  saveKey("BENTHIC-TEST-0000-0001", env);
  assert.equal(savedKey(env), "BENTHIC-TEST-0000-0001");
  if (process.platform !== "win32") assert.equal(statSync(join(env.BENTHIC_CONFIG, "..", "benthic-key.txt")).mode & 0o077, 0);
  removeKey(env);
  assert.equal(savedKey(env), undefined);
});

test("the server hash mixes the machine id with this install, so clones without Benthic's folder differ", () => {
  assert.equal(machineHash("a".repeat(32), "m-1"), machineHash("a".repeat(32), "m-1"));
  assert.notEqual(machineHash("a".repeat(32), "m-1"), machineHash("b".repeat(32), "m-1"));
  assert.notEqual(machineHash("a".repeat(32), "m-1"), machineHash("a".repeat(32), "m-2"));
  assert.match(machineHash("a".repeat(32), ""), /^[0-9a-f]{64}$/);
  assert.equal(profileHash("c".repeat(64), "Web "), profileHash("c".repeat(64), "web"));
});

test("history needs a key, shows names only this key can read, and seats in use", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  const KEY = "BENTHIC-TEST-0000-0001";
  const svc = fakeService([{ ref: "a1b2c3", label: sealLabel(KEY, "web-01"), state: "active", last: "2026-12-15T09:00:00.000Z", runs: [] }]);
  assert.equal(await quiet(() => serviceCommand("history", [], "web", { env, fetch: svc.fetch })), 3);
  saveKey(KEY, env);
  const out: string[] = [];
  const keep = console.log;
  console.log = (t: string) => out.push(t);
  try { assert.equal(await serviceCommand("history", [], "web", { env, fetch: svc.fetch }), 0); } finally { console.log = keep; }
  assert.match(out.join("\n"), /Seats: 2 paid, 1 in use/);
  assert.match(out.join("\n"), /web-01  \[server a1b2c3\]/);
  assert.deepEqual(svc.sent.map((x) => Object.keys(x.body)), [["key"]]);
  assert.ok(ATTESTATION_FILE.endsWith(".json"));
});

test("retire frees this server's seat, or a named one's, and forget picks what to delete", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  const KEY = "BENTHIC-TEST-0000-0001";
  saveKey(KEY, env);
  const svc = fakeService([
    { ref: "a1b2c3", label: sealLabel(KEY, "old-web"), state: "active", last: "2026-12-15T09:00:00.000Z", runs: [] },
    { ref: "d4e5f6", label: sealLabel(KEY, "db"), state: "idle", last: "2026-11-01T09:00:00.000Z", runs: [] },
  ]);
  const o = { env, fetch: svc.fetch, machineId: "test-machine" };
  assert.equal(await quiet(() => serviceCommand("retire", [], undefined, o)), 0);
  assert.equal(await quiet(() => serviceCommand("retire", ["OLD-WEB"], undefined, o)), 0);
  assert.equal(await quiet(() => serviceCommand("retire", ["--ref=d4e5f6"], undefined, o)), 0);
  assert.equal(await quiet(() => serviceCommand("retire", ["nope"], undefined, o)), 1);
  const retires = svc.sent.filter((x) => x.path === "/v1/audit/retire").map((x) => x.body);
  assert.deepEqual(retires.map((b) => b.machine ?? b.ref), [machineHash(installOf(env).id, "test-machine"), "a1b2c3", "d4e5f6"]);
  assert.equal(await quiet(() => serviceCommand("forget", [], "web", o)), 0);
  assert.equal(await quiet(() => serviceCommand("forget", ["--all"], "web", o)), 0);
  assert.equal(await quiet(() => serviceCommand("forget", [], undefined, o)), 2);
  const forgets = svc.sent.filter((x) => x.path === "/v1/audit/forget").map((x) => x.body);
  assert.deepEqual(forgets[0], { key: KEY, machine: machineHash(installOf(env).id, "test-machine"), profile: profileHash(installOf(env).secret, "web") });
  assert.deepEqual(forgets[1], { key: KEY, all: true });
});

test("a busy minute is retried once after a pause, then left for the next run", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  saveKey("BENTHIC-TEST-0000-0001", env);
  const { cfg, run } = await oneRun(env);
  let calls = 0;
  const waits: number[] = [];
  const busy = (async () => { calls++; return Response.json({ error: "Too many requests at once. Try again in a minute." }, { status: 429 }); }) as unknown as typeof fetch;
  const lines = await afterRun(cfg, run, "1.0.0", { env, fetch: busy, sleep: async (ms) => { waits.push(ms); } });
  assert.equal(calls, 4);
  assert.equal(waits.length, 2);
  assert.ok(waits.every((ms) => ms >= 5_000 && ms < 40_000));
  assert.match(lines.join("\n"), /History not updated this time: Too many requests/);
});

test("a server without a seat is told so before it runs; an outage or offline mode never stops a run", async () => {
  const env = { BENTHIC_CONFIG: join(tmp("bas-cfg-"), "benthic.json") };
  const noKey = await seatCheck({ env, fetch: (async () => { throw new Error("not called"); }) as unknown as typeof fetch });
  assert.deepEqual(noKey, { ok: true });
  saveKey("BENTHIC-TEST-0000-0001", env);
  const sent: any[] = [];
  const full = (async (_u: string, init: RequestInit) => { sent.push(JSON.parse(String(init.body))); return Response.json({ error: "Your license covers 1 server, and one has checked in during the last 30 days.", code: "no_seat" }, { status: 409 }); }) as unknown as typeof fetch;
  const r = await seatCheck({ env, fetch: full, machineId: "box" });
  assert.equal(r.ok, false);
  assert.match((r as any).why, /covers 1 server/);
  assert.deepEqual(Object.keys(sent[0]).sort(), ["key", "machine"]);
  assert.equal(sent[0].machine, machineHash(installOf(env).id, "box"));
  assert.deepEqual(await seatCheck({ env, fetch: full, offline: true }), { ok: true });
  const down = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
  assert.deepEqual(await seatCheck({ env, fetch: down }), { ok: true });
  const other409 = (async () => Response.json({ error: "A newer run for this server is already recorded." }, { status: 409 })) as unknown as typeof fetch;
  assert.deepEqual(await seatCheck({ env, fetch: other409 }), { ok: true });
});
