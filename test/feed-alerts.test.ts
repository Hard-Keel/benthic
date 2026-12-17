// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ConfigError, parseWatchConfig, type AuditRun, type WatchConfig } from "../src/audit.ts";
import { saveKey, sealLabel } from "../src/audit-service.ts";
import { checkEnvelope, checkFeed, compareDeb, compareVersion, envelopeBytes, FEED_FORMAT, inRanges, loadAccess, markReported, matchCount, parsePurl, saveAccess, type Advisory, type Envelope } from "../src/feed.ts";
import type { FeedKey } from "../src/feed-keys.ts";
import { alertsCommand, dropWithdrawn, pushBody, pushUrgent, PUSH_GAP, PUSH_WAITING, reportMatches, urgentFromFeed, urgentFromRun } from "../src/alerts.ts";
import { afterFeed, FEED_EVERY } from "../src/audit-cli.ts";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const quiet = async <T>(fn: () => Promise<T>): Promise<{ value: T; out: string[]; err: string[] }> => {
  const keep = { log: console.log, err: console.error };
  const out: string[] = [];
  const err: string[] = [];
  console.log = (...a: unknown[]) => void out.push(a.join(" "));
  console.error = (...a: unknown[]) => void err.push(a.join(" "));
  try { return { value: await fn(), out, err }; } finally { console.log = keep.log; console.error = keep.err; }
};

const DAY = "2026-12-17";
const NOW = Date.parse("2026-12-17T10:00:00Z");

// A throwaway feed key, standing in for the one pinned at release.
function feedKey(): { key: FeedKey; seal: (feed: object, version: number, day?: string, issuedAt?: string) => { envelope: Envelope; dayKey: string } } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key: FeedKey = { keyId: "feedtest00000001", ed25519: publicKey.export({ type: "spki", format: "pem" }).toString() };
  const dayKey = randomBytes(32).toString("hex");
  const seal = (feed: object, version: number, day = DAY, issuedAt = new Date(NOW - 3_600_000).toISOString()) => {
    const nonce = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", Buffer.from(dayKey, "hex"), nonce);
    c.setAAD(Buffer.from(`hk-feed|${version}|${day}`));
    const data = Buffer.concat([c.update(JSON.stringify({ version, issuedAt, ...feed })), c.final(), c.getAuthTag()]).toString("base64");
    const e: Envelope = { format: FEED_FORMAT, version, issuedAt, day, nonce: nonce.toString("base64"), data, sig: { keyId: key.keyId, ed25519: "" } };
    e.sig.ed25519 = sign(null, envelopeBytes(e), privateKey).toString("base64");
    return { envelope: e, dayKey };
  };
  return { key, seal };
}

const adv = (id: string, severity: Advisory["severity"], match: Advisory["match"], extra: Partial<Advisory> = {}): Advisory => ({
  id, severity, title: `Test advisory ${id}`, fix: "Upgrade.", source: { name: "OSV", id: "GHSA-test", url: "https://osv.dev/" }, published: "2026-12-16", match, ...extra,
});

function setup(notify = "") {
  const root = tmp("bfa-");
  const env: NodeJS.ProcessEnv = { BENTHIC_CONFIG: join(root, "settings", "benthic.json"), BENTHIC_SERVICE: "https://audit.test", BENTHIC_FEED: "https://feed.test/feed.json" };
  const text = `name: Payments servers\njobs:\n  - name: App\n    folder: app\nout: ${join(root, "out")}\n${notify}`;
  const cfg = parseWatchConfig(text, join(root, "benthic.watch.yml"));
  return { root, env, cfg };
}

const inventory = (cfg: WatchConfig) => {
  mkdirSync(cfg.out, { recursive: true });
  writeFileSync(join(cfg.out, "feed-inventory.json"), JSON.stringify({ jobs: { App: { libraries: [{ ecosystem: "npm", name: "node-forge", version: "1.2.1" }, { ecosystem: "deb", namespace: "debian", name: "openssl", version: "3.0.11-1~deb12u2" }], algorithms: [{ name: "RSA", keySize: 1024 }, { name: "RSA", keySize: 3072 }], suites: ["TLS_RSA_WITH_RC4_128_SHA"], protocols: ["TLSv1.0"] } } }));
};

const fakeRun = (added: { risk: string; job: string }[]): AuditRun => ({ changes: { added, gone: [] }, results: [] } as unknown as AuditRun);

test("versions: dpkg order with epochs and tildes, and dotted versions with pre-releases", () => {
  assert.ok(compareDeb("3.0.11-1~deb12u2", "3.0.11-1") < 0);
  assert.ok(compareDeb("1:1.0", "2.0") > 0);
  assert.ok(compareDeb("1.2.10", "1.2.9") > 0);
  assert.equal(compareDeb("1.0-1", "1.0-1"), 0);
  assert.ok(compareVersion("1.10.0", "1.9.9") > 0);
  assert.ok(compareVersion("2.0.0-rc1", "2.0.0") < 0);
  assert.ok(compareVersion("v1.2.3", "1.2.3") === 0);
  assert.ok(inRanges("1.2.1", [{ introduced: "0", fixed: "1.3.0" }], "npm"));
  assert.ok(!inRanges("1.3.0", [{ introduced: "0", fixed: "1.3.0" }], "npm"));
  assert.ok(inRanges("2.4.0", [{ introduced: "2.0.0", lastAffected: "2.4.0" }], "npm"));
  assert.deepEqual(parsePurl("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77"), { ecosystem: "maven", name: "org.bouncycastle:bcprov-jdk18on", version: "1.77" });
  assert.deepEqual(parsePurl("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64"), { ecosystem: "deb", namespace: "debian", name: "openssl", version: "3.0.11-1~deb12u2" });
});

test("matching: libraries by range, algorithms by key size, suites and protocols by name", () => {
  const inv = { libraries: [{ ecosystem: "npm", name: "node-forge", version: "1.2.1" }], algorithms: [{ name: "RSA", keySize: 1024 }, { name: "RSA", keySize: 3072 }], suites: ["TLS_RSA_WITH_RC4_128_SHA"], protocols: ["TLSv1.0"] };
  assert.equal(matchCount(adv("HKA-2026-0001", "high", { library: { ecosystem: "npm", name: "node-forge", ranges: [{ fixed: "1.3.0" }] } }), inv), 1);
  assert.equal(matchCount(adv("HKA-2026-0002", "high", { library: { ecosystem: "npm", name: "node-forge", ranges: [{ fixed: "1.2.0" }] } }), inv), 0);
  assert.equal(matchCount(adv("HKA-2026-0003", "medium", { algorithm: { names: ["rsa"], keySizeBelow: 2048 } }), inv), 1);
  assert.equal(matchCount(adv("HKA-2026-0004", "low", { cipherSuite: { names: ["TLS_RSA_WITH_RC4_128_SHA"] } }), inv), 1);
  assert.equal(matchCount(adv("HKA-2026-0005", "low", { protocol: { names: ["TLSv1.0", "TLSv1.1"] } }), inv), 1);
});

test("envelope: a good signature opens; a changed byte, an unknown key or a missing one is refused", () => {
  const { key, seal } = feedKey();
  const { envelope } = seal({ advisories: [], withdrawn: [] }, 7);
  assert.equal(checkEnvelope(envelope, [key]).ok, true);
  assert.equal(checkEnvelope({ ...envelope, version: 8 }, [key]).ok, false);
  assert.equal(checkEnvelope({ ...envelope, sig: { ...envelope.sig, keyId: "someoneelse00000" } }, [key]).ok, false);
  assert.equal(checkEnvelope({ ...envelope, format: "other" }, [key]).ok, false);
  // An ML-DSA-65 key pinned for this key id means the envelope must carry that signature too.
  const withMl = { ...key, mldsa65: "not a key" };
  assert.equal(checkEnvelope(envelope, [withMl]).ok, true, "a key this Node can't load is skipped, Ed25519 still holds");
});

test("seat answer: day keys are kept, a bad or missing answer clears them", () => {
  const { env } = setup();
  const keys = { [DAY]: "a".repeat(64) };
  saveAccess({ keys, version: 3, withdrawn: ["HKA-2026-0009"] }, env, NOW);
  assert.deepEqual(loadAccess(env)?.keys, keys);
  saveAccess({ keys: { [DAY]: "short" }, version: 3, withdrawn: [] }, env, NOW);
  assert.equal(loadAccess(env), null);
  saveAccess(undefined, env, NOW);
  assert.equal(loadAccess(env), null);
});

test("feed check: matches on the server, reports only new ones, refuses older or stale feeds, drops withdrawn", async () => {
  const { key, seal } = feedKey();
  const { env, cfg } = setup();
  saveKey("BENTHIC-TEST-0000-0001", env);
  inventory(cfg);
  const feed = { advisories: [
    adv("HKA-2026-0101", "critical", { library: { ecosystem: "npm", name: "node-forge", ranges: [{ fixed: "1.3.0" }] } }),
    adv("HKA-2026-0102", "medium", { algorithm: { names: ["RSA"], keySizeBelow: 2048 } }),
    adv("HKA-2026-0103", "high", { library: { ecosystem: "deb", namespace: "debian", name: "openssl", ranges: [{ fixed: "3.0.11-1~deb12u1" }] } }),
    adv("HKA-2026-0104", "high", { protocol: { names: ["TLSv1.0"] } }),
  ], withdrawn: ["HKA-2026-0104"] };
  const { envelope, dayKey } = seal(feed, 12);
  saveAccess({ keys: { [DAY]: dayKey }, version: 10, withdrawn: [] }, env, NOW);
  let served: Envelope = envelope;
  let calls = 0;
  const fetch = (async () => (calls++, new Response(JSON.stringify(served), { headers: { etag: '"v12"' } }))) as unknown as typeof globalThis.fetch;

  const one = await checkFeed(cfg, { env, fetch, now: NOW, keys: [key] });
  assert.deepEqual(one.matches.map((m) => m.id).sort(), ["HKA-2026-0101", "HKA-2026-0102"], "openssl is past the fix, 0104 is withdrawn");
  assert.equal(one.fresh.length, 2);
  markReported(cfg, one.fresh.map((m) => m.id), NOW);
  const two = await checkFeed(cfg, { env, fetch, now: NOW, keys: [key] });
  assert.equal(two.matches.length, 2);
  assert.equal(two.fresh.length, 0, "already reported");

  served = seal(feed, 11).envelope;
  const older = await checkFeed(cfg, { env, fetch, now: NOW, keys: [key] });
  assert.match(older.lines[0], /Refused an older advisory feed/);

  served = seal(feed, 13, DAY, new Date(NOW - 4 * 86_400_000).toISOString()).envelope;
  const stale = await checkFeed(cfg, { env, fetch, now: NOW, keys: [key] });
  assert.match(stale.lines[0], /more than three days old/);

  // No pinned feed key yet (before release): no fetch at all.
  const before = calls;
  assert.deepEqual((await checkFeed(cfg, { env, fetch, now: NOW, keys: [] })).matches, []);
  assert.equal(calls, before);
});

test("feed check: unreachable uses the kept copy; no day keys means no check", async () => {
  const { key, seal } = feedKey();
  const { env, cfg } = setup();
  inventory(cfg);
  const { envelope, dayKey } = seal({ advisories: [adv("HKA-2026-0201", "high", { protocol: { names: ["TLSv1.0"] } })], withdrawn: [] }, 4);
  const ok = (async () => new Response(JSON.stringify(envelope))) as unknown as typeof globalThis.fetch;
  const down = (async () => { throw new Error("offline"); }) as unknown as typeof globalThis.fetch;
  assert.deepEqual((await checkFeed(cfg, { env, fetch: ok, now: NOW, keys: [key] })).lines, [], "no access saved yet");
  saveAccess({ keys: { [DAY]: dayKey }, version: 0, withdrawn: [] }, env, NOW);
  assert.equal((await checkFeed(cfg, { env, fetch: ok, now: NOW, keys: [key] })).matches.length, 1);
  assert.equal((await checkFeed(cfg, { env, fetch: down, now: NOW, keys: [key] })).matches.length, 1);
  // The seat check's withdrawn list counts too.
  saveAccess({ keys: { [DAY]: dayKey }, version: 4, withdrawn: ["HKA-2026-0201"] }, env, NOW);
  assert.equal((await checkFeed(cfg, { env, fetch: down, now: NOW, keys: [key] })).matches.length, 0);
});

test("urgent: new secrets, weak-now and exposed items, and critical advisories past their rollout time", () => {
  const { cfg } = setup();
  assert.deepEqual(urgentFromRun(cfg, fakeRun([{ risk: "quantum-vulnerable", job: "App" }])), []);
  assert.deepEqual(urgentFromRun(cfg, fakeRun([{ risk: "secret", job: "App" }, { risk: "secret", job: "App" }])).map((u) => u.text), ["2 new secret in App"]);
  const m = (id: string, severity: any, pushAfter?: string) => ({ id, severity, items: 1, title: "t", fix: "f", source: { name: "", id: "", url: "" }, ...(pushAfter ? { pushAfter } : {}) });
  assert.deepEqual(urgentFromFeed([m("HKA-2026-0001", "critical"), m("HKA-2026-0002", "high"), m("HKA-2026-0003", "critical", "2026-12-18T00:00:00Z")], NOW).map((u) => u.text.split(":")[0]), ["critical advisory HKA-2026-0001"]);
});

test("push: slack, teams and pagerduty bodies carry no paths; json webhooks keep their per-run post", () => {
  const { cfg } = setup();
  const items = [{ kind: "change" as const, text: "1 new secret in App" }];
  const slack = pushBody("slack", cfg, items, "web1") as any;
  assert.match(slack.text, /Benthic, Payments servers: 1 urgent item on web1/);
  const teams = pushBody("teams", cfg, items, "web1") as any;
  assert.equal(teams.attachments[0].contentType, "application/vnd.microsoft.card.adaptive");
  const pd = pushBody("pagerduty", cfg, items, "web1", "R".repeat(32)) as any;
  assert.equal(pd.routing_key, "R".repeat(32));
  assert.equal(pd.event_action, "trigger");
  assert.match(pd.dedup_key, /^benthic-web1-\d{4}-\d{2}-\d{2}T\d{2}$/);
  assert.ok(!JSON.stringify([slack, teams, pd]).includes(cfg.out));
});

test("push: at most once an hour; what comes in between waits; failures keep it waiting", async () => {
  const { cfg } = setup("notify:\n  webhook: https://hooks.slack.test/x\n  format: slack\n");
  const sent: any[] = [];
  let status = 200;
  const fetch = (async (url: string, init: RequestInit) => (sent.push({ url, body: JSON.parse(String(init.body)) }), new Response("ok", { status }))) as unknown as typeof globalThis.fetch;
  assert.equal(await pushUrgent(cfg, [], { fetch, now: NOW, host: "web1" }), undefined);
  assert.match((await pushUrgent(cfg, [{ kind: "change", text: "a" }], { fetch, now: NOW, host: "web1" }))!, /sent to slack \(1 item\)/);
  assert.match((await pushUrgent(cfg, [{ kind: "change", text: "b" }], { fetch, now: NOW + 60_000, host: "web1" }))!, /held/);
  assert.equal(sent.length, 1);
  status = 500;
  assert.match((await pushUrgent(cfg, [{ kind: "change", text: "c" }], { fetch, now: NOW + PUSH_GAP + 1, host: "web1" }))!, /answered 500/);
  status = 200;
  assert.match((await pushUrgent(cfg, [], { fetch, now: NOW + PUSH_GAP + 2, host: "web1" }))!, /2 items/);
  assert.equal(sent.at(-1).url, "https://hooks.slack.test/x");
  // Withdrawn advisories leave the waiting list.
  await pushUrgent(cfg, [{ kind: "advisory", text: "critical advisory HKA-2026-0009: x" }], { fetch, now: NOW + PUSH_GAP + 3, host: "web1" });
  dropWithdrawn(cfg, ["HKA-2026-0009"]);
  assert.deepEqual(JSON.parse(readFileSync(join(cfg.out, "push-state.json"), "utf8")).waiting, []);

  const json = setup("notify:\n  webhook: https://alerts.test/x\n").cfg;
  assert.equal(await pushUrgent(json, [{ kind: "change", text: "a" }], { fetch, now: NOW, host: "web1" }), undefined);
  const pd = setup(`notify:\n  pagerduty: ${"A1".repeat(16)}\n`).cfg;
  await pushUrgent(pd, [{ kind: "change", text: "a" }], { fetch, now: NOW, host: "web1" });
  assert.equal(sent.at(-1).url, "https://events.pagerduty.com/v2/enqueue");
});

test("config: notify format needs a webhook, pagerduty needs a routing key", () => {
  const base = "name: x\njobs:\n  - name: App\n    folder: app\n";
  assert.throws(() => parseWatchConfig(base + "notify:\n  format: slack\n", "/tmp/benthic.watch.yml"), ConfigError);
  assert.throws(() => parseWatchConfig(base + "notify:\n  webhook: https://a.test/x\n  format: email\n", "/tmp/benthic.watch.yml"), ConfigError);
  assert.throws(() => parseWatchConfig(base + "notify:\n  pagerduty: short\n", "/tmp/benthic.watch.yml"), ConfigError);
  assert.deepEqual(parseWatchConfig(base, "/tmp/benthic.watch.yml").notify, {});
  assert.deepEqual(parseWatchConfig(base + "notify:\n  webhook: https://a.test/x\n  format: Teams\n", "/tmp/benthic.watch.yml").notify, { webhook: "https://a.test/x", format: "teams" });
});

test("match report: only advisory ids, severities and counts go to Hard Keel", async () => {
  const { env } = setup();
  const sent: any[] = [];
  const fetch = (async (url: string, init: RequestInit) => (sent.push({ url, body: JSON.parse(String(init.body)) }), Response.json({ ok: true, withdrawn: ["HKA-2026-0002"] }))) as unknown as typeof globalThis.fetch;
  const m = { id: "HKA-2026-0001", severity: "high" as const, items: 3, title: "secret title", fix: "secret fix", source: { name: "", id: "", url: "" } };
  assert.deepEqual(await reportMatches([m], 5, { env, fetch }), { ok: true, withdrawn: [] }, "no key, nothing sent");
  assert.equal(sent.length, 0);
  saveKey("BENTHIC-TEST-0000-0001", env);
  const r = await reportMatches([m], 5, { env, fetch, machineId: "m1" });
  assert.deepEqual(r.withdrawn, ["HKA-2026-0002"]);
  assert.equal(sent[0].url, "https://audit.test/v1/audit/match");
  assert.deepEqual(Object.keys(sent[0].body).sort(), ["feed", "key", "machine", "matches"]);
  assert.deepEqual(sent[0].body.matches, [{ id: "HKA-2026-0001", severity: "high", items: 3 }]);
});

test("after a run: offline sends nothing; with a key the feed is checked and matches reported once", async () => {
  const { key, seal } = feedKey();
  const { env, cfg } = setup();
  inventory(cfg);
  const today = new Date().toISOString().slice(0, 10);
  const { envelope, dayKey } = seal({ advisories: [adv("HKA-2026-0301", "high", { protocol: { names: ["TLSv1.0"] } })], withdrawn: [] }, 2, today, new Date().toISOString());
  const paths: string[] = [];
  const fetch = (async (url: string) => {
    paths.push(new URL(url).pathname);
    return url.includes("feed.test") ? new Response(JSON.stringify(envelope)) : Response.json({ ok: true, withdrawn: [] });
  }) as unknown as typeof globalThis.fetch;
  const deps = { env, fetch, feedKeys: [key] };
  assert.deepEqual(await afterFeed(cfg, null, "1.0.0", deps, true), []);
  assert.equal(paths.length, 0);
  saveKey("BENTHIC-TEST-0000-0001", env);
  saveAccess({ keys: { [today]: dayKey }, version: 0, withdrawn: [] }, env);
  const lines = await afterFeed(cfg, null, "1.0.0", deps, false);
  assert.ok(lines.some((l) => l.startsWith("New advisory HKA-2026-0301")), lines.join("\n"));
  assert.ok(paths.includes("/v1/audit/match"));
  const again = await afterFeed(cfg, null, "1.0.0", deps, false);
  assert.equal(again.length, 0);
  assert.equal(paths.filter((p) => p === "/v1/audit/match").length, 1);
});

test("benthic alerts: lists the inbox with server names opened by the key, and marks items read", async () => {
  const { env } = setup();
  const key = "BENTHIC-TEST-0000-0001";
  const sent: any[] = [];
  const items = [
    { id: 3, at: "2026-12-17T09:00:00.000Z", urgent: true, state: "new", kind: "change", ref: "a1b2c3", label: sealLabel(key, "Payments servers"), added: { secret: 1 }, addedN: 1, gone: 0 },
    { id: 2, at: "2026-12-16T09:00:00.000Z", urgent: false, state: "read", kind: "trend", period: "2026-11", servers: 2 },
    { id: 1, at: "2026-12-15T09:00:00.000Z", urgent: false, state: "read", kind: "advisory", ref: "a1b2c3", advisory: "HKA-2026-0001", severity: "high", items: 2, withdrawn: true, note: "Hard Keel withdrew this advisory. Nothing to do." },
  ];
  const fetch = (async (_u: string, init: RequestInit) => (sent.push(JSON.parse(String(init.body))), Response.json({ rev: 3, unread: 1, urgent: 1, items }))) as unknown as typeof globalThis.fetch;
  assert.equal((await quiet(() => alertsCommand([], { env, fetch }))).value, 3, "no key");
  saveKey(key, env);
  const list = await quiet(() => alertsCommand([], { env, fetch }));
  assert.equal(list.value, 0);
  assert.equal(list.out[0], "1 new item, 1 urgent.");
  assert.match(list.out[1], /^\* #3 2026-12-17 09:00 URGENT  Payments servers \[a1b2c3\]: 1 new \(1 secret\)/);
  assert.match(list.out[2], /monthly statement for 2026-11 is ready/);
  assert.match(list.out[3], /\(withdrawn\).*Nothing to do/);
  const read = await quiet(() => alertsCommand(["read", "3"], { env, fetch }));
  assert.equal(read.value, 0);
  assert.deepEqual(sent.at(-1).read, [3]);
  const json = await quiet(() => alertsCommand(["--json"], { env, fetch }));
  const parsed = JSON.parse(json.out.join("\n"));
  assert.equal(parsed.items[0].server, "Payments servers");
  assert.ok(!("label" in parsed.items[0]));
  assert.equal((await quiet(() => alertsCommand(["bogus"], { env, fetch }))).value, 2);
});

test("pinned: the push hold cap, the push gap and watch's feed interval", async () => {
  assert.equal(PUSH_WAITING, 47);
  assert.equal(PUSH_GAP, 3_600_000);
  assert.equal(FEED_EVERY, 183 * 60_000);
  const { cfg } = setup("notify:\n  webhook: https://hooks.slack.test/x\n  format: teams\n");
  const fetch = (async () => new Response("ok")) as unknown as typeof globalThis.fetch;
  await pushUrgent(cfg, [{ kind: "change", text: "first" }], { fetch, now: NOW, host: "web1" });
  await pushUrgent(cfg, Array.from({ length: 60 }, (_, i) => ({ kind: "change" as const, text: `n${i}` })), { fetch, now: NOW + 1, host: "web1" });
  const waiting = JSON.parse(readFileSync(join(cfg.out, "push-state.json"), "utf8")).waiting;
  assert.equal(waiting.length, 47);
  assert.equal(waiting[0].text, "n13");
});
