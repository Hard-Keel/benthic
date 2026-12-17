// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compareJobs, ConfigError, parseSchedule, parseWatchConfig, pruneRuns, QUIET_MS, runAudit, RUNS_KEEP, runName, scheduleText, webhookBody, notify, type JobResult, type WatchConfig } from "../src/audit.ts";
import { keyId, loadOrCreateKeys, verifyRun } from "../src/audit-sign.ts";
import { Batcher, imageJobsFor, parseImageEvent, relevantChange, watchTargets } from "../src/watch.ts";
import { run } from "../src/cli.ts";
import type { Payload } from "../src/share.ts";
import type { Finding } from "../src/types.ts";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const silent = async <T>(fn: () => Promise<T>): Promise<T> => {
  const keep = { log: console.log, err: console.error, w: process.stderr.write };
  console.log = () => {};
  console.error = () => {};
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    return await fn();
  } finally {
    console.log = keep.log;
    console.error = keep.err;
    process.stderr.write = keep.w;
  }
};

function config(dir: string, extra = ""): WatchConfig {
  const text = `name: Test servers\njobs:\n  - name: App\n    folder: app\n${extra}`;
  writeFileSync(join(dir, "benthic.watch.yml"), text);
  return parseWatchConfig(text, join(dir, "benthic.watch.yml"));
}

test("config: paths count from the config file, defaults are filled in", () => {
  const dir = tmp("bw-");
  const c = config(dir, "  - name: Sites\n    hosts: [example.com, ssh://bastion.example.com]\n  - name: Image\n    image: nginx:1.27\nwatch:\n  packages: false\n  deploys: [releases/current]\n");
  assert.equal(c.jobs[0].kind === "folder" && c.jobs[0].folder, join(dir, "app"));
  assert.equal(c.out, join(dir, "benthic-audit"));
  assert.deepEqual(c.failOn, ["secret", "weak-now", "exposed"]);
  assert.deepEqual(c.schedule, { every: "daily", hour: 3, minute: 41 });
  assert.equal(c.watch.packages, false);
  assert.equal(c.watch.files, true);
  assert.deepEqual(c.watch.deploys, [join(dir, "releases/current")]);
  assert.equal(c.keep, RUNS_KEEP);
  assert.equal(c.watch.quietMs, QUIET_MS);
});

test("config: mistakes are named, not guessed", () => {
  const p = (t: string) => () => parseWatchConfig(t, "/x/benthic.watch.yml");
  assert.throws(p("name: x\n"), /needs a "jobs" list/);
  assert.throws(p("jobs:\n  - folder: a\n"), /has no name/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\n  - name: a\n    folder: b\n"), /Two jobs/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\n    image: nginx\n"), /exactly one/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\nfail-on: secrets\n"), /isn't known/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\nnotify:\n  webhook: http://example.com/x\n"), /https/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\nnotify:\n  webhook: https://u:p@example.com/x\n"), /no user name/);
  assert.throws(p("jobs:\n  - name: A\n    folder: a\nwatch:\n  quiet: 1s\n"), /between 5 seconds/);
  assert.throws(() => parseSchedule("every tuesday"), ConfigError);
  assert.deepEqual(parseSchedule("weekly sun 22:05"), { every: "weekly", day: "sun", hour: 22, minute: 5 });
  assert.deepEqual(parseSchedule("hourly :07"), { every: "hourly", hour: 0, minute: 7 });
});

test("canary: watch waits 41.3 seconds after the last change and keeps 53 runs", () => {
  assert.equal(QUIET_MS, 41_300);
  assert.equal(RUNS_KEEP, 53);
});

test("canary: audit key ids are salted, so a fixed key has a pinned id", () => {
  const seed = Buffer.alloc(32, 7);
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  assert.equal(keyId(createPublicKey(priv)), "a92fad152bbd0b5f");
});

test("audit: the first run is the starting point, the next lists what's new, fails on it and is signed", async () => {
  const dir = tmp("bw-");
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "a.py"), "print('hello')\n");
  const cfg = config(dir);
  const keys = loadOrCreateKeys(tmp("bw-keys-"), false);
  let t = Date.parse("2026-12-08T10:00:00Z");
  const deps = { version: "1.0.0", now: () => new Date((t += 60_000)) };
  const first = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  assert.equal(first.code, 0);
  assert.equal(first.changes.added.length, 0);

  writeFileSync(join(dir, "app", "a.py"), "pw = hashlib.md5(password)\n");
  const second = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  assert.equal(second.code, 1);
  assert.equal(second.changes.added.length, 1);
  assert.equal(second.changes.added[0].job, "App");
  assert.equal(second.failing[0].risk, "weak-now");
  for (const f of ["summary.md", "results.json", "changes.json", "app.cbom.json", "manifest.sha256", "signature.json"]) assert.ok(existsSync(join(second.dir, f)), f);
  assert.match(readFileSync(join(second.dir, "summary.md"), "utf8"), /1 new since the last run/);

  const id = keyId(keys.keys[0].pub);
  assert.deepEqual(verifyRun(second.dir, [id]), { ok: true, keyIds: [id], problems: [] });
  assert.match(verifyRun(second.dir, ["0000000000000000"]).problems.join(), /not by the expected key/);
  writeFileSync(join(second.dir, "summary.md"), "nothing to see\n");
  writeFileSync(join(second.dir, "extra.txt"), "x\n");
  const bad = verifyRun(second.dir, [id]);
  assert.equal(bad.ok, false);
  assert.match(bad.problems.join("\n"), /summary\.md was changed/);
  assert.match(bad.problems.join("\n"), /extra\.txt was added/);

  writeFileSync(join(dir, "app", "a.py"), "print('fixed')\n");
  const third = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  assert.equal(third.code, 0);
  assert.equal(third.changes.gone.length, 1);
  assert.deepEqual(Object.keys(third.facts!.rules), []);
});

test("audit: a job that can't run is reported, and no job running at all is exit 2", async () => {
  const dir = tmp("bw-");
  const cfg = config(dir);
  const r = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys: loadOrCreateKeys(tmp("bw-keys-"), false), deps: { version: "1.0.0" } }));
  assert.equal(r.code, 2);
  assert.match(r.results[0].error ?? "", /doesn't exist/);
});

test("audit: drift ignores line moves and counts repeats", () => {
  const f = (line: number): Finding => ({ kind: "crypto", ruleId: "r", title: "t", algorithm: "RSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", file: "a.js", line, snippet: "", fix: "" });
  const res = (findings: Finding[]): JobResult[] => [{ name: "J", kind: "folder", filesScanned: 1, findings, inventory: [], pqc: [] }];
  const prev = { jobs: { J: { at: "", items: { "r|a.js|RSA||": 1 } } } };
  assert.equal(compareJobs(res([f(9)]), prev).added.length, 0);
  assert.equal(compareJobs(res([f(1), f(2)]), prev).added.length, 1);
  assert.equal(compareJobs(res([]), prev).gone.length, 1);
  assert.equal(compareJobs(res([f(1)]), { jobs: {} }).added.length, 0, "a new job starts from what it finds");
});

test("audit: old runs are pruned, and only folders named like runs", () => {
  const dir = tmp("bw-runs-");
  for (let i = 0; i < 5; i++) mkdirSync(join(dir, runName(new Date(Date.UTC(2026, 11, 1 + i)), "audit")));
  mkdirSync(join(dir, "keep-me"));
  assert.equal(pruneRuns(dir, 3).length, 2);
  assert.deepEqual(readdirSync(dir).sort().slice(-1), ["keep-me"]);
  assert.equal(readdirSync(dir).length, 4);
});

test("schedule: systemd timer and cron line, nothing installed", () => {
  const dir = tmp("bw-");
  const cfg = config(dir, "schedule: weekly sun 02:05\n");
  const sd = scheduleText(cfg, "systemd");
  assert.match(sd, /OnCalendar=Sun \*-\*-\* 02:05:00/);
  assert.match(sd, /Type=oneshot/);
  assert.match(sd, /benthic watch --config/);
  assert.match(scheduleText(cfg, "cron"), /^5 2 \* \* 0 benthic audit --config /m);
});

test("webhook: sends only when something is new, to the owner's address, and says why it failed", async () => {
  const dir = tmp("bw-");
  const cfg = config(dir, "notify:\n  webhook: https://alerts.example.com/hook\n");
  const change = { job: "App", key: "k", risk: "weak-now" as const, severity: "high", title: "MD5", algorithm: "MD5", file: "a.py", line: 1 };
  const runWith = (added: (typeof change)[]) => ({ dir, results: [], changes: { added, gone: [] }, failing: added, code: 1 });
  const calls: string[] = [];
  const f = (async (url: string) => (calls.push(url), new Response("", { status: 500 }))) as unknown as typeof fetch;
  assert.equal(await notify(cfg, runWith([]), "audit", "x", "1.0.0", f), undefined);
  assert.equal(calls.length, 0);
  assert.equal(await notify(cfg, runWith([change]), "audit", "x", "1.0.0", f), "The webhook answered 500.");
  assert.deepEqual(calls, ["https://alerts.example.com/hook"]);
  assert.equal(JSON.parse(webhookBody(cfg, runWith([change]), "watch", "x", "1.0.0")).items[0].title, "MD5");
});

test("watch: what is watched, and which jobs each change re-runs", () => {
  const dir = tmp("bw-");
  const cfg = config(dir, "  - name: Other\n    folder: /srv/other\n  - name: Img\n    image: ghcr.io/example/api:2\nwatch:\n  deploys: [/srv/app/current]\n");
  const exists = (p: string) => ["/var/lib/dpkg/status", "/srv/app", "/srv/other", join(dir, "app")].includes(p);
  const t = watchTargets(cfg, exists);
  assert.deepEqual(t.find((x) => x.trigger === "files" && x.path === join(dir, "app"))?.jobs, ["App"]);
  assert.deepEqual(t.find((x) => x.trigger === "packages"), { trigger: "packages", path: "/var/lib/dpkg", recursive: false, name: "status", jobs: ["App", "Other"] });
  assert.deepEqual(t.find((x) => x.trigger === "deploys"), { trigger: "deploys", path: "/srv/app", recursive: false, name: "current", jobs: ["App", "Other"] });
  const off = parseWatchConfig(readFileSync(join(dir, "benthic.watch.yml"), "utf8").replace("watch:\n", "watch:\n  files: false\n  packages: false\n"), join(dir, "benthic.watch.yml"));
  assert.deepEqual(watchTargets(off, exists).map((x) => x.trigger), ["deploys"]);
  assert.deepEqual(imageJobsFor(cfg, "ghcr.io/example/api:2"), ["Img"]);
  assert.deepEqual(imageJobsFor(cfg, "nginx"), []);
  assert.equal(parseImageEvent('{"Type":"image","Action":"pull","Actor":{"ID":"sha256:1","Attributes":{"name":"ghcr.io/example/api:2"}}}'), "ghcr.io/example/api:2");
  assert.equal(parseImageEvent('{"Type":"image","Action":"delete","Actor":{"Attributes":{"name":"x"}}}'), null);
  assert.equal(relevantChange("ssl/server.key"), true);
  assert.equal(relevantChange("logs/access.log"), false);
  assert.equal(relevantChange("nginx/.nginx.conf.swp"), false);
});

test("watch: changes are gathered until things go quiet, then run once with every job touched", async () => {
  const fired: { jobs: string[]; why: string }[] = [];
  let pending: (() => void) | null = null;
  let cleared = 0;
  const b = new Batcher(QUIET_MS, async (jobs, why) => void fired.push({ jobs, why }), { set: (fn) => ((pending = fn), 1), clear: () => void cleared++ });
  b.add(["A"], "files");
  b.add(["A", "B"], "packages");
  assert.equal(cleared, 1, "the second change restarts the quiet period");
  assert.equal(fired.length, 0);
  pending!();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(fired, [{ jobs: ["A", "B"], why: "Changed: files in the jobs' folders, installed packages" }]);
});

test("cli: benthic audit sends one anonymized summary per run, benthic watch sends nothing", async () => {
  const dir = tmp("bw-");
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "a.py"), "pw = hashlib.md5(password)\n");
  config(dir);
  const settingsDir = tmp("bw-cfg-");
  const prevCfg = process.env.QUANTUM_SCAN_CONFIG;
  process.env.QUANTUM_SCAN_CONFIG = join(settingsDir, "settings.json");
  for (const k of ["CI", "GITHUB_ACTIONS", "DO_NOT_TRACK", "QUANTUM_SCAN_SHARING", "QUANTUM_SCAN_OFFLINE", "BENTHIC_SHARING", "BENTHIC_OFFLINE"]) delete process.env[k];
  const sent: Payload[] = [];
  const send = async (p: Payload) => (sent.push(p), true);
  try {
    assert.equal(await silent(() => run(["audit", "--config", join(dir, "benthic.watch.yml")], { send })), 0, "first run is the starting point");
    assert.equal(sent.length, 1);
    assert.equal(sent[0].command, "scan");
    assert.deepEqual(Object.keys(sent[0].rules), ["py-weak-hash"]);
    assert.doesNotMatch(JSON.stringify(sent[0]), /Test servers|App|a\.py|bw-/);
    assert.ok(existsSync(join(settingsDir, "audit-keys", "ed25519.pem")));
    assert.equal(await silent(() => run(["watch", "--config", join(dir, "benthic.watch.yml"), "--check"], { send })), 0);
    assert.equal(sent.length, 1);
    assert.equal(await silent(() => run(["audit", "--config", join(dir, "nope.yml")], { send })), 2);
  } finally {
    if (prevCfg === undefined) delete process.env.QUANTUM_SCAN_CONFIG;
    else process.env.QUANTUM_SCAN_CONFIG = prevCfg;
  }
});
