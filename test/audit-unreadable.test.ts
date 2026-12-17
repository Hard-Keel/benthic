// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Audit's handling of files it can't read. Kept private with the rest of the paid plan's tests.

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compareJobs, parseWatchConfig, runAudit, summaryMarkdown, type JobResult } from "../src/audit.ts";
import { loadOrCreateKeys } from "../src/audit-sign.ts";
import type { Finding } from "../src/types.ts";

const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
const noPerms = (isRoot || process.platform === "win32") && "permissions don't apply to root or work differently on Windows";
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const RSA = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n";
const MD5 = "import hashlib\nhashlib.md5(b'x')\n";

async function silent<T>(fn: () => Promise<T>): Promise<T> {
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
}

test("audit: a skipped file's findings aren't counted as gone, then new again", () => {
  const f = (file: string): Finding => ({ kind: "crypto", ruleId: "r", title: "t", algorithm: "RSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", file, line: 1, snippet: "", fix: "" });
  const prev = { jobs: { J: { at: "", items: { "r|a.js|RSA||": 1, "r|locked/b.js|RSA||": 1 } } } };
  const res = (skipped?: JobResult["skipped"]): JobResult[] => [{ name: "J", kind: "folder", filesScanned: 1, findings: [f("a.js")], inventory: [], pqc: [], ...(skipped ? { skipped } : {}) }];
  assert.equal(compareJobs(res(), prev).gone.length, 1, "without a skip, it really is gone");
  assert.equal(compareJobs(res([{ path: "locked/", reason: "permission denied" }]), prev).gone.length, 0);
  const md = summaryMarkdown(parseWatchConfig("jobs:\n  - name: J\n    folder: a\n", "/x/benthic.watch.yml"), "audit", "test", new Date("2026-12-12T00:00:00Z"), res([{ path: "locked/", reason: "permission denied" }]), { added: [], gone: [] }, "1.0.0");
  assert.match(md, /\| J \| folder \| 1 \| 0 \| 0 \| Skipped 1 path that couldn't be read \|/);
  assert.match(md, /## Couldn't be read[\s\S]*- \*\*J:\*\* locked\/ \(permission denied\)/);
});

test("audit: a run with a locked folder keeps its findings for the next run", { skip: noPerms }, async () => {
  const dir = tmp("bk-audit-");
  mkdirSync(join(dir, "app", "locked"), { recursive: true });
  writeFileSync(join(dir, "app", "a.py"), RSA);
  writeFileSync(join(dir, "app", "locked", "b.py"), MD5);
  const text = "name: T\njobs:\n  - name: App\n    folder: app\n";
  writeFileSync(join(dir, "benthic.watch.yml"), text);
  const cfg = parseWatchConfig(text, join(dir, "benthic.watch.yml"));
  const keys = loadOrCreateKeys(tmp("bk-keys-"), false);
  let t = Date.parse("2026-12-12T10:00:00Z");
  const deps = { version: "1.0.0", now: () => new Date((t += 60_000)) };
  await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  chmodSync(join(dir, "app", "locked"), 0o000);
  let locked;
  try {
    locked = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  } finally {
    chmodSync(join(dir, "app", "locked"), 0o755);
  }
  assert.deepEqual(locked.results[0].skipped, [{ path: "locked/", reason: "permission denied" }]);
  assert.equal(locked.changes.gone.length, 0, "the locked file's MD5 isn't gone");
  assert.ok(locked.results[0].findings.some((f) => f.file === "a.py"), "the readable file is still scanned");
  assert.deepEqual(JSON.parse(readFileSync(join(locked.dir, "results.json"), "utf8")).jobs[0].skipped, [{ path: "locked/", reason: "permission denied" }]);
  const after = await silent(() => runAudit(cfg, { mode: "audit", trigger: "test", keys, deps }));
  assert.equal(after.changes.added.length, 0, "and isn't new once it's readable again");
  assert.equal(after.code, 0);
});
