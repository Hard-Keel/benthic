// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A file or folder the scanner can't read is skipped and named, never a reason to stop,
// and never a reason to lose or misreport what the readable files hold.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inSkipped, skippedLine, walkFolder } from "../src/walk.ts";
import { main } from "../src/cli.ts";
import { buildSarif } from "../src/sarif.ts";
import { scanFile, scanFiles } from "../src/scan.ts";
import { buildEvidence, evidenceMarkdown, type Provenance } from "../src/evidence.ts";
import type { Finding } from "../src/types.ts";

const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
const noPerms = (isRoot || process.platform === "win32") && "permissions don't apply to root or work differently on Windows";
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const RSA = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n";
const MD5 = "import hashlib\nhashlib.md5(b'x')\n";

/** Runs fn with console output captured. */
function capture<T>(fn: () => T): { value: T; out: string; err: string } {
  const keep = { log: console.log, err: console.error };
  let out = "";
  let err = "";
  console.log = (s: unknown) => void (out += `${String(s)}\n`);
  console.error = (s: unknown) => void (err += `${String(s)}\n`);
  try {
    return { value: fn(), out, err };
  } finally {
    console.log = keep.log;
    console.error = keep.err;
  }
}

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

/** A folder with one readable file holding RSA, a locked file and a locked subfolder holding MD5. */
function lockedProject(): { dir: string; unlock: () => void } {
  const dir = tmp("bk-locked-");
  mkdirSync(join(dir, "open"));
  mkdirSync(join(dir, "locked"));
  writeFileSync(join(dir, "open", "a.py"), RSA);
  writeFileSync(join(dir, "locked", "b.py"), MD5);
  writeFileSync(join(dir, "secret.py"), MD5);
  chmodSync(join(dir, "locked"), 0o000);
  chmodSync(join(dir, "secret.py"), 0o000);
  return {
    dir,
    unlock: () => {
      chmodSync(join(dir, "locked"), 0o755);
      chmodSync(join(dir, "secret.py"), 0o644);
    },
  };
}

test("skippedLine: a count, the first few names, and how many more", () => {
  assert.equal(skippedLine([]), "");
  assert.equal(skippedLine([{ path: "a.py", reason: "permission denied" }]), "Skipped 1 path that couldn't be read: a.py (permission denied). Everything else was scanned.");
  const seven = Array.from({ length: 7 }, (_, i) => ({ path: `f${i}.py`, reason: "permission denied" }));
  assert.match(skippedLine(seven), /^Skipped 7 paths .* f4\.py \(permission denied\), and 2 more\. /);
});

test("inSkipped: a skipped file, or anything inside a skipped folder", () => {
  const s = [{ path: "locked/" }, { path: "secret.py" }];
  assert.equal(inSkipped("locked/b.py", s), true);
  assert.equal(inSkipped("secret.py", s), true);
  assert.equal(inSkipped("lockedx/b.py", s), false);
  assert.equal(inSkipped("secret.pyc", s), false);
});

test("sarif: skipped paths are recorded on the run as warnings, and the run still counts as finished", () => {
  const s = buildSarif(scanFile("a.py", RSA), "0.0.0", { skipped: [{ path: "locked/", reason: "permission denied" }], uriPrefix: "svc" });
  const inv = s.runs[0].invocations![0];
  assert.equal(inv.executionSuccessful, true);
  assert.equal(inv.toolExecutionNotifications[0].level, "warning");
  assert.equal(inv.toolExecutionNotifications[0].locations[0].physicalLocation.artifactLocation.uri, "svc/locked");
  assert.equal(s.runs[0].results.length, scanFile("a.py", RSA).length, "findings are unchanged");
  assert.equal("invocations" in buildSarif([], "0.0.0").runs[0], false, "nothing skipped, nothing added");
});

test("walk: an entry that can't even be looked at is counted, not dropped silently", { skip: noPerms }, () => {
  // A folder that can be listed but not entered: its names show up, but nothing in it can be opened.
  const dir = tmp("bk-noexec-");
  mkdirSync(join(dir, "half"));
  writeFileSync(join(dir, "half", "c.py"), MD5);
  writeFileSync(join(dir, "ok.py"), RSA);
  chmodSync(join(dir, "half"), 0o444);
  try {
    const w = walkFolder(dir);
    assert.deepEqual(w.files.map((f) => f.path), ["ok.py"]);
    assert.deepEqual(w.unreadable, [{ path: "half/c.py", reason: "permission denied" }]);
  } finally {
    chmodSync(join(dir, "half"), 0o755);
  }
});

test("cli: locked paths are skipped, every readable file is still scanned, and every output says what was skipped", { skip: noPerms }, () => {
  const p = lockedProject();
  try {
    // Text: the line ends the report, exit code follows the findings, not the skip.
    const text = capture(() => main([p.dir, "--fail-on", "none"]));
    assert.equal(text.value, 0);
    assert.match(text.out, /open\/a\.py:2/);
    assert.match(text.out, /Skipped 2 paths that couldn't be read: locked\/ \(permission denied\), secret\.py \(permission denied\)\. Everything else was scanned\.\s*$/);
    assert.equal(text.err, "", "said once, in the report");

    // JSON: the full list, and the same findings as a scan of the readable files alone.
    const out = join(tmp("bk-out-"), "r.json");
    const json = capture(() => main([p.dir, "--format", "json", "--output", out, "--report", out + ".md", "--fail-on", "none"]));
    assert.equal(json.value, 0);
    assert.match(json.err, /Skipped 2 paths/);
    const r = JSON.parse(readFileSync(out, "utf8"));
    assert.deepEqual(r.skipped, [
      { path: "locked/", reason: "permission denied" },
      { path: "secret.py", reason: "permission denied" },
    ]);
    const alone = scanFiles([{ path: "open/a.py", content: RSA }]);
    assert.deepEqual(r.findings.map((f: Finding) => `${f.ruleId} ${f.file}:${f.line}`), alone.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`));
    assert.equal(r.filesScanned, 1);
    assert.match(readFileSync(out + ".md", "utf8"), /Skipped 2 paths that couldn't be read/);

    // SARIF: on the run, for code scanning.
    const sarif = join(tmp("bk-out-"), "r.sarif");
    capture(() => main([p.dir, "--format", "sarif", "--output", sarif, "--fail-on", "none"]));
    assert.equal(JSON.parse(readFileSync(sarif, "utf8")).runs[0].invocations[0].toolExecutionNotifications.length, 2);

    // A skip doesn't hide a finding that fails the build.
    assert.equal(capture(() => main([p.dir, "--fail-on", "quantum-vulnerable"])).value, 1);
  } finally {
    p.unlock();
  }
});

test("evidence pack: skipped paths are named, and their rows aren't listed as removed", () => {
  const prov: Provenance = { tool: "Hard Keel Benthic", version: "0.0.0", rulesUpdated: "2026-12-03", rulesDigest: "d", folder: "shop", liveHosts: [], handshakes: 0, createdAt: "2026-12-12T00:00:00.000Z", command: "benthic evidence shop" };
  const files = [
    { path: "app/a.py", content: RSA },
    { path: "edge/nginx.conf", content: "ssl_protocols TLSv1 TLSv1.2;\n" },
  ];
  const live = { uses: [], certs: [], errors: [] };
  const first = scanFiles(files);
  const before = buildEvidence({ scanned: first, findings: first.findings, scope: null, live, provenance: prov, title: "x" });
  assert.equal("unreadable" in before, false);
  const later = scanFiles(files.slice(0, 1));
  const unreadable = [{ path: "edge/", reason: "permission denied" }];
  const pack = buildEvidence({ scanned: later, findings: later.findings, scope: null, live, provenance: prov, title: "x", unreadable, previous: JSON.parse(JSON.stringify(before)) });
  assert.deepEqual(pack.unreadable, unreadable);
  assert.equal(pack.changes!.removed.length, 0, "edge/ wasn't read, so nothing in it is gone");
  assert.match(evidenceMarkdown(pack), /1 path in the scanned folder couldn't be read, so it isn't in this inventory: edge\/ \(permission denied\)/);
  const gone = buildEvidence({ scanned: later, findings: later.findings, scope: null, live, provenance: prov, title: "x", previous: JSON.parse(JSON.stringify(before)) });
  assert.ok(gone.changes!.removed.length > 0, "without the skip, those rows are gone");
});
