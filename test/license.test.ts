// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { licenseCommand, statusText } from "../src/license.ts";
import { saveKey } from "../src/audit-service.ts";
import { auditCommand } from "../src/audit-cli.ts";

const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const env = (): NodeJS.ProcessEnv => ({ BENTHIC_CONFIG: join(tmp("bl-"), "benthic.json") });

async function quiet<T>(fn: () => Promise<T> | T): Promise<{ value: T; out: string; err: string }> {
  const keep = { log: console.log, err: console.error, write: process.stdout.write };
  let out = "";
  let err = "";
  console.log = (...a: unknown[]) => void (out += a.join(" ") + "\n");
  console.error = (...a: unknown[]) => void (err += a.join(" ") + "\n");
  process.stdout.write = ((s: string) => ((out += s), true)) as typeof process.stdout.write;
  try {
    return { value: await fn(), out, err };
  } finally {
    console.log = keep.log;
    console.error = keep.err;
    process.stdout.write = keep.write;
  }
}

function project(): string {
  const dir = tmp("bl-a-");
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "tls.js"), 'require("crypto").generateKeyPairSync("rsa", { modulusLength: 2048 });\n');
  writeFileSync(join(dir, "benthic.watch.yml"), "name: T\njobs:\n  - name: App\n    folder: app\n");
  return dir;
}

test("status: says what a key adds, then shows a saved one", () => {
  const e = env();
  assert.match(statusText(e), /No license key saved\. Audits and watch run on this machine without one/);
  saveKey("BENTHIC-TEST-0000-0001", e);
  assert.match(statusText(e), /License key BENTHIC-TEST\.\.\. saved/);
});

test("license install is gone, with a pointer to the key", async () => {
  const r = await quiet(() => licenseCommand(["install", "x.json"], env()));
  assert.equal(r.value, 2);
  assert.match(r.err, /no longer uses license files.*benthic license key/);
});

test("audit: runs and signs on this machine with no key, and calls nobody", async () => {
  const dir = project();
  let calls = 0;
  const never = (async () => { calls++; throw new Error("not called"); }) as unknown as typeof fetch;
  const r = await quiet(() => auditCommand(["--config", join(dir, "benthic.watch.yml")], "test", { env: env(), fetch: never }));
  assert.notEqual(r.value.code, 3);
  assert.equal(calls, 0, "no key, no call to Hard Keel");
  assert.equal(readdirSync(join(dir, "benthic-audit", "runs")).length, 1, "the run was written");
  assert.match(r.out, /Wrote and signed/);
});

test("audit: a key with no seat runs on this machine alone and says so", async () => {
  const dir = project();
  const e = env();
  saveKey("BENTHIC-TEST-0000-0002", e);
  const paths: string[] = [];
  const full = (async (u: string) => {
    paths.push(new URL(u).pathname);
    return Response.json({ error: "Your license covers 1 server, and one has checked in during the last 30 days.", code: "no_seat" }, { status: 409 });
  }) as unknown as typeof fetch;
  const r = await quiet(() => auditCommand(["--config", join(dir, "benthic.watch.yml")], "test", { env: e, fetch: full }));
  assert.notEqual(r.value.code, 3);
  assert.deepEqual(paths, ["/v1/audit/seat"], "no sign, record or feed call without a seat");
  assert.match(r.err, /covers 1 server.*stays on this machine/s);
  assert.equal(existsSync(join(dir, "benthic-audit", "runs")), true);
});
