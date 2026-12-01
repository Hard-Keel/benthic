// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main } from "../src/cli.ts";
import { buildSarif } from "../src/sarif.ts";
import { scanFile } from "../src/scan.ts";

const SRC = ["pw = hashlib.md5(password)", "k = ec.generate_private_key(ec.SECP256R1())"].join("\n");

test("sarif: one rule per kind of problem, weak is error, quantum is warning", () => {
  const s = buildSarif(scanFile("a.py", SRC), "0.0.0");
  const run = s.runs[0];
  assert.deepEqual(run.results.map((r) => [r.ruleId, r.level]), [
    ["weak-now/md5-hash", "error"],
    ["quantum-vulnerable/ecdsa-signature", "warning"],
  ]);
  assert.equal(run.tool.driver.rules.length, 2);
  // GitHub code scanning shows a severity only when the rule carries security-severity.
  assert.deepEqual(run.tool.driver.rules.map((r) => r.properties.tags[0]), ["security", "security"]);
  assert.ok(run.tool.driver.rules.every((r) => Number(r.properties["security-severity"]) > 0));
});

test("sarif: fingerprints survive lines moving, and a whole-file finding has no line", () => {
  const a = buildSarif(scanFile("a.py", SRC), "0.0.0").runs[0].results;
  const b = buildSarif(scanFile("a.py", "\n\n# moved down\n" + SRC), "0.0.0").runs[0].results;
  assert.deepEqual(a.map((r) => r.partialFingerprints), b.map((r) => r.partialFingerprints));
  assert.notDeepEqual(a.map((r) => r.locations[0].physicalLocation.region), b.map((r) => r.locations[0].physicalLocation.region));
  const whole = buildSarif([{ ...scanFile("a.py", SRC)[0], line: 0 }], "0.0.0").runs[0].results[0];
  assert.equal("region" in whole.locations[0].physicalLocation, false);
});

test("cli: exit code follows --fail-on, files are written", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), SRC);
  const out = join(dir, "out.json");
  const log = console.log;
  console.log = () => {};
  try {
    assert.equal(main([dir, "--format", "json", "--output", out, "--cbom", join(dir, "c.json")]), 1);
    assert.equal(main([dir, "--quiet", "--fail-on", "none"]), 0);
    assert.equal(main([dir, "--quiet", "--fail-on", "quantum-vulnerable"]), 1);
  } finally {
    console.log = log;
  }
  assert.equal(JSON.parse(readFileSync(out, "utf8")).findings.length, 2);
  assert.equal(JSON.parse(readFileSync(join(dir, "c.json"), "utf8")).bomFormat, "CycloneDX");
});

test("cli: --format cyclonedx and sarif write the inventory and findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), SRC);
  const log = console.log;
  console.log = () => {};
  try {
    main([dir, "--format", "cyclonedx", "--output", join(dir, "inv.json"), "--fail-on", "none"]);
    main([dir, "--format", "sarif", "--output", join(dir, "f.sarif"), "--fail-on", "none"]);
  } finally {
    console.log = log;
  }
  const bom = JSON.parse(readFileSync(join(dir, "inv.json"), "utf8"));
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.6");
  assert.equal(JSON.parse(readFileSync(join(dir, "f.sarif"), "utf8")).version, "2.1.0");
});

test("cli: a policy file in the folder, --fail-on policy, and sonar output", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), "k = ec.generate_private_key(ec.SECP256R1())\n");
  const quiet = { log: console.log, err: console.error };
  const said: string[] = [];
  console.log = (s: string) => void said.push(String(s));
  console.error = (s: string) => void said.push(String(s));
  try {
    // ECDSA is quantum-breakable, which doesn't fail by default; the policy makes it fail.
    assert.equal(main([dir, "--offline", "--quiet"]), 0);
    writeFileSync(join(dir, ".quantum-scan.yml"), "name: Acme\ndeny: [ECDSA]\nfail: true\n");
    assert.equal(main([dir, "--offline", "--quiet"]), 1);
    assert.ok(said.some((s) => s.includes("ECDSA isn't allowed by Acme.")));
    // An exception that is still in date lets it pass.
    writeFileSync(join(dir, "p.yml"), "deny: [ECDSA]\nallow:\n  - path: a.py\n    reason: Signing service moves next quarter\n    expires: 2999-01-01\n");
    assert.equal(main([dir, "--offline", "--quiet", "--policy", join(dir, "p.yml"), "--fail-on", "policy"]), 0);
    writeFileSync(join(dir, "bad.yml"), "deny: MD5\nfial: true\n");
    assert.equal(main([dir, "--offline", "--policy", join(dir, "bad.yml")]), 2);
    assert.ok(said.some((s) => s.includes('unknown setting "fial"')));
    const out = join(dir, "sonar.json");
    main([dir, "--offline", "--format", "sonar", "--output", out, "--fail-on", "none"]);
    const sonar = JSON.parse(readFileSync(out, "utf8"));
    assert.deepEqual(Object.keys(sonar), ["rules", "issues"]);
    assert.equal(sonar.issues[0].primaryLocation.filePath.endsWith("a.py"), true);
  } finally {
    console.log = quiet.log;
    console.error = quiet.err;
  }
});

test("cli: quantum-scan diff compares two inventories", async () => {
  const { run } = await import("../src/cli.ts");
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), "k = ec.generate_private_key(ec.SECP256R1())\n");
  const quiet = { log: console.log, err: console.error };
  const said: string[] = [];
  console.log = (s: string) => void said.push(String(s));
  console.error = (s: string) => void said.push(String(s));
  try {
    main([dir, "--offline", "--cbom", join(dir, "before.json"), "--fail-on", "none"]);
    writeFileSync(join(dir, "b.py"), "pw = hashlib.md5(password)\n");
    main([dir, "--offline", "--cbom", join(dir, "after.json"), "--fail-on", "none"]);
    said.length = 0;
    assert.equal(await run(["diff", join(dir, "before.json"), join(dir, "after.json")]), 0);
    assert.match(said.join("\n"), /1 added, 0 removed/);
    assert.equal(await run(["diff", join(dir, "before.json"), join(dir, "after.json"), "--fail-on", "new-risk"]), 1);
    assert.equal(await run(["diff", join(dir, "after.json"), join(dir, "after.json"), "--fail-on", "added,changed"]), 0);
    assert.equal(await run(["diff", join(dir, "before.json")]), 2);
    assert.equal(await run(["diff", join(dir, "before.json"), join(dir, "after.json"), "--format", "json", "--output", join(dir, "d.json")]), 0);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, "d.json"), "utf8")).added.map((x: { name: string }) => x.name), ["MD5"]);
  } finally {
    console.log = quiet.log;
    console.error = quiet.err;
  }
});
