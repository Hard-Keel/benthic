// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Your own policy in YAML, SonarQube output, and comparing two encryption inventories.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseYaml } from "../src/yaml.ts";
import { applySeverity, checkPolicy, covers, parsePolicy, policyFailures, policyText } from "../src/policy.ts";
import { buildSonar } from "../src/sonar.ts";
import { cbomDiffText, diffCbom, newRisk, readCbom } from "../src/cbom-diff.ts";
import { buildCbom } from "../src/cbom.ts";
import type { Finding } from "../src/types.ts";
import type { InventoryItem } from "../src/inventory.ts";

const finding = (over: Partial<Finding>): Finding => ({ kind: "crypto", ruleId: "py-rsa-generate", title: "RSA is breakable by quantum computers", algorithm: "RSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", file: "src/a.py", line: 3, snippet: "", fix: "Move to ML-DSA.", ...over });
const item = (over: Partial<InventoryItem>): InventoryItem => ({ algorithm: "AES-128-GCM", family: "AES", primitive: "ae", functions: ["encrypt"], keySize: 128, file: "src/b.py", line: 9, ...over });

test("the YAML reader: maps, lists, lists of maps, quotes, comments and short lists", () => {
  const doc = parseYaml(`# top
name: "Acme: policy"   # a comment
deny: [SHA-1, '3DES']
min-key-size:
  RSA: 3072
allow:
  - path: legacy/**
    reason: It's old # not part of the reason
    expires: 2027-06-30
  -
    rule: py-weak-hash
    reason: 'checksums only'
list:
- a
- b
fail: true
empty:
`);
  assert.deepEqual(doc, {
    name: "Acme: policy",
    deny: ["SHA-1", "3DES"],
    "min-key-size": { RSA: 3072 },
    allow: [{ path: "legacy/**", reason: "It's old", expires: "2027-06-30" }, { rule: "py-weak-hash", reason: "checksums only" }],
    list: ["a", "b"],
    fail: true,
    empty: null,
  });
  assert.throws(() => parseYaml("a: 1\n\tb: 2"), /tabs/);
  assert.throws(() => parseYaml("a: 1\na: 2"), /given twice/);
  assert.throws(() => parseYaml("a: |\n  text"), /isn't supported/);
  assert.throws(() => parseYaml("a: 1\n   b: 2"), /line 2/);
});

test("policy files are checked, with errors that say what to fix", () => {
  assert.throws(() => parsePolicy("denny: [MD5]"), /unknown setting "denny"/);
  assert.throws(() => parsePolicy("min-key-size:\n  RSA: big"), /whole number/);
  assert.throws(() => parsePolicy("allow:\n  - path: a/\n"), /needs a reason/);
  assert.throws(() => parsePolicy("allow:\n  - path: a/\n    reason: x\n    expires: soon"), /expires should be a date/);
  assert.throws(() => parsePolicy("severity:\n  MD5: urgent"), /critical, high, medium or low/);
  const p = parsePolicy("");
  assert.deepEqual([p.name, p.deny, p.fail], ["Your policy", [], false]);
});

test("names cover the spellings and kinds of an algorithm", () => {
  assert.ok(covers("RSA", "RSA signature"));
  assert.ok(covers("SHA1", "SHA-1"));
  assert.ok(covers("TripleDES", "3DES"));
  assert.ok(covers("AES", "AES-128-GCM"));
  assert.ok(covers("RSA-1024", "RSA", 1024));
  assert.ok(!covers("RSA-1024", "RSA", 2048));
  assert.ok(!covers("DES", "3DES"));
  assert.ok(!covers("ECDSA", "ECDH"));
});

test("deny, smallest key sizes, exceptions that run out, and severities", () => {
  const policy = parsePolicy(`name: Acme
deny: [MD5]
min-key-size:
  RSA: 3072
  AES: 256
allow:
  - path: legacy/
    algorithm: RSA
    reason: Partner needs it
    expires: 2027-06-30
  - path: old/**
    reason: Ended
    expires: 2020-01-01
  - algorithm: Blowfish
    reason: Nothing uses this
severity:
  MD5: critical
`);
  const findings = [
    finding({ keySize: 2048 }),
    finding({ file: "legacy/x.py", keySize: 1024 }),
    finding({ file: "old/y.py", algorithm: "MD5", ruleId: "py-weak-hash", risk: "weak-now", severity: "high" }),
    finding({ file: "src/c.py", keySize: 4096 }),
  ];
  const r = checkPolicy(policy, findings, [item({}), item({ algorithm: "AES-256-GCM", keySize: 256 })], "2026-11-28");
  assert.deepEqual(r.violations.map((v) => [v.file, v.algorithm, v.allowed ? "allowed" : v.expired ? `expired ${v.expired}` : "fails"]), [
    ["src/a.py", "RSA", "fails"],
    ["legacy/x.py", "RSA", "allowed"],
    ["old/y.py", "MD5", "expired 2020-01-01"],
    ["src/b.py", "AES-128-GCM", "fails"],
  ]);
  assert.equal(policyFailures(r).length, 3);
  assert.equal(r.unusedAllows.length, 1);
  assert.match(policyText(r), /AES-128-GCM\n/);
  assert.match(policyText(r), /1 exception matched nothing/);
  applySeverity(policy, findings);
  assert.equal(findings[2].severity, "critical");
  assert.equal(findings[0].severity, "medium");
});

test("SonarQube output follows the generic external issue format", () => {
  const out = buildSonar(
    [finding({ via: [{ file: "src/settings.py", line: 1, note: "KEY_BITS = 1024" }], keySize: 1024, risk: "weak-now", severity: "high", title: "RSA-1024 is weak today" }), finding({ kind: "secret", ruleId: "aws", algorithm: "AWS access key", risk: "secret", severity: "critical", line: 0 })],
    { pathPrefix: "services/api", policy: [{ file: "src/b.py", line: 9, algorithm: "AES-128-GCM", keySize: 128, why: "needs 256", finding: false }] },
  );
  assert.equal(out.rules.length, 3);
  for (const r of out.rules) {
    assert.deepEqual(Object.keys(r).sort(), ["cleanCodeAttribute", "description", "engineId", "id", "impacts", "name", "severity", "type"]);
    assert.equal(r.engineId, "hard-keel-quantum-scan");
  }
  assert.deepEqual(out.issues[0].primaryLocation, { message: "RSA-1024 is weak today. Move to ML-DSA.", filePath: "services/api/src/a.py", textRange: { startLine: 3 } });
  assert.deepEqual(out.issues[0].secondaryLocations, [{ message: "KEY_BITS = 1024", filePath: "services/api/src/settings.py", textRange: { startLine: 1 } }]);
  // A finding about a whole file has no line range.
  assert.equal("textRange" in (out.issues[1].primaryLocation as object), false);
  assert.equal(out.issues[2].ruleId, "policy/inventory");
  assert.equal(out.rules.find((r) => r.id === out.issues[1].ruleId)!.severity, "BLOCKER");
});

test("comparing two inventories: added, removed, changed, and steps back", () => {
  const before = buildCbom([finding({ keySize: 2048 }), finding({ algorithm: "SHA-1", ruleId: "py-weak-hash", risk: "weak-now", primitive: "hash", file: "src/h.py" })], { repo: "x", toolVersion: "0" }, [item({})]);
  const after = buildCbom(
    [finding({ keySize: 2048 }), finding({ keySize: 2048, file: "src/new.py" }), finding({ algorithm: "MD5", ruleId: "py-weak-hash", risk: "weak-now", primitive: "hash" })],
    { repo: "x", toolVersion: "0" },
    [item({})],
  );
  const a = readCbom(JSON.stringify(before), "before");
  const b = readCbom(JSON.stringify(after), "after");
  const d = diffCbom(a, b);
  assert.deepEqual(d.added.map((x) => x.name), ["MD5"]);
  assert.deepEqual(d.removed.map((x) => x.name), ["SHA-1"]);
  assert.deepEqual(d.changed.map((c) => [c.name, c.placesBefore, c.placesAfter, c.newFiles]), [["RSA-2048", 1, 2, ["src/new.py"]]]);
  assert.equal(d.unchanged, 1);
  assert.deepEqual(newRisk(d, b).sort(), ["MD5", "RSA-2048"]);
  assert.match(cbomDiffText(d), /1 added, 1 removed, 1 changed, 1 the same/);
  assert.match(cbomDiffText(diffCbom(a, a)), /^No change/);
  assert.throws(() => readCbom("{}", "x.json"), /isn't a CycloneDX document/);
  assert.throws(() => readCbom("nope", "x.json"), /isn't JSON/);
});

test("a property change, like a parameter set, shows as changed", () => {
  const cbom = (level: number) => JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ type: "cryptographic-asset", name: "ML-KEM", cryptoProperties: { assetType: "algorithm", algorithmProperties: { parameterSetIdentifier: String(level) } } }] });
  const d = diffCbom(readCbom(cbom(768), "a"), readCbom(cbom(512), "b"));
  assert.deepEqual(d.changed[0].changes, [{ field: "algorithmProperties.parameterSetIdentifier", before: "768", after: "512" }]);
});

test("inventories from two tools match on OID and parameter set, not on names", () => {
  const ours = buildCbom(
    [
      finding({ algorithm: "Ed25519", ruleId: "py-ed25519", primitive: "signature" }),
      finding({ algorithm: "RSA", keySize: 2048 }),
      finding({ algorithm: "ECDSA", ruleId: "jwt-alg-name", primitive: "signature", curve: "P-256", hash: "SHA-256" }),
    ],
    { repo: "x", toolVersion: "0" },
    [item({ algorithm: "ML-DSA-65", family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], keySize: undefined }), item({})],
  );
  // Another tool's names for the same things, with the same identifiers.
  const asset = (name: string, props: Record<string, unknown>) => ({ type: "cryptographic-asset", name, cryptoProperties: { assetType: "algorithm", ...props } });
  const theirs = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: { tools: { components: [{ name: "example-scanner" }] } },
    components: [
      asset("Ed25519 / Ed448 (EdDSA)", { oid: "1.3.101.112", algorithmProperties: { primitive: "signature" } }),
      asset("RSA (2048-bit)", { oid: "1.2.840.113549.1.1.1", algorithmProperties: { parameterSetIdentifier: "2048", primitive: "pke" } }),
      asset("ECDSA", { oid: "1.2.840.10045.4.3.2", algorithmProperties: { curve: "secp256r1", primitive: "signature" } }),
      asset("ML-DSA (FIPS 204)", { oid: "2.16.840.1.101.3.4.3.18", algorithmProperties: { parameterSetIdentifier: "65", primitive: "signature" } }),
      asset("AES 128 GCM", { algorithmProperties: { primitive: "ae" } }),
      asset("X25519", { oid: "1.3.101.110", algorithmProperties: { primitive: "key-agree" } }),
    ],
  };
  const d = diffCbom(readCbom(JSON.stringify(theirs), "theirs"), readCbom(JSON.stringify(ours), "ours"));
  assert.deepEqual(d.added.map((x) => x.name), []);
  assert.deepEqual(d.removed.map((x) => x.name), ["X25519"]);
  assert.equal(d.changed.length + d.unchanged, 5);
  // A field only one tool writes isn't a change; the risk ours adds isn't either.
  for (const c of d.changed) assert.deepEqual(c.changes.filter((x) => x.before === undefined || x.after === undefined), []);
  assert.match(cbomDiffText(d), /was "ML-DSA \(FIPS 204\)"|5 the same/);
});

test("an ECDSA signature names its signature OID only when the code fixes the hash", () => {
  const cbom = (fs: Finding[]) => buildCbom(fs, { repo: "x", toolVersion: "0" }).components.find((c) => c.name.startsWith("ECDSA"))!.cryptoProperties as { oid?: string };
  const ecdsa = (over: Partial<Finding>) => finding({ algorithm: "ECDSA", ruleId: "jwt-alg-name", primitive: "signature", curve: "P-384", ...over });
  assert.equal(cbom([ecdsa({ hash: "SHA-384" })]).oid, "1.2.840.10045.4.3.3");
  assert.equal(cbom([ecdsa({})]).oid, "1.2.840.10045.2.1");
  assert.equal(cbom([ecdsa({ hash: "SHA-384" }), ecdsa({ file: "src/c.py" })]).oid, "1.2.840.10045.2.1");
});

test("two assets that could each be either stay apart", () => {
  const asset = (name: string, oid?: string) => ({ type: "cryptographic-asset", name, cryptoProperties: { assetType: "algorithm", ...(oid ? { oid } : {}) } });
  const doc = (cs: unknown[]) => JSON.stringify({ bomFormat: "CycloneDX", components: cs });
  // Their RSA has no key size; ours has two. Neither is matched by a guess.
  const d = diffCbom(readCbom(doc([asset("RSA", "1.2.840.113549.1.1.1")]), "a"), readCbom(doc([asset("RSA-2048", "1.2.840.113549.1.1.1"), asset("RSA-4096", "1.2.840.113549.1.1.1")]), "b"));
  assert.equal(d.added.length, 2);
  assert.equal(d.removed.length, 1);
});
