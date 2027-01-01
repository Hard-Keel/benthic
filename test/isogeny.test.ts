// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// SQIsign and MIKE (not standards, and under a claimed attack since December 21, 2026) and the
// libraries that carry SQIsign. Worth a look: never credited as post-quantum, never a finding, never the grade.
import { test } from "node:test";
import assert from "node:assert/strict";
import { findInventory } from "../src/inventory.ts";
import { findPqc } from "../src/pqc.ts";
import { scanFiles } from "../src/scan.ts";
import { buildCbom } from "../src/cbom.ts";
import { knownLibrary, LIBOQS_PROVIDES } from "../src/deps.ts";
import { judgePackage } from "../src/image.ts";
import { pqcReliance } from "../src/agility.ts";

const names = (path: string, src: string) => findInventory(path, src).map((i) => i.algorithm);

test("SQIsign is listed as worth a look under its common spellings, in code and settings", () => {
  for (const [path, line] of [
    ["a.py", 'sig = oqs.Signature("SQIsign-lvl1")'],
    ["a.go", 'alg := "SQISIGN"'],
    ["a.ts", 'const alg = "sqisign_lvl5";'],
    ["a.c", "rc = OQS_SIG_sqisign_lvl3_sign(sig, &len, m, mlen, sk);"],
    ["a.rs", "use sqi_sign::params;"],
    ["a.yaml", "signature: SQIsignHD"],
    ["b.go", "sk := sqisignKeygen(rand)"],
  ])
    assert.deepEqual(names(path, line), ["SQIsign"], `${path}: ${line}`);
  const [i] = findInventory("a.py", 'sig = oqs.Signature("SQIsign-lvl1")');
  assert.equal(i.risk, "check");
  assert.equal(i.nistQuantumLevel, undefined, "no NIST category is claimed for it");
});

test("MIKE is matched only where the name can't be a person or a call sign", () => {
  assert.deepEqual(names("a.py", 'kex = "RigorousMIKE-V"'), ["MIKE"]);
  assert.deepEqual(names("a.py", 'user = "Mike"\nword = "MIKE"\nnato = ["LIMA", "MIKE", "NOVEMBER"]'), []);
});

test("the text says what is claimed and what isn't confirmed, and names a standard to use", () => {
  const [s] = findInventory("a.py", 'x = "SQIsign"');
  const [m] = findInventory("a.py", 'x = "RigorousMIKE"');
  for (const i of [s, m]) {
    assert.match(i.caution!, /claims a much cheaper quantum attack on the math it rests on/);
    assert.match(i.caution!, /No outside expert had confirmed it a day later/);
    assert.doesNotMatch(i.caution!, /\bbroken\b|crypto\b/i);
  }
  assert.match(s.caution!, /not a standard.*ML-DSA-65/);
  assert.match(m.caution!, /not a standard.*ML-KEM-768/);
});

test("neither one earns credit as post-quantum encryption, or moves the grade", () => {
  const src = 'sig = "SQIsign-lvl1"\nkex = "RigorousMIKE-I"\n';
  assert.deepEqual(findPqc("a.py", src), []);
  const plain = scanFiles([{ path: "a.py", content: "x = 1\n" }]);
  const r = scanFiles([{ path: "a.py", content: src }]);
  assert.equal(r.findings.length, 0);
  assert.equal(r.inventory.length, 2);
  assert.deepEqual(r.pqc, plain.pqc);
  assert.equal(pqcReliance(r.pqc, r.inventory).places, 0);
  const cbom = buildCbom(r.findings, { repo: "x", ref: "main" } as Parameters<typeof buildCbom>[1], r.inventory);
  const risk = (n: string) => cbom.components.find((c) => c.name === n)?.properties.find((p) => p.name === "hardkeel:risk")?.value;
  assert.equal(risk("SQIsign"), "check");
  assert.equal(risk("MIKE"), "check");
});

test("prose, comments and look-alike words are left alone", () => {
  assert.deepEqual(names("a.py", "# SQIsign may come later\n"), []);
  assert.deepEqual(names("a.ts", 'const a = "sqisignal";'), []);
});

test("liboqs and its wrappers are worth a look, not quantum-safe: they carry experimental methods too", () => {
  for (const [eco, name] of [
    ["npm", "@openquantumsafe/liboqs"],
    ["pypi", "liboqs-python"],
    ["pypi", "oqs"],
    ["golang", "github.com/open-quantum-safe/liboqs-go"],
    ["maven", "org.openquantumsafe:liboqs-java"],
    ["cargo", "oqs"],
  ] as const) {
    const k = knownLibrary(eco, name);
    assert.equal(k?.risk, "check", name);
    assert.equal(k?.provides, LIBOQS_PROVIDES, name);
  }
  assert.equal(judgePackage("liboqs5", "0.12.0")?.risk, "check");
  assert.equal(judgePackage("oqs-provider", "0.9.0")?.risk, "check");
  // Libraries that carry only the standards keep their rating.
  assert.equal(knownLibrary("npm", "@noble/post-quantum")?.risk, "quantum-safe");
  assert.equal(knownLibrary("cargo", "ml-kem")?.risk, "quantum-safe");
  // ML-KEM picked from liboqs still counts as migration work done.
  assert.deepEqual(findPqc("a.py", "kem = oqs.KeyEncapsulation('ML-KEM-768')").map((p) => p.algorithm), ["ML-KEM"]);
});
