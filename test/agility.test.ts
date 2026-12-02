// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The smallest lattice parameter sets (ML-KEM-512, ML-DSA-44) and how much post-quantum encryption
// rests on lattice math alone. Both are advice: never a finding, never the grade, never a failed build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findInventory } from "../src/inventory.ts";
import { scanFiles } from "../src/scan.ts";
import { buildCbom } from "../src/cbom.ts";
import { readinessScore } from "../src/score.ts";
import { compareBaseline, readBaseline } from "../src/baseline.ts";
import { pqcReliance, relianceLine } from "../src/agility.ts";
import { main } from "../src/cli.ts";

/** A SubjectPublicKeyInfo with the given algorithm OID and a dummy key of n bytes. */
function spki(oid: string, n: number): string {
  const p = oid.split(".").map(Number);
  const body = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const b = [v & 127];
    for (let x = v >> 7; x; x >>= 7) b.unshift((x & 127) | 128);
    body.push(...b);
  }
  const tl = (tag: number, c: number[]) => [tag, ...(c.length < 128 ? [c.length] : c.length < 256 ? [0x81, c.length] : [0x82, c.length >> 8, c.length & 255]), ...c];
  const der = Buffer.from(tl(0x30, [...tl(0x30, tl(6, body)), ...tl(3, [0, ...new Array(n).fill(7)])]));
  return `-----BEGIN PUBLIC KEY-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
}

const caution = (path: string, src: string) => Object.fromEntries(findInventory(path, src).map((i) => [i.algorithm, i]));

test("lattice levels: ML-KEM-512 and ML-DSA-44 are worth a look, under every common name", () => {
  const by = caution("pq.py", ['kem = KeyEncapsulation("ML-KEM-512")', 'sig = Signature("ML-DSA-44")', 'k2 = "Kyber512"', 'd2 = "Dilithium2"', 'ok = "ML-KEM-768"', 'ok2 = "MLDSA65"'].join("\n"));
  assert.match(by["ML-KEM-512"].caution!, /smallest ML-KEM parameter set.*ML-KEM-768 or ML-KEM-1024/);
  assert.match(by["ML-DSA-44"].caution!, /smallest ML-DSA parameter set.*ML-DSA-65 or ML-DSA-87/);
  // Still post-quantum: the CBOM keeps them quantum-safe, with the note beside them.
  assert.equal(by["ML-KEM-512"].risk, "quantum-safe");
  assert.equal(by["ML-DSA-44"].risk, "quantum-safe");
  assert.equal(by["ML-KEM-768"].caution, undefined);
  assert.equal(by["ML-DSA-65"].caution, undefined);
  // Kyber512 and Dilithium2 are listed under their standard names, so they carry the same note.
  const kyber = findInventory("a.go", 'k := "Kyber512"\nd := "Dilithium2"');
  assert.deepEqual(kyber.map((i) => [i.algorithm, Boolean(i.caution)]), [["ML-KEM-512", true], ["ML-DSA-44", true]]);
});

test("lattice levels: a PEM key at the smallest level gets the same note", () => {
  const r = scanFiles([
    { path: "keys/kem.pub", content: spki("2.16.840.1.101.3.4.4.1", 800) },
    { path: "keys/sign.pub", content: spki("2.16.840.1.101.3.4.3.17", 1312) },
    { path: "keys/big.pub", content: spki("2.16.840.1.101.3.4.4.3", 1568) },
  ]);
  assert.deepEqual(r.inventory.map((i) => [i.algorithm, Boolean(i.caution)]), [["ML-KEM-512", true], ["ML-DSA-44", true], ["ML-KEM-1024", false]]);
});

test("lattice levels: the note reaches the CBOM and never the grade or a finding", () => {
  const r = scanFiles([{ path: "src/kem.ts", content: 'const kem = "ML-KEM-512";\nconst sig = "ML-DSA-44";' }]);
  assert.equal(r.findings.length, 0);
  assert.equal(readinessScore(r.findings, r.pqc).score, 100);
  const cbom = buildCbom(r.findings, { repo: "r", toolVersion: "0", pqc: r.pqc }, r.inventory);
  const kem = cbom.components.find((c) => c.name === "ML-KEM-512")!;
  assert.equal(kem.properties.find((p) => p.name === "hardkeel:risk")?.value, "quantum-safe");
  assert.ok(kem.properties.some((p) => p.name === "hardkeel:caution"));
});

test("lattice levels: a baseline from before the note doesn't count them as new", () => {
  // A 0.8.0 CBOM listed ML-KEM-512 as quantum-safe with no note. --fail-on increase must not trip on the upgrade.
  const before = buildCbom([], { repo: "r", toolVersion: "0.8.0" }, [{ algorithm: "ML-KEM-512", family: "ML-KEM", primitive: "kem", functions: ["encapsulate"], file: "a.py", line: 1 }]);
  const now = scanFiles([{ path: "a.py", content: 'kem = "ML-KEM-512"' }]);
  const d = compareBaseline(readBaseline(JSON.stringify(before)), now.findings, now.inventory);
  assert.deepEqual(d.up, []);
});

test("reliance: ML-KEM alone and ML-DSA alone each get calm agility advice", () => {
  const r = scanFiles([
    { path: "kex.go", content: "package main\n\nfunc f() { k, _ := mlkem.GenerateKey768(); _ = k }" },
    { path: "sign.py", content: 'sig = Signature("ML-DSA-65")' },
  ]);
  const rel = pqcReliance(r.pqc, r.inventory);
  assert.deepEqual([rel.places, rel.latticeOnly, rel.keyExchange, rel.signatures], [2, 2, { latticeOnly: 1, hybrid: 0 }, { lattice: 1, hashBased: 0 }]);
  assert.equal(rel.notes.length, 3);
  assert.match(rel.notes[0], /ML-KEM on its own.*X25519MLKEM768/);
  assert.match(rel.notes[1], /SLH-DSA/);
  assert.match(rel.notes[2], /one place/);
  // Calm: never tells anyone to drop ML-KEM.
  assert.ok(rel.notes.every((n) => !/\b(?:stop using|drop|avoid|broken)\b/i.test(n)));
  assert.equal(relianceLine(rel), "2 places, all resting on lattice math alone.");
});

test("reliance: a hybrid key exchange and a hash-based signature need no advice", () => {
  const r = scanFiles([
    { path: "tls.conf", content: "Groups = X25519MLKEM768:X25519" },
    { path: "fw.py", content: 'sig = Signature("ML-DSA-87")\nroot = "SLH-DSA-SHAKE-256s"' },
  ]);
  const rel = pqcReliance(r.pqc, r.inventory);
  assert.deepEqual(rel.keyExchange, { latticeOnly: 0, hybrid: 1 });
  assert.deepEqual(rel.signatures, { lattice: 1, hashBased: 1 });
  assert.deepEqual(rel.notes, []);
  assert.equal(relianceLine(rel), "3 places, 1 resting on lattice math alone and 2 hybrid or hash-based.");
});

test("reliance: one line naming a hybrid and plain ML-KEM counts once, as the hybrid", () => {
  const r = scanFiles([{ path: "nginx.conf", content: "ssl_conf_command Groups X25519MLKEM768:MLKEM1024;" }]);
  const rel = pqcReliance(r.pqc, r.inventory);
  assert.deepEqual([rel.places, rel.keyExchange], [1, { latticeOnly: 0, hybrid: 1 }]);
});

test("reliance: LMS and XMSS count as hash-based signatures", () => {
  const rel = pqcReliance([], findInventory("fw/sign.py", 'a = "ML-DSA-65"\nb = "LMS_SHAKE_M24_H10"\nc = "XMSS-SHAKE256_10_256"'));
  assert.deepEqual(rel.signatures, { lattice: 1, hashBased: 2 });
  assert.deepEqual(rel.notes, []);
});

test("reliance: nothing post-quantum, nothing said", () => {
  const r = scanFiles([{ path: "a.py", content: "h = hashlib.sha256(data)" }]);
  const rel = pqcReliance(r.pqc, r.inventory);
  assert.equal(rel.places, 0);
  const cbom = buildCbom(r.findings, { repo: "r", toolVersion: "0", pqc: r.pqc }, r.inventory);
  assert.equal((cbom.metadata as { properties?: unknown }).properties, undefined);
});

test("cli: text, JSON and CBOM carry the reliance note and the exit code stays 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-agility-"));
  writeFileSync(join(dir, "kem.py"), 'kem = KeyEncapsulation("ML-KEM-512")\n');
  const out = join(dir, "r.json");
  const cbom = join(dir, "c.cbom.json");
  assert.equal(main([dir, "--offline", "--quiet", "--format", "json", "--output", out, "--cbom", cbom, "--fail-on", "secret,weak-now,exposed,quantum-vulnerable"]), 0);
  const json = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(json.pqcReliance.latticeOnly, 1);
  assert.equal(json.findings.length, 0);
  const c = JSON.parse(readFileSync(cbom, "utf8"));
  const props = c.metadata.properties as { name: string; value: string }[];
  assert.equal(props.find((p) => p.name === "hardkeel:pqcLatticeOnly")?.value, "1");
  assert.ok(props.some((p) => p.name === "hardkeel:agility" && /X25519MLKEM768/.test(p.value)));
});
