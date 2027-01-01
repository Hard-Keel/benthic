// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// SIKE and SIDH, broken in July 2022 by one ordinary computer: weak today, never post-quantum.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ALGORITHMS } from "../src/rules.ts";
import { scanFile, scanFiles } from "../src/scan.ts";
import { findInventory } from "../src/inventory.ts";
import { findPqc } from "../src/pqc.ts";
import { sshFindings } from "../src/map-web.ts";
import { sshVerdict } from "../src/suites.ts";
import { knownLibrary } from "../src/deps.ts";
import { buildCbom } from "../src/cbom.ts";

const found = (path: string, src: string) => scanFile(path, src).filter((f) => f.kind === "crypto").map((f) => f.algorithm);

test("SIKE and SIDH are found by their parameter sets, in every language the rules read", () => {
  for (const [path, line] of [
    ["a.py", 'kem = oqs.KeyEncapsulation("SIKE-p434")'],
    ["a.py", 'kem = oqs.KeyEncapsulation("SIDH-p751-compressed")'],
    ["a.go", 'kem := oqs.Init("SIKEp503")'],
    ["a.go", "priv := sidh.NewPrivateKey(sidh.Fp751, sidh.KeyVariantSike)"],
    ["a.ts", 'const kem = "sike_p610";'],
    ["a.java", "SIKEParameterSpec spec = SIKEParameterSpec.sikep434;"],
    ["a.yaml", "kem: SIKE_P751"],
    ["a.py", 'group = "SIKE_LEVEL1"'],
    ["a.py", 'kem = "sike_r2_p434"'],
  ])
    assert.deepEqual(found(path, line), ["SIKE"], `${path}: ${line}`);
});

test("the libraries that carry it are found where the code calls them, and as packages", () => {
  for (const [path, line] of [
    ["a.go", "kem := sidh.NewSike434(rand.Reader)"],
    ["a.go", "scheme := sikep434.Scheme()"],
    ["a.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("SIKE", "BCPQC");'],
    ["a.ts", "const pair = await sidh.keyPair();"],
    ["a.js", "const { secret } = await sidh.encrypt(pair.publicKey);"],
  ])
    assert.deepEqual(found(path, line), ["SIKE"], `${path}: ${line}`);
  assert.deepEqual(found("a.go", "pk, sk, err := mlkem768.GenerateKeyPair(rand.Reader)"), []);
  for (const [eco, name] of [["npm", "sidh"], ["cargo", "rust-sike"], ["cargo", "sidh"], ["golang", "github.com/cloudflare/sidh"]] as const)
    assert.match(knownLibrary(eco, name)!.provides, /broken in 2022/, name);
  assert.equal(knownLibrary("cargo", "sike"), undefined, "an unrelated crate that only shares the name");
  assert.equal(knownLibrary("npm", "sike"), undefined, "an unrelated package that only shares the name");
});

test("it is weak today, says why, and names what to use instead", () => {
  const [f] = scanFile("a.py", 'kem = oqs.KeyEncapsulation("SIKE-p434")');
  assert.equal(f.risk, "weak-now");
  assert.equal(f.severity, "high");
  assert.equal(f.title, "SIKE is weak today");
  assert.match(f.fix, /broken in 2022: one ordinary computer/);
  assert.match(f.fix, /ML-KEM-768 \(FIPS 203\)/);
});

test("paired with a classical curve, only the curve still counts, so it is open to quantum computers and not called broken", () => {
  for (const name of ["X25519SIKEp434", "x25519_sikep434", "p256_sikep434", "secp256r1_sike_p434", "ecdh-nistp384-sike-p610-sha384"]) {
    const [f] = scanFile("a.yaml", `group: ${name}`).filter((x) => x.algorithm.startsWith("SIKE"));
    assert.equal(f?.algorithm, "SIKE hybrid", name);
    assert.equal(f.risk, "quantum-vulnerable", name);
  }
  assert.equal(ALGORITHMS["SIKE hybrid"].risk, "quantum-vulnerable");
});

test("it never earns credit as post-quantum encryption, and it costs a project its grade", () => {
  const src = 'kem = oqs.KeyEncapsulation("SIKE-p434")\ngroup = "X25519SIKEp434"\n';
  assert.deepEqual(findPqc("a.py", src), []);
  const r = scanFiles([{ path: "a.py", content: src }]);
  assert.equal(r.findings.length, 2);
  const cbom = buildCbom(r.findings, { repo: "x", ref: "main" } as Parameters<typeof buildCbom>[1], r.inventory);
  const risk = cbom.components.find((c) => c.name === "SIKE")?.properties.find((p) => p.name === "hardkeel:risk")?.value;
  assert.equal(risk, "weak-now");
});

test("in C and Rust, which the finding rules don't read, it is listed as worth a look with the reason", () => {
  for (const [path, line] of [
    ["a.c", "rc = OQS_KEM_sike_p434_keypair(pk, sk);"],
    ["a.c", "crypto_kem_enc_SIKEp751(ct, ss, pk);"],
    ["a.rs", "let kem = Algorithm::SikeP610;"],
  ]) {
    const [i] = findInventory(path, line);
    assert.equal(i?.algorithm, "SIKE", line);
    assert.equal(i.risk, "check");
    assert.match(i.caution!, /broken in 2022/);
  }
  assert.deepEqual(findInventory("a.py", 'x = "SIKEp434"'), [], "a finding already covers it there");
});

test("slang, surnames, comments, prose and CSIDH are left alone", () => {
  for (const [path, line] of [
    ["a.ts", 'const reply = "SIKE!";'],
    ["a.ts", 'const reply = "sike, you thought";'],
    ["a.py", 'author = "Priya Sidhu"\nuser = "sidh"'],
    ["a.py", 'kex = "CSIDH-p512"\nk = ctidh.ctidh_f512()\nz = "csidh_p503"'],
    ["a.py", "# SIKEp434 was dropped here in 2022\n"],
    ["a.java", 'String mood = "SIKE";'],
    ["a.ts", 'import x from "./sidhu";'],
    ["a.yaml", "sku: SIKE-4340"],
    ["a.c", "/* nothing */ int sikes = 434;"],
  ]) {
    assert.deepEqual(found(path, line), [], line);
    assert.deepEqual(findInventory(path, line).filter((i) => i.family === "SIKE"), [], line);
  }
});

test("the parameter sizes the rule knows are pinned", () => {
  const sizes = [434, 503, 587, 610, 751, 964];
  for (let n = 400; n < 1000; n++) assert.equal(found("a.py", `x = "SIKEp${n}"`).length, sizes.includes(n) ? 1 : 0, String(n));
});

test("an SSH server that offers SIKE alone is weak; paired with a curve it is only not quantum-safe", () => {
  const k = (kex: string[]) => ({ kex, ciphers: [], macs: [], hostKeys: [] }) as unknown as Parameters<typeof sshFindings>[0];
  const bare = sshFindings(k(["sike-p434-sha256"]), "web", "host", true);
  assert.equal(bare.pqc, false);
  assert.match(bare.findings.find((f) => f.ruleId === "ssh-weak")!.title, /sike-p434-sha256/);
  const pair = sshFindings(k(["ecdh-nistp256-sike-p434-sha256"]), "web", "host", true);
  assert.equal(pair.pqc, false);
  assert.equal(pair.findings.find((f) => f.ruleId === "ssh-weak"), undefined);
  assert.ok(pair.findings.some((f) => f.ruleId === "ssh-kex"));
  assert.equal(sshVerdict("kex", "sike-p434-sha256").strength, "weak");
  assert.equal(sshVerdict("kex", "ecdh-nistp256-sike-p434-sha256").strength, "legacy");
});
