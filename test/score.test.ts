// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readinessScore, useMultiplier, gradeSentence } from "../src/score.ts";
import { badgeSvg, shieldsEndpoint } from "../src/badge.ts";
import { findPqc } from "../src/pqc.ts";
import { fromCodeFinding, toFinding } from "../src/map-rank.ts";
import { scanFile, scanFiles } from "../src/scan.ts";

const scan = (path: string, src: string) => scanFile(path, src);

test("score: nothing found is A, post-quantum in use with nothing found is A+", () => {
  assert.equal(readinessScore([]).grade, "A");
  assert.equal(readinessScore([]).score, 100);
  assert.equal(readinessScore([]).due, null);
  const pqc = findPqc("src/kem.go", 'import "crypto/mlkem"');
  assert.equal(readinessScore([], pqc).grade, "A+");
});

const held = (r: { holds: { by: string }[] }) => r.holds.map((h) => h.by);
const base = { kind: "crypto", algorithm: "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", title: "t", file: "x", line: 0, snippet: "", fix: "" };
const one = (o: object) => readinessScore([{ ...base, ...o }] as Parameters<typeof readinessScore>[0]);

test("score: signing on a curve under 384 bits holds the grade at B, the larger ones and RSA stay A", () => {
  const s = readinessScore(scan("a.go", "sig, _ := ed25519.Sign(priv, msg)"));
  assert.deepEqual([s.grade, s.score, s.due, s.method], ["B", 98, "2027", "2"]);
  assert.deepEqual(s.holds, [{ by: "signing", grade: "B", places: 1 }]);
  assert.match(gradeSentence(s), /holds the grade at B until it moves to ML-DSA, or to P-384 as a stopgap/);
  const big = readinessScore(scan("a.js", 'const k = generateKeyPairSync("ec", { namedCurve: "P-384" });'));
  assert.deepEqual([big.grade, big.due, big.holds], ["A", "2032", []]);
  assert.match(gradeSentence(big), /Only signatures are left .* by the end of 2032/);
});

test("score: code that only checks signatures keeps its A, and a line that doesn't say counts as signing", () => {
  const checks = [
    'const k = await crypto.subtle.importKey("spki", der, { name: "Ed25519" }, false, ["verify"]);',
    'return crypto.subtle.verify({ name: "Ed25519" }, k, sig, data);',
    'const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });',
  ];
  const v = readinessScore(scan("a.js", checks.join("\n")));
  assert.deepEqual([v.grade, v.holds, v.counts["quantum-signature"] > 2], ["A", [], true]);
  assert.match(gradeSentence(v), /only checks signatures, or stands beside a post-quantum method/);
  assert.equal(readinessScore(scan("lib/verify.js", "const EC_ALGS = ['ES256'];")).grade, "A");
  assert.equal(readinessScore(scan("lib/verify.js", "const s = await crypto.subtle.sign({ name: 'Ed25519' }, k, data);")).grade, "B");
  for (const line of [
    'const k = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);',
    'const s = await crypto.subtle.sign({ name: "Ed25519" }, k, data);',
    'const { privateKey, publicKey } = generateKeyPairSync("ed25519");',
    'const alg = { name: "Ed25519" };',
  ]) assert.equal(readinessScore(scan("a.js", line)).grade, "B", line);
});

test("score: a table of names in code that only checks is part of the checking, and not where anything signs", () => {
  const names = 'if (alg === "ES256") return -7;\nALG[ALG["EdDSA"] = -8] = "EdDSA";';
  const check = 'const ok = await crypto.subtle.verify({ name: "Ed25519" }, k, sig, data);';
  const of = (...files: [string, string][]) => { const r = scanFiles(files.map(([path, content]) => ({ path, content }))); return readinessScore(r.findings, r.pqc); };
  assert.equal(of(["cose.js", names], ["check.js", check]).grade, "A");
  assert.equal(of(["cose.js", names]).grade, "B", "names alone don't show that it only checks");
  assert.equal(of(["cose.js", names], ["check.js", check], ["make.js", 'const s = await crypto.subtle.sign({ name: "Ed25519" }, k, data);']).grade, "B");
  assert.equal(of(["cose.js", names], ["check.js", check], ["conf.js", 'const alg = { name: "Ed25519" };']).grade, "B", "one line that may sign is enough");
});

test("score: signing with an old curve and ML-DSA together keeps the A, only in the file that does both", () => {
  const both = 'const ed = generateKeyPairSync("ed25519");\nconst pq = generateKeyPairSync("ml-dsa-65");';
  const pair = scanFiles([{ path: "keys.mjs", content: both }]);
  assert.ok(pair.pqc.some((p) => p.use === "signature"));
  assert.equal(readinessScore(pair.findings, pair.pqc).grade, "A");
  const two = scanFiles([{ path: "keys.mjs", content: both }, { path: "license.mjs", content: 'const ed = generateKeyPairSync("ed25519");' }]);
  assert.equal(readinessScore(two.findings, two.pqc).grade, "B");
});

test("score: recorded traffic can't be taken back, so key exchange on small curves holds at C unless ML-KEM is beside it", () => {
  const x = readinessScore(scan("a.py", "x = X25519PrivateKey.generate()"));
  assert.deepEqual([x.score, x.grade, x.due, held(x)], [95, "C", "2027", ["recorded"]]);
  assert.match(gradeSentence(x), /recorded today can be opened later\. Add ML-KEM/);
  const kex = (o: object) => one({ primitive: "key-agreement", ...o });
  assert.equal(kex({ algorithm: "TLS key exchange", title: "Key exchange uses X25519 with no quantum-safe option" }).grade, "C");
  assert.equal(kex({ algorithm: "TLS key exchange", title: "Key exchange uses P-384 with no quantum-safe option" }).grade, "B");
  assert.equal(kex({ algorithm: "SSH key exchange", title: "offers diffie-hellman-group16-sha512, diffie-hellman-group18-sha512" }).grade, "B");
  assert.equal(kex({ algorithm: "SSH key exchange", title: "offers curve25519-sha256, ecdh-sha2-nistp384" }).grade, "C");
  for (const algorithm of ["RSA", "RSA encryption", "DH", "X448"]) assert.equal(kex({ algorithm }).grade, "B", algorithm);
  const pair = scanFiles([{ path: "kex.go", content: 'import "crypto/mlkem"\nk, _ := ecdh.X25519().GenerateKey(rand.Reader)' }]);
  assert.equal(readinessScore(pair.findings, pair.pqc).grade, "B");
});

test("score: how long a signature is trusted sets the grade: authorities below certificates and keys", () => {
  for (const ruleId of ["web-cert-quantum", "cloud-cert-quantum", "cloud-kms-ec-sign", "web-signin-signature", "host-key-quantum"]) assert.equal(one({ ruleId }).grade, "B", ruleId);
  for (const ruleId of ["cloud-ca-quantum", "host-ca-quantum"]) {
    assert.deepEqual(held(one({ ruleId })), ["authority"], ruleId);
    assert.deepEqual(held(one({ ruleId, algorithm: "RSA signature" })), ["later-authority"], ruleId);
  }
  for (const ruleId of ["pem-public-key", "ssh-public-key", "web-cert-p256-authority"]) assert.equal(one({ ruleId }).grade, "A", ruleId);
  assert.equal(one({ ruleId: "web-cert-quantum", algorithm: "RSA signature" }).grade, "A");
  assert.equal(one({ ruleId: "cloud-kms-ec-sign", keySize: 384 }).grade, "A");
  const ssh = { ruleId: "ssh-host-key", algorithm: "SSH host key" };
  assert.equal(one({ ...ssh, title: "SSH host keys use Ed25519, RSA" }).grade, "B");
  assert.equal(one({ ...ssh, title: "SSH host keys use RSA" }).grade, "A");
  assert.equal(one({ ...ssh, severity: "low", title: "SSH also offers older host keys: Ed25519" }).grade, "A");
});

test("score: the map grades code the same way a folder scan does", () => {
  for (const [path, content] of [
    ["kex.go", 'import "crypto/mlkem"\nk, _ := ecdh.X25519().GenerateKey(rand.Reader)'],
    ["check.js", 'const ok = await crypto.subtle.verify({ name: "Ed25519" }, k, sig, data);'],
    ["keys.mjs", 'const ed = generateKeyPairSync("ed25519");\nconst pq = generateKeyPairSync("ml-dsa-65");'],
    ["big.js", 'const k = generateKeyPairSync("ec", { namedCurve: "P-384" });'],
    ["small.js", 'const k = generateKeyPairSync("ec", { namedCurve: "P-256" });'],
  ] as [string, string][]) {
    const r = scanFiles([{ path, content }]);
    assert.ok(r.findings.length, path);
    assert.deepEqual(readinessScore(r.findings.map((f) => toFinding(fromCodeFinding(f, r.pqc)))).holds, readinessScore(r.findings, r.pqc).holds, path);
  }
});

test("score: what lets a stranger in today ranks with a leaked key or below it", () => {
  const hole = (o: object) => one({ kind: "config", risk: "exposed", primitive: "setting", algorithm: "a", ...o });
  assert.equal(hole({ ruleId: "agent-planted-file", severity: "critical" }).grade, "F");
  assert.equal(hole({ ruleId: "web-shell", severity: "critical" }).grade, "F");
  assert.equal(hole({ ruleId: "poisoned-ai-package", severity: "critical" }).grade, "D");
  assert.equal(hole({ ruleId: "net-docker-api", severity: "critical" }).grade, "D");
  assert.equal(hole({ ruleId: "vite-open", severity: "high" }).grade, "C");
  assert.match(gradeSentence(hole({ ruleId: "web-shell", severity: "critical" })), /holds the grade at F until it is gone/);
  assert.match(gradeSentence(hole({ ruleId: "poisoned-ai-package", severity: "critical" })), /at D or lower until it is closed/);
});

test("score: curves made for pairings are weak today, by the names libraries use", () => {
  for (const [p, l] of [["a.js", 'import x; const c = bls12_381.G1.ProjectivePoint.BASE;'], ["a.py", "e = bn128.pairing(q, p)"], ["a.go", "p := bn256.Pair(a, b)"], ["a.json", '{ "curve": "BLS12-381" }']]) {
    const s = readinessScore(scan(p, l));
    assert.deepEqual([s.grade, s.deductions[0]?.algorithm], ["C", "Pairing-based curve"], l);
  }
  for (const l of ["const bn2540 = 1;", "const sbn254x = 1;", "const bn = new BN(256);"]) assert.equal(readinessScore(scan("a.js", l)).score, 100, l);
});

test("score: weak encryption holds at C, a leaked key holds at D", () => {
  assert.equal(readinessScore(scan("a.py", "h = hashlib.md5(password)")).grade, "C");
  const leaked = readinessScore(scan("app/config.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLQ"'));
  assert.equal(leaked.counts.secret, 1);
  assert.equal(leaked.grade, "D");
  assert.equal(leaked.due, "now");
  assert.match(gradeSentence(leaked), /revoked/);
});

test("score: more uses of one algorithm count more, up to double", () => {
  assert.equal(useMultiplier(1), 1);
  assert.equal(useMultiplier(4), 1.5);
  assert.equal(useMultiplier(1000), 2);
  const one = readinessScore(scan("a.py", "h = hashlib.md5(password)"));
  const many = readinessScore(scan("a.py", Array(16).fill("h = hashlib.md5(password)").join("\n")));
  assert.equal(100 - one.score, 6);
  assert.equal(100 - many.score, 12);
});

test("score: categories are capped so one area can't hide the rest", () => {
  const src = ["md5", "sha1"].map((h) => Array(16).fill(`h = hashlib.${h}(x)`).join("\n")).join("\n") +
    "\nc = DES.new(k)\nc = ARC4.new(k)\nc = Cipher(a, modes.ECB())";
  const s = readinessScore(scan("a.py", src));
  // Without the cap: 12 + 12 + 10 + 10 + 10 = 54. The weak-encryption cap is 30.
  assert.equal(s.score, 70);
  assert.equal(s.grade, "C");
});

test("score: post-quantum key exchange in use halves the key-exchange deduction", () => {
  const { findings, pqc } = scanFiles([
    { path: "tls.go", content: "k, _ := ecdh.X25519().GenerateKey(rand.Reader)" },
    { path: "kem.go", content: 'import "crypto/mlkem"' },
  ]);
  assert.equal(pqc.length, 1);
  const without = readinessScore(findings);
  const withPqc = readinessScore(findings, pqc);
  assert.equal(100 - without.score, 5);
  assert.equal(withPqc.score, 98); // 2.5 off, 97.5 rounds up
  assert.equal(withPqc.grade, "C"); // credit moves the number, not the letter
});

test("pqc: finds ML-KEM, hybrids, ML-DSA and SLH-DSA; ignores docs and test code", () => {
  const algs = (p: string, src: string) => findPqc(p, src).map((x) => x.algorithm);
  assert.deepEqual(algs("a.go", "curves := []tls.CurveID{tls.X25519MLKEM768}"), ["Hybrid ML-KEM key exchange"]);
  assert.deepEqual(algs("a.py", "kem = oqs.KeyEncapsulation('ML-KEM-768')"), ["ML-KEM"]);
  assert.deepEqual(algs("a.ts", "const sig = ml_dsa65.sign(sk, msg)"), ["ML-DSA"]);
  assert.deepEqual(algs("a.java", 'Signature.getInstance("SLH-DSA")'), ["SLH-DSA"]);
  assert.deepEqual(algs("README.md", "We plan to adopt ML-KEM."), []);
  const { pqc } = scanFiles([{ path: "test/kem_test.go", content: 'import "crypto/mlkem"' }]);
  assert.equal(pqc.length, 0);
});

test("badge: valid SVG, grade and score in the text, colour by grade, grey when not scanned", () => {
  const s = readinessScore(scan("a.py", "x = X25519PrivateKey.generate()"));
  const svg = badgeSvg(s);
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="\d+" height="20"/);
  assert.match(svg, /quantum readiness: C · 95/);
  assert.match(svg, /fill="#dfb317"/);
  assert.doesNotMatch(svg, /<script|href=/);
  assert.match(badgeSvg(null), /not scanned/);
  assert.deepEqual(shieldsEndpoint(null), { schemaVersion: 1, label: "quantum readiness", message: "not scanned", color: "9f9f9f" });
});

test("tuning: test vectors, integration fixtures, magic strings and camelCase names are not leaked secrets", () => {
  const key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB";
  assert.equal(scanFile("vectors/cryptography_vectors/asymmetric/rsa.pem", key).length, 0);
  assert.equal(scanFile("integration/resources/tls/local.key", key).length, 0);
  assert.equal(scanFile("tap/fixtures.ts", key).length, 0);
  assert.equal(scanFile("deploy/server.key", key).length, 1); // a real key file still counts
  assert.equal(scanFile("ssh/keys.go", 'const privateKeyAuthMagic = "openssh-key-v1\\x00"').length, 0);
  assert.equal(scanFile("_oid.py", 'AttributeOID.CHALLENGE_PASSWORD: "challengePassword",').length, 0);
});

test("score: the grade sentence names what pulled it down, never points", () => {
  const src = Array(16).fill("h = hashlib.md5(password)").join("\n") + "\nc = DES.new(k)\nx = X25519PrivateKey.generate()";
  const s = readinessScore(scan("a.py", src));
  const line = gradeSentence(s);
  assert.match(line, /Pulled down most by MD5 hash in 16 places and DES cipher in 1 place, plus 1 smaller problem\./);
  assert.ok(!/points?\b/i.test(line));
  const leaked = readinessScore(scan("app/config.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLQ"'));
  assert.match(gradeSentence(leaked), /Pulled down most by a leaked .+ in 1 place\./);
  // An A says nothing pulled it down.
  assert.doesNotMatch(gradeSentence(readinessScore(scan("a.js", 'const k = generateKeyPairSync("ec", { namedCurve: "P-384" });'))), /Pulled down/);
});
