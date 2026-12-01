// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Text that names an algorithm without using it: translation strings, sentences and detection tables.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan.ts";
import { inDetectionTable, inProse, isTranslationFile } from "../src/prose.ts";

const found = (files: { path: string; content: string }[]) => {
  const r = scanFiles(files);
  return {
    findings: r.findings.filter((f) => f.kind === "crypto").map((f) => `${f.file}:${f.line} ${f.algorithm}`),
    inventory: r.inventory.map((i) => `${i.file}:${i.line} ${i.algorithm}`),
    pqc: r.pqc.map((p) => `${p.file}:${p.line} ${p.algorithm}`),
  };
};

const CATALOG = `{
  "security": {
    "title": "Protected with ML-KEM-768",
    "body": "Your files are encrypted with ML-KEM-768 and AES-256-GCM before they leave your device.",
    "legacy": "Older RSA-2048 keys will be retired next year.",
    "kex": "ECDH key exchange is breakable by quantum computers."
  }
}`;

test("translation catalogs name algorithms, they don't use them", () => {
  for (const path of ["locales/en.json", "src/lang/de-DE.json", "public/messages.fr.json", "app/src/main/res/strings.arb"]) {
    const r = found([{ path, content: CATALOG }]);
    assert.deepEqual(r, { findings: [], inventory: [], pqc: [] }, path);
  }
  assert.equal(isTranslationFile("config/app.json", ['{"kem": "X25519MLKEM768", "port": 443, "host": "example.com"}']), false);
});

test("a sentence in a string isn't use; a setting is", () => {
  const r = found([
    {
      path: "web/src/copy.ts",
      content: [
        'export const hero = "Every file is wrapped with ML-KEM-768 before upload, so it stays private.";',
        'export const note = "We moved off RSA and ECDSA signatures in 2026.";',
        'export const kem = "X25519MLKEM768";',
      ].join("\n"),
    },
  ]);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.inventory, ["web/src/copy.ts:3 X25519MLKEM768"]);
  assert.deepEqual(r.pqc, ["web/src/copy.ts:3 Hybrid ML-KEM key exchange"]);
  assert.equal(inProse('run("openssl genrsa -out key.pem 2048")', 14, 20), false);
  assert.equal(inProse("title: Keys are protected with ML-KEM-768 today", 31, 41, "site.yml"), true);
});

test("a detection table rates what it looks for; it doesn't use it", () => {
  const r = found([
    {
      path: "scanner/rules.js",
      content: [
        "const DETECTORS = [",
        '  { id: "webcrypto-ecdh", name: "ECDH", severity: "high", pattern: "subtle.deriveKey" },',
        '  { id: "webcrypto-ecdsa", name: "ECDSA", severity: "high", pattern: "subtle.sign" },',
        "  {",
        '    id: "jose-ecdh",',
        '    alg: "ECDH-ES",',
        '    severity: "medium",',
        '    description: "JOSE key agreement",',
        "  },",
        '  { id: "pq", name: "ML-KEM-768", match: "mlkem768" },',
        "];",
      ].join("\n"),
    },
    {
      path: "scanner/rules.py",
      content: [
        "import re",
        "RULES = [",
        '    ("ECDH", re.compile(r"ec\\.ECDH\\(\\)"), "high"),',
        '    {"id": "py-rsa", "example": "rsa.generate_private_key(public_exponent=65537, key_size=2048)", "severity": "high"},',
        "]",
      ].join("\n"),
    },
    { path: "scanner/rules.go", content: 'package scanner\n\nvar rules = []rule{\n\t{ID: "go-ecdh", Example: "ecdh.P256()", Severity: "high"},\n}\n' },
    // Real use in the same project still counts.
    { path: "src/kex.js", content: 'const key = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);\nconst e = createECDH("prime256v1");\n' },
    { path: "src/kex.py", content: "from cryptography.hazmat.primitives.asymmetric import ec\nshared = key.exchange(ec.ECDH(), peer)\n" },
  ]);
  assert.deepEqual(r.findings.sort(), ["src/kex.js:1 ECDH", "src/kex.js:2 ECDH", "src/kex.py:2 ECDH"]);
  assert.deepEqual(r.inventory, []);
  assert.deepEqual(r.pqc, []);
  // A function body isn't a record, even with a severity somewhere in it.
  const fn = ["function exchange(peer) {", '  log({ severity: "info" });', '  return createECDH("prime256v1");', "}"];
  assert.equal(inDetectionTable(fn, 2), false);
});
