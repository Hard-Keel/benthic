// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildCbom, impliedParameters } from "../src/cbom.ts";
import { scanFile } from "../src/scan.ts";

const rules = (path: string, text: string) => scanFile(path, text).map((f) => `${f.ruleId}@${f.line}`);

test("secrets: a private key in one string with escaped Windows line breaks is found", () => {
  const body = "MIICXAIBAAKBgQDNwqLEe9wgTXCbC7RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa";
  const header = ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ");
  const line = `const privateKey = '${header}\\r\\n${body}\\r\\n${body}\\r\\n-----END RSA PRIVATE KEY-----'`;
  assert.deepEqual(rules("lib/keys.ts", line), ["private-key@1"]);
  // A header with nothing behind it is still left alone.
  assert.deepEqual(rules("lib/keys.ts", `const marker = '${header}\\r\\n'`), []);
});

test("java: KeyFactory is a key of that type, SecretKeyFactory is not", () => {
  const src = [
    'KeyFactory kf = KeyFactory.getInstance("RSA");',
    'return KeyFactory.getInstance("EC").generatePublic(spec);',
    'return KeyFactory.getInstance("Ed25519").generatePublic(spec);',
    'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");',
  ].join("\n");
  const fs = scanFile("src/main/java/Keys.java", src).filter((f) => f.ruleId === "java-keyfactory");
  assert.deepEqual(fs.map((f) => `${f.algorithm}@${f.line}`), ["RSA@1", "ECDSA@2", "Ed25519@3"]);
});

test("java: a signature name returned or stored for later is found once, with its hash", () => {
  const src = [
    "switch (alg) {",
    '  case -7: return "SHA256withECDSA";',
    '  case -8: return "Ed25519";',
    '  case -257: return "SHA256withRSA";',
    "}",
    'Signature s = Signature.getInstance("SHA384withECDSA");',
  ].join("\n");
  const fs = scanFile("src/main/java/Algs.java", src);
  const got = fs.map((f) => `${f.ruleId}:${f.algorithm}:${f.hash ?? "-"}@${f.line}`);
  assert.deepEqual(got, [
    "java-signature-name:ECDSA:SHA-256@2",
    "java-eddsa-name:Ed25519:-@3",
    "java-signature-name:RSA signature:SHA-256@4",
    "java-signature:ECDSA:SHA-384@6",
  ]);
  // A sentence that names the algorithm is not a use.
  assert.deepEqual(scanFile("src/main/java/E.java", 'throw new IllegalArgumentException("Only Ed25519 is supported");'), []);
});

test("cbom: JOSE names fix the curve, algorithm names fix their parameters, nothing is guessed", () => {
  const es = scanFile("src/jwt.js", "jwt.sign(payload, key, { algorithm: 'ES384' })");
  assert.equal(es[0]?.curve, "P-384");
  assert.deepEqual(impliedParameters("Ed25519"), { curve: "Ed25519" });
  assert.deepEqual(impliedParameters("SHA-1"), { parameterSetIdentifier: "160" });
  assert.deepEqual(impliedParameters("ML-KEM-768"), { parameterSetIdentifier: "768" });
  assert.deepEqual(impliedParameters("HMAC-SHA256"), { parameterSetIdentifier: "256" });
  assert.deepEqual(impliedParameters("RSA signature"), {});
  assert.deepEqual(impliedParameters("ECDSA"), {});
  const cbom = buildCbom(scanFile("a.py", "hashlib.md5(password)"), { repo: "r", toolVersion: "0" }) as unknown as { components: { name: string; cryptoProperties: { algorithmProperties?: { parameterSetIdentifier?: string } } }[] };
  const md5 = cbom.components.find((c) => c.name === "MD5");
  assert.equal(md5?.cryptoProperties.algorithmProperties?.parameterSetIdentifier, "128");
});
