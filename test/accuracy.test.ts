// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The labeled corpus in bench/ and the misses and false positives it turned up.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { scanFile } from "../src/scan.ts";
import { measure } from "../bench/run.ts";

const brief = (path: string, content: string) => scanFile(path, content).map((f) => `${f.algorithm}@${f.line}`);

test("the labeled corpus stays at or above its baseline, and labels never change a result", () => {
  const r = measure();
  const base = JSON.parse(readFileSync(new URL("../bench/baseline.json", import.meta.url), "utf8")) as { precision: number; recall: number };
  assert.ok(r.labelsIgnored, "labels in comments changed what was reported");
  assert.ok((r.all.precision ?? 0) >= base.precision, `precision ${r.all.precision} below ${base.precision}: ${r.extra.join(", ")}`);
  assert.ok((r.all.recall ?? 0) >= base.recall, `recall ${r.all.recall} below ${base.recall}: ${r.missed.join(", ")}`);
});

test("imports name a module and are not uses, in Python, Java and Go", () => {
  assert.deepEqual(brief("svc/k.py", "from cryptography.hazmat.primitives.asymmetric.x25519 import (\n    X25519PrivateKey,\n)\nfrom Crypto.Cipher import PKCS1_OAEP\nk = X25519PrivateKey.generate()\n"), ["X25519@5"]);
  assert.deepEqual(brief("svc/K.java", "import java.security.KeyPairGenerator;\nimport static javax.crypto.Cipher.getInstance;\n"), []);
  assert.deepEqual(brief("svc/k.go", 'import (\n\t"crypto/rsa"\n)\n\nfunc alg() string {\n\treturn "EdDSA"\n}\n'), ["Ed25519@6"]);
});

test("a Python import alias is followed to the name it stands for", () => {
  assert.deepEqual(brief("svc/k.py", "from Crypto.PublicKey import RSA as PyRSA\nkey = PyRSA.generate(1024)\n"), ["RSA@2"]);
  assert.equal(scanFile("svc/k.py", "from Crypto.PublicKey import RSA as PyRSA\nkey = PyRSA.generate(1024)\n")[0].keySize, 1024);
});

test("one line that names two algorithms reports both", () => {
  assert.deepEqual(brief("svc/k.py", 'ALGORITHMS = {"default": "ES256", "legacy": "RS256"}\n'), ["ECDSA@1", "RSA signature@1"]);
});

test("Go: parsing keys, x509 signature choices, SSH host keys and key exchange, weak suites", () => {
  const go = [
    "k, err := x509.ParsePKCS1PrivateKey(b)",
    "pt, err := rsa.DecryptOAEP(h, nil, k, ct, nil)",
    "tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256",
    'cfg := ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}',
    'ok := ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}',
    "algs := []string{ssh.KeyAlgoED25519}",
    "suites := []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_AES_128_GCM_SHA256}",
    "c := tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}",
  ].join("\n");
  assert.deepEqual(brief("svc/x.go", go), ["RSA@1", "RSA encryption@2", "ECDSA@3", "SSH key exchange@4", "Ed25519@6", "Weak TLS ciphers@7", "TLS key exchange@8"]);
});

test("Java and Kotlin: an old TLS version asked for by name", () => {
  assert.deepEqual(brief("svc/T.kt", 'val ctx = SSLContext.getInstance("TLSv1.1")\nval ok = SSLContext.getInstance("TLSv1.3")\n'), ["TLS 1.0/1.1@1"]);
});

test("JavaScript: node-rsa keys and a SHA-1 password digest through Web Crypto", () => {
  assert.deepEqual(brief("svc/a.ts", "const key = new NodeRSA({ b: 1024 });\nconst h = await crypto.subtle.digest('SHA-1', password);\n"), ["RSA@1", "SHA-1@2"]);
});

test("Python: pyOpenSSL key generation", () => {
  assert.deepEqual(brief("svc/k.py", "k = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 2048)\n"), ["RSA@2"]);
});

test("certificate checks turned off in code are reported, unless a nosec marker says it was meant", () => {
  const cases: [string, string][] = [
    ["svc/c.go", "cfg := &tls.Config{InsecureSkipVerify: true}"],
    ["svc/c.ts", "https.request({ host, rejectUnauthorized: false })"],
    ["svc/c.py", "r = requests.get(url, verify=False)"],
    ["svc/c.py", "ctx = ssl._create_unverified_context()"],
    ["svc/C.java", "HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE).build();"],
  ];
  for (const [path, line] of cases) assert.deepEqual(brief(path, line + "\n"), ["TLS verification off@1"], line);
  assert.deepEqual(brief("svc/c.go", "cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // reads the certificate only\n"), []);
  assert.deepEqual(brief("svc/c.py", 'r = requests.get(url, verify=True)\nprint("verify=False is not allowed")\n'), []);
});

test("a YAML comment after a value doesn't hide the setting", () => {
  const y = "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  secretName: x\n  privateKey:\n    algorithm: ECDSA  # rotated yearly\n";
  assert.deepEqual(brief("deploy/cert.yaml", y), ["ECDSA@6"]);
});

test("integration test suites folders are test code", () => {
  assert.deepEqual(brief("internal/suites/OIDC/configuration.yml", "hmac_secret: 'IVPWBkAdJHje3uz7LtFqPwR1'\n"), []);
});
