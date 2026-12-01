// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Code structure: constants filled in where they are used, calls read across lines, and regular
// expression literals that only name an algorithm.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFile } from "../src/scan.ts";
import { fileConstants, statementAt, substitute } from "../src/structure.ts";
import { blankRegexLiterals } from "../src/comments.ts";

const brief = (path: string, content: string) => scanFile(path, content).map((f) => [f.line, f.algorithm, f.keySize ?? null, f.risk]);

test("a key size held in a constant is read where it is used", () => {
  const py = "from cryptography.hazmat.primitives.asymmetric import rsa\nKEY_BITS = 1024\n\ndef make():\n    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n";
  assert.deepEqual(brief("app/keys.py", py), [[5, "RSA", 1024, "weak-now"]]);
  const go = "const bits = 1024\nfunc f() { k, _ := rsa.GenerateKey(rand.Reader, bits) }\n";
  assert.deepEqual(brief("main.go", go), [[2, "RSA", 1024, "weak-now"]]);
  const java = "class B { void f() {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  g.initialize(SIZE);\n}}\nstatic final int SIZE = 1024;\n";
  assert.deepEqual(brief("src/B.java", java), [[2, "RSA", null, "quantum-vulnerable"], [3, "RSA", 1024, "weak-now"]]);
});

test("an algorithm named in a constant is found where it is used, once", () => {
  const java = 'class A {\n  private static final String TRANSFORM = "RSA/ECB/PKCS1Padding";\n  void f() throws Exception {\n    Cipher c = Cipher.getInstance(TRANSFORM);\n  }\n}\n';
  assert.deepEqual(brief("src/A.java", java), [[4, "RSA encryption", null, "quantum-vulnerable"]]);
  // The same algorithm written out at the use counts once.
  const both = 'class A {\n  static final String T = "RSA/ECB/PKCS1Padding";\n  void f() { Cipher.getInstance("RSA/ECB/PKCS1Padding"); Cipher.getInstance(T); }\n}\n';
  assert.equal(scanFile("src/A.java", both).length, 1);
});

test("a name given two values is left alone", () => {
  const consts = fileConstants("a.py", ["BITS = 1024", "if fast:", "    BITS = 4096"]);
  assert.equal(consts.has("BITS"), false);
  const once = fileConstants("a.py", ["BITS = 1024", "x = BITS"]);
  assert.equal(once.get("BITS")?.value, "1024");
});

test("only plain uses are filled in", () => {
  const consts = fileConstants("a.ts", ['const ALG = "RSA-OAEP";']);
  assert.equal(substitute('encrypt({ name: ALG }, key, data)', consts)?.text, 'encrypt({ name: "RSA-OAEP" }, key, data)');
  assert.equal(substitute("cfg.ALG = other", consts), null); // a property
  assert.equal(substitute("ALG(x)", consts), null); // a call
  assert.equal(substitute('log("ALG")', consts), null); // inside a string
});

test("PHP variables keep their dollar sign", () => {
  const consts = fileConstants("a.php", ["$bits = 1024;"]);
  assert.equal(substitute("openssl_pkey_new(['private_key_bits' => $bits]);", consts)?.text, "openssl_pkey_new(['private_key_bits' => 1024]);");
});

test("a call over several lines is read as one", () => {
  const py = "key = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=1024,\n)\n";
  assert.deepEqual(brief("app/keys.py", py), [[1, "RSA", 1024, "weak-now"]]);
  const ts = 'const BITS = 1024;\ngenerateKeyPairSync("rsa", {\n  modulusLength: BITS,\n});\n';
  assert.deepEqual(brief("src/k.ts", ts), [[2, "RSA", 1024, "weak-now"]]);
  const java = 'class B { void f() {\n    Cipher c = Cipher.getInstance(\n        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n}}\n';
  assert.deepEqual(brief("src/B.java", java), [[2, "RSA encryption", null, "quantum-vulnerable"]]);
});

test("a block body is not joined to the line that opens it", () => {
  assert.equal(statementAt(["if (ok) {", '  x = "RSA"', "}"], 0), null);
  assert.equal(statementAt(["class A {", "}"], 0), null);
  assert.notEqual(statementAt(["const o = {", "  a: 1,", "};"], 0), null);
  assert.notEqual(statementAt(["f(a, {", "  b: 1,", "});"], 0), null);
});

test("a regular expression that names an algorithm is not a use of it", () => {
  const src = 'const R = /RSA_generate_key\\s*\\(/;';
  const blanked = blankRegexLiterals(src, "a.ts");
  assert.equal(blanked.length, src.length);
  assert.match(blanked, /^const R = \/ +\/;$/);
  assert.equal(blankRegexLiterals("x = a / b / c", "a.ts"), "x = a / b / c"); // division
  assert.doesNotMatch(blankRegexLiterals('if (/[/]RSA/.test(s)) f()', "a.js"), /RSA/);
  assert.equal(blankRegexLiterals("x = /RSA/", "a.py"), "x = /RSA/"); // only JavaScript and TypeScript
  const rules = 'export const R = [{ id: "x", pattern: /\\bRSA_generate_key\\s*\\(|generateKeyPair\\(\'rsa\'/, algorithm: "RSA" }];\n';
  assert.deepEqual(brief("src/rules.ts", rules), []);
});

test("found while measuring accuracy on public code", () => {
  // An ORM's Account.create(...) in JavaScript isn't an Ethereum account.
  assert.deepEqual(brief("src/adapter.ts", "await Account.create(account)\n"), []);
  assert.deepEqual(brief("wallet.py", "acct = Account.create()\n").map((f) => f[1]), ["ECDSA"]);
  assert.deepEqual(brief("models.py", "Account.create(name=name, owner=user)\n"), []);
  // A token's contract address is public.
  assert.deepEqual(scanFile("src/faucet.ts", "const BeeTokenAddress = '0x36435796ca9be2bf150ce0dece2e0a7f7a7b5b08'\n").filter((f) => f.kind === "secret"), []);
});
