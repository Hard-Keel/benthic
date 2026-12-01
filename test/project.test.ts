// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The project pass: constants imported from other files, and values passed into functions.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan.ts";
import { functionDefs, splitArgs } from "../src/project.ts";

type F = { path: string; content: string };
const brief = (files: F[]) =>
  scanFiles(files)
    .findings.filter((f) => f.kind === "crypto")
    .map((f) => [`${f.file}:${f.line}`, f.algorithm, f.keySize ?? null, (f.via ?? []).map((v) => `${v.file}:${v.line}`).join(" ")]);

test("Python: a constant imported from another module, by name and by module", () => {
  const files = [
    { path: "app/settings.py", content: "KEY_BITS = 1024\n" },
    { path: "app/__init__.py", content: "" },
    {
      path: "app/keys.py",
      content: "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom .settings import KEY_BITS as BITS\nfrom app import settings\n\ndef a():\n    return rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n\ndef b():\n    return rsa.generate_private_key(public_exponent=65537, key_size=settings.KEY_BITS)\n",
    },
  ];
  assert.deepEqual(brief(files), [
    ["app/keys.py:6", "RSA", 1024, "app/settings.py:1"],
    ["app/keys.py:9", "RSA", 1024, "app/settings.py:1"],
  ]);
});

test("Python: the worst value any caller passes, through a function that passes it on", () => {
  const files = [
    { path: "app/keys.py", content: "from cryptography.hazmat.primitives.asymmetric import rsa\n\ndef make_key(bits):\n    return rsa.generate_private_key(public_exponent=65537, key_size=bits)\n\ndef wrapper(n):\n    return make_key(n)\n" },
    { path: "app/main.py", content: "from app.keys import make_key, wrapper\nmake_key(4096)\nwrapper(n=1024)\n" },
  ];
  assert.deepEqual(brief(files), [["app/keys.py:4", "RSA", 1024, "app/main.py:3 app/keys.py:7"]]);
});

test("a default value counts when a call leaves it out, and not when every call passes one", () => {
  const body = "import hashlib\n\ndef password_digest(password, algo='md5'):\n    return hashlib.new(algo, password)\n";
  assert.deepEqual(brief([{ path: "app/d.py", content: body }, { path: "app/u.py", content: "from app.d import password_digest\npassword_digest(pw)\n" }]).map((r) => r[1]), ["MD5"]);
  assert.deepEqual(brief([{ path: "app/d.py", content: body }, { path: "app/u.py", content: "from app.d import password_digest\npassword_digest(pw, 'sha256')\n" }]), []);
});

test("calls from tests and examples don't count", () => {
  const files = [
    { path: "app/d.py", content: "import hashlib\n\ndef password_digest(password, algo):\n    return hashlib.new(algo, password)\n" },
    { path: "tests/test_d.py", content: "from app.d import password_digest\npassword_digest('x', 'md5')\n" },
    { path: "examples/demo.py", content: "from app.d import password_digest\npassword_digest('x', 'sha1')\n" },
  ];
  assert.deepEqual(brief(files), []);
});

test("a function name that isn't unique, or isn't imported, is not followed", () => {
  const def = "import hashlib\n\ndef digest(password, algo):\n    return hashlib.new(algo, password)\n";
  const files = [
    { path: "a/one.py", content: def },
    { path: "b/two.py", content: def },
    { path: "c/use.py", content: "digest(pw, 'md5')\n" },
  ];
  assert.deepEqual(brief(files), []);
});

test("Python: a call in a docstring, or on a class of the same name from another package, is not followed", () => {
  const files = [
    { path: "pkg/keys.py", content: "from cryptography.hazmat.primitives.asymmetric import rsa\n\nclass RSAKey:\n    @classmethod\n    def generate_key(cls, key_size=2048):\n        return rsa.generate_private_key(public_exponent=65537, key_size=key_size)\n" },
    { path: "pkg/docs.py", content: 'def sign(meta):\n    """Sign it::\n\n        key = RSAKey.generate_key(1024)\n    """\n    return meta\n' },
    { path: "pkg/other.py", content: "from joserfc.jwk import RSAKey\nRSAKey.generate_key(1024)\n" },
  ];
  assert.deepEqual(brief(files), [["pkg/keys.py:6", "RSA", 2048, "pkg/keys.py:5"]]);
  // Imported by name, it is followed.
  files.push({ path: "pkg/use.py", content: "from pkg.keys import RSAKey\nRSAKey.generate_key(key_size=1024)\n" });
  assert.deepEqual(brief(files), [["pkg/keys.py:6", "RSA", 1024, "pkg/use.py:2"]]);
});

test("JavaScript and TypeScript: named, namespace and require imports, and a function's callers", () => {
  const files = [
    { path: "src/config.ts", content: "export const BITS = 1024;\nexport const OLD = 'des-ede3-cbc';\n" },
    {
      path: "src/keys.ts",
      content: "import { generateKeyPairSync, createCipheriv } from 'crypto';\nimport { BITS } from './config';\nimport * as cfg from './config.js';\nexport function makeKey(size: number) {\n  return generateKeyPairSync('rsa', { modulusLength: size });\n}\nconst a = generateKeyPairSync('rsa', { modulusLength: BITS });\nconst c = createCipheriv(cfg.OLD, key, iv);\n",
    },
    { path: "src/use.ts", content: "import { makeKey } from './keys';\nmakeKey(1024);\n" },
    { path: "lib/legacy.js", content: "const { OLD: alg } = require('../src/config');\nconst crypto = require('crypto');\ncrypto.createCipheriv(alg, k, iv);\n" },
  ];
  assert.deepEqual(brief(files).sort(), [
    ["lib/legacy.js:3", "3DES", null, "src/config.ts:2"],
    ["src/keys.ts:5", "RSA", 1024, "src/use.ts:2"],
    ["src/keys.ts:7", "RSA", 1024, "src/config.ts:1"],
    ["src/keys.ts:8", "3DES", null, "src/config.ts:2"],
  ]);
});

test("Go: constants from the same package, and package.Const and package.Func through go.mod", () => {
  const files = [
    { path: "go.mod", content: "module example.com/app\n\ngo 1.22\n" },
    { path: "internal/keys/consts.go", content: "package keys\n\nconst Bits = 1024\n" },
    { path: "internal/keys/keys.go", content: "package keys\n\nimport \"crypto/rsa\"\n\nfunc Make(bits int) (*rsa.PrivateKey, error) {\n\treturn rsa.GenerateKey(rand.Reader, bits)\n}\n\nfunc Direct() {\n\trsa.GenerateKey(rand.Reader, Bits)\n}\n" },
    { path: "cmd/main.go", content: "package main\n\nimport (\n\tk \"example.com/app/internal/keys\"\n)\n\nfunc main() {\n\tk.Make(2048)\n\tk.Make(1024)\n\trsa.GenerateKey(rand.Reader, k.Bits)\n}\n" },
  ];
  assert.deepEqual(brief(files).sort(), [
    ["cmd/main.go:10", "RSA", 1024, "internal/keys/consts.go:3"],
    ["internal/keys/keys.go:10", "RSA", 1024, "internal/keys/consts.go:3"],
    ["internal/keys/keys.go:6", "RSA", 1024, "cmd/main.go:9"],
  ]);
});

test("Java: Class.CONST, a static import, and Class.method with a literal", () => {
  const files = [
    { path: "src/main/java/com/x/Crypto.java", content: 'package com.x;\npublic class Crypto {\n    public static final String T = "DES/ECB/PKCS5Padding";\n    private static final String P = "RC4";\n    public static Cipher make(String transform) throws Exception {\n        return Cipher.getInstance(transform);\n    }\n}\n' },
    {
      path: "src/main/java/com/x/Store.java",
      content: 'package com.x;\nimport static com.x.Crypto.T;\npublic class Store {\n    void a() throws Exception {\n        Cipher c = Cipher.getInstance(Crypto.T);\n        Cipher d = Cipher.getInstance(T);\n        Cipher e = Cipher.getInstance(Crypto.P);\n        Crypto.make("RSA/ECB/PKCS1Padding");\n    }\n}\n',
    },
  ];
  assert.deepEqual(brief(files).sort(), [
    ["src/main/java/com/x/Crypto.java:6", "RSA encryption", null, "src/main/java/com/x/Store.java:8"],
    ["src/main/java/com/x/Store.java:5", "DES", null, "src/main/java/com/x/Crypto.java:3"],
    ["src/main/java/com/x/Store.java:6", "DES", null, "src/main/java/com/x/Crypto.java:3"],
  ]);
});

test("Kotlin and C#: named arguments and defaults", () => {
  const kt = [
    { path: "src/Keys.kt", content: 'fun keyPair(bits: Int = 2048, alg: String = "RSA"): KeyPair {\n    val g = KeyPairGenerator.getInstance(alg)\n    g.initialize(bits)\n    return g.generateKeyPair()\n}\n' },
    { path: "src/Use.kt", content: "fun main() {\n    keyPair(bits = 1024)\n}\n" },
  ];
  const kfound = brief(kt);
  assert.ok(kfound.some((r) => r[0] === "src/Keys.kt:2" && r[1] === "RSA"), JSON.stringify(kfound));
  const cs = [
    { path: "src/Keys.cs", content: "public static class Keys {\n    public static RSA Make(int bits) {\n        return RSA.Create(bits);\n    }\n}\n" },
    { path: "src/Use.cs", content: "class U { void M() { var k = Keys.Make(bits: 1024); } }\n" },
  ];
  const cfound = brief(cs);
  assert.ok(cfound.some((r) => r[0] === "src/Keys.cs:3" && r[1] === "RSA" && r[2] === 1024), JSON.stringify(cfound));
});

test("the value written where it is set counts once: the use is not reported again", () => {
  const files = [
    { path: "src/config.ts", content: 'export const ALG = "RS256";\n' },
    { path: "src/sign.ts", content: "import { ALG } from './config';\nconst t = jwt.sign(payload, key, { algorithm: ALG });\n" },
  ];
  const found = brief(files);
  assert.equal(found.filter((r) => r[1] === "RSA signature").length, 1, JSON.stringify(found));
});

test("function definitions and their bodies, per language", () => {
  const prep = (path: string, content: string) => ({ path, code: content.split("\n"), consts: new Map(), sideline: false });
  const py = functionDefs(prep("a.py", "class K:\n    def make(self, bits, *, alg='RSA'):\n        x = 1\n        return bits\n\ndef free(a, b=2):\n    return a\n"));
  assert.deepEqual(py.map((d) => [d.name, d.owner ?? null, d.self, d.params.map((p) => p.name + (p.default ? `=${p.default}` : "")), d.start, d.end]), [
    ["make", "K", true, ["bits", "alg='RSA'"], 2, 3],
    ["free", null, false, ["a", "b=2"], 6, 6],
  ]);
  const go = functionDefs(prep("a.go", "func (s *S) Sign(a, b int, opts ...Opt) error {\n\treturn nil\n}\n"));
  assert.deepEqual(go.map((d) => [d.name, d.params.map((p) => p.name)]), [["Sign", ["a", "b"]]]);
  const java = functionDefs(prep("A.java", "public class A {\n  public static Cipher make(final String transform, int n) throws Exception {\n    return null;\n  }\n  abstract void x(int a);\n}\n"));
  assert.deepEqual(java.map((d) => [d.name, d.owner, d.params.map((p) => p.name)]), [["make", "A", ["transform", "n"]]]);
  assert.deepEqual(splitArgs("a, f(b, c), 'x,y', [1, 2]"), ["a", "f(b, c)", "'x,y'", "[1, 2]"]);
});
