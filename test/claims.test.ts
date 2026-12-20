// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// What the product page says Benthic finds: one test for each promise a spot check of 1.3.0 found missing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildCbom } from "../src/cbom.ts";
import { checkPolicy, parsePolicy } from "../src/policy.ts";
import { scanFile, scanFiles } from "../src/scan.ts";
import { findSecrets, passwordName } from "../src/secrets.ts";

const brief = (path: string, content: string) => scanFile(path, content).map((f) => `${f.algorithm}@${f.line}`);
const secrets = (path: string, content: string) => scanFile(path, content).filter((f) => f.kind === "secret").map((f) => f.line);
const scan = (path: string, content: string) => scanFiles([{ path, content }]);

// ---------- MD5 and SHA-1: nothing is dropped without a trace ----------

test("weak hashes: a call with nothing nearby that says what it protects is listed as worth a look, not as a problem", () => {
  const r = scan("lib/names.js", 'const crypto = require("crypto");\nconst id = crypto.createHash("md5").update(data).digest("hex");\n');
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.inventory.map((i) => `${i.algorithm}@${i.line}:${i.risk ?? "ok"}`), ["Unclassified MD5@2:check"]);
  assert.match(r.inventory[0].caution ?? "", /Nothing near this call says what the hash protects/);
});

test("weak hashes: a checksum is listed in the inventory as a checksum, with no caution", () => {
  const r = scan("lib/etag.py", "import hashlib\n\ndef etag(body):\n    return hashlib.sha1(body).hexdigest()\n\ndef cache_key(url):\n    return hashlib.md5(url, usedforsecurity=False).hexdigest()\n");
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.inventory.map((i) => `${i.algorithm}@${i.line}`), ["SHA-1 checksum@4", "MD5 checksum@7"]);
  assert.ok(r.inventory.every((i) => !i.caution && !i.risk && i.note));
});

test("weak hashes: one that protects something is still a finding, and is not listed twice", () => {
  const r = scan("lib/auth.js", 'function hashPassword(password) {\n  return crypto.createHash("md5").update(password).digest("hex");\n}\n');
  assert.deepEqual(r.findings.map((f) => `${f.algorithm}@${f.line}`), ["MD5@2"]);
  assert.deepEqual(r.inventory, []);
});

test("weak hashes: a call spread over several lines is listed once, on the line that names it", () => {
  const py = "import hashlib\n\ndef variant(data):\n    return build(\n        prefix,\n        hashlib.md5(data).hexdigest(),\n    )\n";
  assert.deepEqual(scan("lib/variant.py", py).inventory.map((i) => `${i.algorithm}@${i.line}`), ["Unclassified MD5@6"]);
});

test("weak hashes: test code and examples stay out of the inventory, as they stay out of the findings", () => {
  assert.deepEqual(scan("tests/test_names.py", "import hashlib\nx = hashlib.md5(data).hexdigest()\n").inventory, []);
  assert.deepEqual(scan("examples/names.py", "import hashlib\nx = hashlib.md5(data).hexdigest()\n").inventory, []);
});

test("weak hashes: the CBOM carries both kinds, and a policy that denies MD5 catches a checksum too", () => {
  const r = scanFiles([
    { path: "lib/names.js", content: 'const a = crypto.createHash("md5").update(data).digest("hex");\n' },
    { path: "lib/http.js", content: 'const etag = crypto.createHash("md5").update(body).digest("hex");\n' },
  ]);
  const cbom = buildCbom(r.findings, { repo: "r", toolVersion: "0" }, r.inventory) as unknown as { components: { name: string; properties: { name: string; value: string }[]; cryptoProperties: { algorithmProperties?: { parameterSetIdentifier?: string } } }[] };
  const prop = (name: string, p: string) => cbom.components.find((c) => c.name === name)?.properties.find((x) => x.name === p)?.value;
  assert.equal(prop("Unclassified MD5", "hardkeel:risk"), "check");
  assert.equal(prop("MD5 checksum", "hardkeel:risk"), "ok");
  assert.equal(cbom.components.find((c) => c.name === "MD5 checksum")?.cryptoProperties.algorithmProperties?.parameterSetIdentifier, "128");
  const denied = checkPolicy(parsePolicy("deny: [MD5]\n"), r.findings, r.inventory);
  assert.equal(denied.violations.length, 2);
});

test("Python: a hash function imported by name is followed", () => {
  const py = "from hashlib import md5, sha256\n\ndef password_digest(password):\n    return md5(password).hexdigest()\n\ndef receipt(body):\n    return sha256(body).hexdigest()\n";
  assert.deepEqual(brief("svc/digest.py", py), ["MD5@4"]);
});

test("Python: a hash object made to read its size, and a key fingerprint, are not problems", () => {
  const py = "from hashlib import md5, sha1\n\ndef hash_host(hostname, salt=None):\n    if salt is None:\n        salt = os.urandom(sha1().digest_size)\n    return salt\n\ndef get_fingerprint(key):\n    return md5(key.asbytes()).digest()\n";
  const r = scan("svc/hostkeys.py", py);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.inventory.map((i) => `${i.algorithm}@${i.line}`), ["MD5 checksum@9"]);
});

// ---------- Old TLS versions set in code ----------

test("Python: the ssl module and pyOpenSSL pinned to an old protocol", () => {
  const py = [
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)",
    "ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv3)",
    "ctx.minimum_version = ssl.TLSVersion.TLSv1",
    "ctx.maximum_version = ssl.TLSVersion.TLSv1_1",
    "s = ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLSv1)",
    "c = SSL.Context(SSL.TLSv1_METHOD)",
  ];
  py.forEach((line) => assert.deepEqual(brief("svc/tls.py", line + "\n"), ["TLS 1.0/1.1@1"], line));
  const fine = [
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)",
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
    "ctx.minimum_version = ssl.TLSVersion.TLSv1_2",
    "ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1",
    "if ctx.protocol == ssl.PROTOCOL_TLSv1:",
    "if proto in (ssl.PROTOCOL_TLSv1, ssl.PROTOCOL_TLSv1_1):",
    'if hasattr(ssl, "PROTOCOL_TLSv1"):',
    'warnings.warn("ssl.PROTOCOL_TLSv1 is deprecated")',
    "c = SSL.Context(SSL.SSLv23_METHOD)",
    "c = SSL.Context(SSL.TLSv1_2_METHOD)",
  ];
  fine.forEach((line) => assert.deepEqual(brief("svc/tls.py", line + "\n"), [], line));
});

test("Python: weak suites in set_ciphers, and hostname checks turned off", () => {
  assert.deepEqual(brief("svc/tls.py", 'ctx.set_ciphers("RC4-SHA:DES-CBC3-SHA")\nctx.set_ciphers("ECDHE+AESGCM:!aNULL:!MD5")\nctx.check_hostname = False\nctx.check_hostname = True\n'), ["Weak TLS ciphers@1", "TLS verification off@3"]);
});

test("JavaScript: Node's TLS options pinned to an old protocol, and weak suites", () => {
  const js = [
    'tls.createServer({ minVersion: "TLSv1", key, cert });',
    "tls.createServer({ minVersion: 'TLSv1.1' });",
    'tls.connect({ maxVersion: "TLSv1.1" });',
    'https.request({ secureProtocol: "TLSv1_method" });',
    'https.request({ secureProtocol: "SSLv3_method" });',
    'tls.DEFAULT_MIN_VERSION = "TLSv1";',
  ];
  js.forEach((line) => assert.deepEqual(brief("svc/tls.ts", line + "\n"), ["TLS 1.0/1.1@1"], line));
  assert.deepEqual(brief("svc/tls.ts", 'tls.createServer({ ciphers: "RC4-SHA:AES128-SHA" });\n'), ["Weak TLS ciphers@1"]);
  const fine = ['tls.createServer({ minVersion: "TLSv1.2", maxVersion: "TLSv1.3" });', 'https.request({ secureProtocol: "TLSv1_2_method" });', 'tls.createServer({ ciphers: "ECDHE+AESGCM:!aNULL" });', 'if (socket.getProtocol() === "TLSv1") reject();'];
  fine.forEach((line) => assert.deepEqual(brief("svc/tls.ts", line + "\n"), [], line));
});

test("Go: a connection capped at an old version, SSL 3.0, and assignment as well as a struct field", () => {
  const go = ["cfg := &tls.Config{MaxVersion: tls.VersionTLS11}", "cfg.MinVersion = tls.VersionSSL30", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}"];
  go.forEach((line) => assert.deepEqual(brief("svc/tls.go", line + "\n"), ["TLS 1.0/1.1@1"], line));
  assert.deepEqual(brief("svc/tls.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}\n"), []);
});

test("Java: old protocols switched on for the whole JVM", () => {
  assert.deepEqual(brief("svc/T.java", 'System.setProperty("https.protocols", "TLSv1,TLSv1.1,TLSv1.2");\nSystem.setProperty("jdk.tls.client.protocols", "TLSv1.2,TLSv1.3");\n'), ["TLS 1.0/1.1@1"]);
});

test("settings: Spring's enabled-protocols, HAProxy forced to an old version, and checks switched off by an environment setting", () => {
  assert.deepEqual(brief("app/application.properties", "server.ssl.enabled-protocols=TLSv1,TLSv1.1,TLSv1.2\nmanagement.server.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n"), ["TLS 1.0/1.1@1"]);
  assert.deepEqual(brief("app/application.yml", "server:\n  ssl:\n    enabled-protocols: TLSv1.1,TLSv1.2\n"), ["TLS 1.0/1.1@3"]);
  assert.deepEqual(brief("lb/haproxy.cfg", "frontend a\n  bind :443 ssl crt /etc/ssl/a.pem force-tlsv10\nbackend b\n  server b1 10.0.0.1:443 ssl verify none\n  server b2 10.0.0.2:443 ssl verify required ca-file /etc/ssl/ca.pem\n"), ["TLS 1.0/1.1@2", "TLS verification off@4"]);
  assert.deepEqual(brief("deploy/Dockerfile", "FROM node:22\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\nENV NODE_ENV=production\n"), ["TLS verification off@2"]);
  assert.deepEqual(brief("deploy/.env", "NODE_TLS_REJECT_UNAUTHORIZED=0\nNODE_TLS_REJECT_UNAUTHORIZED=1\n"), ["TLS verification off@1"]);
});

// ---------- Weak hashes and ciphers through common libraries ----------

test("JavaScript: crypto-js, the md5 package, and decryption as well as encryption", () => {
  const js = [
    "function hashPassword(password) {",
    "  const a = CryptoJS.MD5(password).toString();",
    "  const b = CryptoJS.SHA1(password).toString();",
    "  const c = md5(password);",
    "  const d = CryptoJS.SHA256(password).toString();",
    "}",
    "const e = CryptoJS.TripleDES.encrypt(msg, key);",
    "const f = CryptoJS.DES.decrypt(msg, key);",
    "const g = CryptoJS.RC4.encrypt(msg, key);",
    "const h = CryptoJS.AES.encrypt(msg, key, { mode: CryptoJS.mode.ECB });",
    'const i = crypto.createDecipheriv("des-ede3", key, null);',
    "const j = CryptoJS.AES.encrypt(msg, key, { mode: CryptoJS.mode.CBC });",
  ].join("\n");
  assert.deepEqual(brief("svc/legacy.js", js), ["MD5@2", "SHA-1@3", "MD5@4", "3DES@7", "DES@8", "RC4@9", "ECB mode@10", "3DES@11"]);
  // Defining a function called md5 is not calling one.
  assert.deepEqual(brief("svc/md5.js", "// password helper\nexport function md5(input) {\n  return impl(input);\n}\n"), []);
});

test("Python: PyCryptodome hash objects and an HMAC keyed with MD5", () => {
  const py = ["def password_digest(password, key):", "    a = MD5.new(password)", "    b = SHA1.new(password)", "    c = SHA.new(password)", "    d = hmac.new(key, password, hashlib.md5)", '    e = hmac.new(key, password, digestmod="md5")', "    f = SHA256.new(password)", "    g = hmac.new(key, password, hashlib.sha256)"].join("\n");
  assert.deepEqual(brief("svc/legacy.py", py), ["MD5@2", "SHA-1@3", "SHA-1@4", "MD5@5", "MD5@6"]);
});

test("Go: DSA parameters and an HMAC keyed with MD5", () => {
  assert.deepEqual(brief("svc/legacy.go", "err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160)\nmac := hmac.New(md5.New, key)\nok := hmac.New(sha256.New, key)\n"), ["DSA@1", "MD5@2"]);
});

test("Java: Commons Codec, Guava, HmacMD5, and DES or RC4 keys made through a factory", () => {
  const java = [
    "String passwordDigest(String password) {",
    "  String a = DigestUtils.md5Hex(password);",
    "  String b = DigestUtils.sha1Hex(password);",
    "  String c = Hashing.md5().hashString(password, UTF_8).toString();",
    "  String d = DigestUtils.sha256Hex(password);",
    "  String e = DigestUtils.sha512Hex(password);",
    "}",
    'Mac m = Mac.getInstance("HmacMD5");',
    'SecretKeyFactory f = SecretKeyFactory.getInstance("DESede");',
    'KeyGenerator g = KeyGenerator.getInstance("DES");',
    'KeyGenerator h = KeyGenerator.getInstance("RC4");',
    'Mac n = Mac.getInstance("HmacSHA256");',
    'SecretKeyFactory p = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");',
    'KeyGenerator q = KeyGenerator.getInstance("AES");',
  ].join("\n");
  assert.deepEqual(brief("svc/Legacy.java", java), ["MD5@2", "SHA-1@3", "MD5@4", "MD5@8", "3DES@9", "DES@10", "RC4@11"]);
});

// ---------- Passwords ----------

test("passwords: a .env file's short passwords are found, stand-ins and settings about passwords are not", () => {
  const env = [
    "DB_PASSWORD=hunter2",
    "SMTP_PASS=Winter2024!",
    'REDIS_PWD="r3dis&Cache"',
    "export PGPASSWORD=Kq7vT2pLx",
    "DB_HOST=db.internal",
    "ADMIN_PASSWORD=changeme",
    "REPORTS_PASSWORD=password123",
    "MYSQL_ROOT_PASSWORD=rootpw1",
    "CACHE_PASSWORD=admin123",
    "QUEUE_PASSWORD=Passw0rd!",
    "DEMO_PASSWORD=quaysend9",
    "BACKUP_PASSWORD=${BACKUP_PASSWORD}",
    "VAULT_PASSWORD_FILE=/run/secrets/vault",
    "PASSWORD_MIN_LENGTH=12chars",
    "PASSWORD_HINT=Winter2024!",
    "BYPASS=Winter2024!",
    "DB_PASSWORD=postgres",
    "DB_PASSWORD=",
  ].join("\n");
  assert.deepEqual(secrets("deploy/.env", env), [1, 2, 3, 4]);
  assert.deepEqual(secrets("deploy/.env.production", "DB_PASSWORD=hunter2\n"), [1]);
  // Files written for a developer's own machine, a test run or as a template hold throwaway values.
  for (const path of ["deploy/.env.test", "deploy/.env.development", "deploy/.env.local", "deploy/.env.example"]) assert.deepEqual(secrets(path, "DB_PASSWORD=hunter2\n"), [], path);
  // Nothing of the value shows.
  assert.ok(!JSON.stringify(scanFile("deploy/.env", env)).includes("hunter2"));
});

test("passwords: which names hold one", () => {
  for (const n of ["DB_PASSWORD", "smtpPass", "PGPASSWORD", "redis.pwd", "spring.datasource.password", "DB_PASSWORD2", "KEYSTORE_PASS", "dbpass", "ROOT_PW"]) assert.ok(passwordName(n), n);
  for (const n of ["PASSWORD_MIN_LENGTH", "passwordHint", "PASSWORD_FILE", "bypass", "compass", "password_confirmation_label", "passport"]) assert.ok(!passwordName(n), n);
});

test("passwords: short ones in settings files and code", () => {
  assert.deepEqual(secrets("app/application.properties", "spring.datasource.username=billing\nspring.datasource.password=Qw3rtyUi0p\nserver.ssl.key-store-password=changeit\nspring.mail.password=${MAIL_PASSWORD}\napp.password.min-length=12\n"), [2]);
  assert.deepEqual(secrets("app/config.yaml", 'database:\n  user: billing\n  password: Qw3rtyUi0p\nsmtp:\n  password: "M4il!Relay"\ncache:\n  password: ${CACHE_PASSWORD}\ndemo:\n  password: postgres\n'), [3, 5]);
  assert.deepEqual(secrets("app/settings.py", 'EMAIL_HOST_PASSWORD = "M4il!Relay"\nDB = {"PASSWORD": "Vb7!nMq2Lx"}\nconn = connect(host="db", user="app", password="Hx4!pTz9Kw")\nPASSWORD_FIELD = "password1"\nlabel = "Password2:"\nif password == "Hx4!pTz9Kw":\n    pass\n'), [1, 2, 3]);
  assert.deepEqual(secrets("app/appsettings.json", '{\n  "Smtp": { "Password": "M4il!Relay" },\n  "PasswordPolicy": { "Hint": "Use12Characters" }\n}\n'), [2]);
});

test("passwords: a compose file's environment and a container's env entry", () => {
  const compose = "services:\n  db:\n    environment:\n      POSTGRES_USER: billing\n      POSTGRES_PASSWORD: Xk29fjq0Lm\n  demo:\n    environment:\n      POSTGRES_PASSWORD: postgres\n      MYSQL_PASSWORD: ${MYSQL_PASSWORD}\n      DB_PASSWORD_FILE: /run/secrets/db\n";
  assert.deepEqual(secrets("deploy/compose.yaml", compose), [5]);
  const k8s = 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: DB_USER\n              value: "billing"\n            - name: DB_PASSWORD\n              value: "Zr8!kLp2Wq"\n            - name: API_TOKEN\n              value: h4Y8nQ2zLp6sVw3eRt9u\n            - name: CACHE_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: cache\n                  key: password\n';
  assert.deepEqual(secrets("deploy/api.yaml", k8s), [12, 14]);
});

test("passwords: connection strings in the key=value form", () => {
  const cases: [string, string][] = [
    ["app/appsettings.json", '    "Billing": "Server=db.internal;Database=billing;User Id=billing;Password=Tq7!vLm2xR;"'],
    ["app/Db.java", 'String url = "jdbc:mysql://db.internal:3306/app?user=app&password=Qw3rtyUi0pAs";'],
    ["app/db.py", 'conn = psycopg2.connect("host=db.internal dbname=reports user=reports password=Hx4!pTz9Kw")'],
    ["app/db.cs", 'var cs = "Data Source=db.internal;Initial Catalog=billing;Uid=billing;Pwd=Tq7!vLm2xR;";'],
  ];
  for (const [path, line] of cases) assert.deepEqual(scanFile(path, line + "\n").map((f) => f.algorithm), ["Password in a connection string"], line);
  const fine = [
    '"Template": "Server={host};Database=billing;User Id={user};Password={password};"',
    '"Reports": "Server=db.internal;Database=reports;Integrated Security=true;"',
    'conn = psycopg2.connect("host=localhost dbname=reports user=postgres password=postgres")',
    'cs = "Server=db.internal;User Id=app;Password=" + os.environ["DB_PASSWORD"]',
    "password=Tq7!vLm2xR",
  ];
  for (const line of fine) assert.deepEqual(findSecrets(line, "app/db.py").filter((h) => h.rule.id === "connection-string-password"), [], line);
});

test("secrets: an Azure Storage account key in its connection string, but not the emulator's well-known one", () => {
  const key = "4yZEaO0blZu+LHi+HRkaO8ZZENVC9w6w5Br/DvP4Wx8pg+E2tcN5VJilCfwtKyuktxBN24150VJd/7Q43Zc54g==";
  const line = (k: string) => `STORAGE = "DefaultEndpointsProtocol=https;AccountName=files;AccountKey=${k};EndpointSuffix=core.windows.net"\n`;
  const found = scanFile("app/settings.py", line(key));
  assert.deepEqual(found.map((f) => f.algorithm), ["Azure storage key"]);
  assert.ok(!found[0].snippet.includes(key.slice(0, 20)));
  assert.deepEqual(scanFile("app/settings.py", line("Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==")), []);
});

test("secrets: one leaked value on a line counts once", () => {
  // Built from two halves so this file holds nothing in a token's own format.
  const token = ["npm_a1B2c3D4e5F6g7H8", "i9J0k1L2m3N4o5P6q7R8"].join("");
  assert.deepEqual(scanFile("deploy/Dockerfile", `FROM node:22\nARG NPM_TOKEN=${token}\n`).map((f) => f.algorithm), ["npm token"]);
  const secret = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: Pr0dDbPassw0rd9\n";
  assert.deepEqual(scanFile("deploy/secret.yaml", secret).map((f) => `${f.algorithm}@${f.line}`), ["Kubernetes Secret value@6"]);
});

test("a long run of digits in a password doesn't stall the scan", () => {
  const value = `${"1".repeat(400)}x`;
  const started = Date.now();
  scanFile("infra/main.tf", `resource "aws_db_instance" "x" {\n  password = "${value}"\n}\n`);
  scanFile("deploy/.env", `DB_PASSWORD=${value}\nDB_PASSWORD="pass${"12".repeat(20)}word"\n`);
  scanFile("deploy/api.yaml", `kind: Secret\nstringData:\n  password: ${value}\n`);
  assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);
  // Stand-ins are still recognized: words and short numbers only.
  assert.deepEqual(secrets("infra/main.tf", 'resource "aws_db_instance" "x" {\n  password = "test-password-1234"\n}\n'), []);
  assert.deepEqual(secrets("infra/main.tf", 'resource "aws_db_instance" "x" {\n  password = "Winter2024Secret!"\n}\n'), [2]);
});

// ---------- False alarms closed while measuring ----------

test("not secrets: a salt, a namespaced prefix, and a stand-in password in a database URL", () => {
  assert.deepEqual(secrets("src/main/java/Acl.java", 'public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";\n'), []);
  assert.deepEqual(secrets("internal/session/const.go", 'cookieValuePrefixCSRFToken = "app:session:csrf-token:v1:"\n'), []);
  assert.deepEqual(secrets("deploy/compose.yml", "      PG_DATABASE_URL: postgres://postgres:postgrespassword@postgres:5432/postgres\n"), []);
  assert.deepEqual(secrets("deploy/compose.yml", "      PG_DATABASE_URL: postgres://billing:Zm3kQ8vNp2Lr@db.internal:5432/billing\n"), [1]);
});

test("Maven's src/it folder is integration test code", () => {
  assert.deepEqual(brief("src/it/java/org/example/KeysIT.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'), []);
  assert.deepEqual(brief("src/main/java/org/example/Keys.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'), ["RSA@1"]);
});
