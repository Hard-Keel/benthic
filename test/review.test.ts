// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, parseArgs, parseFailOn, safeText } from "../src/cli.ts";
import { esc, escText, migrationReportMarkdown } from "../src/report.ts";
import { buildSarif } from "../src/sarif.ts";
import { scanFile } from "../src/scan.ts";
import { mask, redactSecrets } from "../src/secrets.ts";

// Test keys are built from pieces so no whole key sits in this file.
const AWS_ID = "AKIA" + "Q7XK2MB9" + "PL4TRW3N";
const STRIPE = "sk_" + "live_" + "7fQ2kLp9Xz4Rt8Vm" + "3Nb6Hc1Jw5Yd";
const GH = "ghp_" + "Rk8sT2vQ9mLx4Pz7" + "Nb3Hc6Jw1Yd5Fg0Ae2Ui";
const AWS_SECRET = "wJ9rXq2Lk7Tz4Pm8" + "Vn3Bc6Hd1Fs5Gy0Ae2Ui" + "Ko4Wx";
const PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQC7a9Zk2Lp8Qx4T";

const secrets = (path: string, src: string) => scanFile(path, src).filter((f) => f.kind === "secret");
const quiet = <T>(fn: () => T): { value: T; out: string; err: string } => {
  const log = console.log;
  const error = console.error;
  const write = process.stderr.write;
  let out = "";
  let err = "";
  console.log = (...a: unknown[]) => void (out += a.join(" ") + "\n");
  console.error = (...a: unknown[]) => void (err += a.join(" ") + "\n");
  process.stderr.write = ((s: string) => ((err += s), true)) as typeof process.stderr.write;
  try {
    return { value: fn(), out, err };
  } finally {
    console.log = log;
    console.error = error;
    process.stderr.write = write;
  }
};

test("secrets: no part of a key is printed, only its public prefix", () => {
  assert.equal(mask(STRIPE).includes(STRIPE.slice(-4)), false);
  assert.ok(mask(STRIPE).startsWith("sk_live_"));
  assert.ok(mask(AWS_ID).startsWith("AKIA"));
  assert.equal(mask("Sup3rSecretPassw0rd").includes("Sup"), false);
});

test("secrets: every key on a line is found and masked, not just the first", () => {
  const line = `creds = {"a": "${AWS_ID}", "b": "${STRIPE}", "c": "${GH}"}`;
  const found = secrets("app/config.py", line);
  assert.ok(found.length >= 3, `found ${found.length}`);
  const red = redactSecrets(line);
  for (const k of [AWS_ID, STRIPE, GH]) assert.equal(red.includes(k.slice(8)), false);
});

test("secrets: a one-line private key never shows its key material", () => {
  const line = `KEY = "-----BEGIN PRIVATE KEY-----\\n${PEM_BODY}\\n-----END PRIVATE KEY-----"`;
  assert.ok(secrets("app/k.py", line).length >= 1);
  const red = redactSecrets(line);
  assert.equal(red.includes(PEM_BODY.slice(0, 20)), false);
  assert.ok(red.includes("[key material removed]"));
});

test("secrets: a key on the same line as weak crypto is redacted in the crypto finding too", () => {
  const line = `h = hashlib.md5(b"${STRIPE}")`;
  for (const f of scanFile("app/h.py", line)) assert.equal((f.snippet ?? "").includes(STRIPE.slice(8)), false, f.ruleId);
});

test("secrets: JSON output carries no key text", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), `token = "${GH}"\nh = hashlib.md5(b"${STRIPE}")\n`);
  const out = join(dir, "out.json");
  quiet(() => main([dir, "--offline", "--format", "json", "--output", out, "--fail-on", "none"]));
  const text = readFileSync(out, "utf8");
  assert.equal(text.includes(GH.slice(8)), false);
  assert.equal(text.includes(STRIPE.slice(8)), false);
});

test("secrets: .env files, AWS secret keys, short passwords and token names", () => {
  assert.ok(secrets(".env", `DB_PASSWORD=${"Xq9" + "Lk2Rt7Vm4Pz8"}\n`).length >= 1, ".env unquoted");
  assert.ok(secrets("deploy.sh", `export AWS_SECRET_ACCESS_KEY=${AWS_SECRET}\n`).length >= 1, "aws secret");
  assert.ok(secrets("app/db.py", `password = "${"Hq7" + "Lr2Xw9Tz4K"}"\n`).length >= 1, "short password");
  assert.ok(secrets("app/ci.py", `DEPLOY_REPO_TOKEN = "${"Qm4Rk9" + "Lp2Xz7Tv5Nb8"}"\n`).length >= 1, "repo token");
  assert.equal(secrets("app/ui.py", `PASSWORD_LABEL = "Enter your password here"\n`).length, 0, "label");
  assert.equal(secrets("README.md", `DB_PASSWORD=${"Xq9" + "Lk2Rt7Vm4Pz8"}\n`).length, 0, "prose");
});

test("secrets: a live-looking key under src/integration still counts, a placeholder beside it doesn't hide it", () => {
  assert.ok(secrets("src/integration/pay.py", `stripe.api_key = "${STRIPE}"\n`).length >= 1);
  assert.ok(secrets("app/k.py", `KEYS = ["your-key-here", "${STRIPE}"]\n`).length >= 1);
});

test("secrets: a token on a very long line is still found", () => {
  const line = `const bundle = "${"a".repeat(3000)}"; const k = "${GH}";`;
  assert.ok(secrets("src/app.js", line).length >= 1);
});

test("ignore: a folder entry doesn't hide a leaked key, and the count of hidden findings is shown", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  mkdirSync(join(dir, "legacy"));
  writeFileSync(join(dir, "legacy", "a.py"), `token = "${GH}"\npw = hashlib.md5(password)\n`);
  writeFileSync(join(dir, ".quantum-scan-ignore"), "legacy/\n");
  const text = quiet(() => main([dir, "--offline", "--fail-on", "none"]));
  assert.ok(/Hidden by \.quantum-scan-ignore: 1 finding/.test(text.out + text.err), text.out + text.err);
  const out = join(dir, "o.json");
  quiet(() => main([dir, "--offline", "--format", "json", "--output", out, "--fail-on", "none"]));
  const json = JSON.parse(readFileSync(out, "utf8"));
  assert.ok(json.findings.some((f: { kind: string }) => f.kind === "secret"));
  assert.equal(json.suppressed.count, 1);
  const sarif = join(dir, "o.sarif");
  quiet(() => main([dir, "--offline", "--format", "sarif", "--output", sarif, "--fail-on", "none"]));
  assert.equal(JSON.parse(readFileSync(sarif, "utf8")).runs[0].properties.suppressed.count, 1);
});

test("ignore: --no-repo-config skips the ignore file in the folder, --ignore-file uses a trusted one", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), "h = hashlib.md5(password)\n");
  writeFileSync(join(dir, ".quantum-scan-ignore"), "a.py\n");
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--fail-on", "weak-now"])).value, 0);
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--no-repo-config", "--fail-on", "weak-now"])).value, 1);
  const trusted = join(mkdtempSync(join(tmpdir(), "qs-")), "ignore");
  writeFileSync(trusted, "a.py\n");
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--no-repo-config", "--ignore-file", trusted, "--fail-on", "weak-now"])).value, 0);
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--ignore-file", join(dir, "missing")])).value, 2);
});

test("cli: a mistyped --fail-on or flag stops with an error instead of passing", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  writeFileSync(join(dir, "a.py"), "h = hashlib.md5(password)\n");
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--fail-on", "secrets"])).value, 2);
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--fial-on", "weak-now"])).value, 2);
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--format"])).value, 2);
  assert.equal(quiet(() => main([dir, "--offline", "--quiet", "--format", "yaml"])).value, 2);
  assert.ok("error" in parseFailOn("weak,secret"));
  assert.deepEqual(parseFailOn("weak-now,secret"), { list: ["weak-now", "secret"] });
  assert.equal(parseArgs(["--name=a=b", "."]).opts.name, "a=b");
});

test("reports: file names can't break the Markdown or the terminal", () => {
  assert.equal(esc("a|b`c\u001b[31m"), "a\\|b'c?[31m");
  assert.ok(!/(?<!\\)\]\(/.test(escText("[click](https://x.test)")));
  assert.equal(safeText("x\u001b]8;;evil\u0007y"), "x?]8;;evil?y");
  const md = migrationReportMarkdown("<img src=x> repo", scanFile("a|b.py", "h = hashlib.md5(password)\n"), "2026-12-02");
  assert.equal(/(?<!\\)<img/.test(md), false);
  assert.ok(md.includes("a\\|b.py"));
});

test("sarif: # and ? in a path are encoded", () => {
  const s = buildSarif(scanFile("src/a#b?.py", "h = hashlib.md5(password)\n"), "0.0.0");
  assert.equal(s.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "src/a%23b%3F.py");
});

test("false alarms: IAM ids, public certificates in a Secret and a canvas size don't fail the build", () => {
  assert.equal(secrets("app/iam.py", `user_id = "${"AIDA" + "JQABLZS4A3QDU576"}"\n`).length, 0);
  assert.equal(secrets("app/iam.py", `role = "${"AROA" + "J2UCCR6DPCQWLM7K"}"\n`).length, 0);
  const cert = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" + "TUlJQ2xqQ0NBWDRDQ1FEQWpSN0Y";
  const k8s = `apiVersion: v1\nkind: Secret\nmetadata:\n  name: web-tls\ntype: kubernetes.io/tls\ndata:\n  tls.crt: ${cert}\n  ca.crt: ${cert}\n`;
  assert.equal(secrets("deploy/tls.yaml", k8s).length, 0);
  assert.equal(scanFile("src/Ui.java", "canvas.initialize(800, 600);\n").length, 0);
  assert.ok(scanFile("src/Keys.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(1024);\n').length >= 1);
});

test("dependencies: a package named like an object property is just unknown", async () => {
  const { knownLibrary } = await import("../src/deps.ts");
  assert.equal(knownLibrary("npm", "constructor"), undefined);
  assert.equal(knownLibrary("npm", "__proto__"), undefined);
});
