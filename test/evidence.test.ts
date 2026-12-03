// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expandCipherString, namedPolicy, protocolVerdict, sshVerdict, suiteByName, suiteVerdict } from "../src/suites.ts";
import { findProtocols, tlsVersion } from "../src/protocols.ts";
import { buildCbom } from "../src/cbom.ts";
import { scanFiles } from "../src/scan.ts";
import { buildEvidence, compareEvidence, evidenceCsv, evidenceMarkdown, globMatch, parseScope, purposeOf, rulesDigest, ScopeError, type Provenance } from "../src/evidence.ts";
import { liveSsh, liveTarget, liveTls } from "../src/evidence-live.ts";
import { run } from "../src/cli.ts";
import type { Handshake } from "../src/map-web.ts";

const names = (s: string) => expandCipherString(s).suites.map((x) => x.openssl);

test("cipher strings: words add, ! removes for good, - removes, + moves to the end", () => {
  const high = names("HIGH:!aNULL:!MD5");
  assert.ok(high.includes("ECDHE-RSA-AES128-GCM-SHA256"));
  assert.ok(high.includes("AES256-SHA"), "static RSA suites are HIGH");
  assert.ok(!high.some((n) => /^A(E)?C?DH-|^ADH-|^AECDH-/.test(n)), "no anonymous suites");
  assert.ok(!high.some((n) => /DES-CBC3|RC4|NULL|PSK/.test(n)), "no 3DES, RC4, NULL or PSK");
  // A word killed with ! can't come back later in the string.
  assert.ok(!names("!RC4:ALL:RC4-SHA").includes("RC4-SHA"));
  // - takes it out, but a later word can add it back.
  assert.ok(names("ALL:-RC4:RC4-SHA").includes("RC4-SHA"));
  const moved = names("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:+ECDHE-RSA-AES128-SHA");
  assert.deepEqual(moved, ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA"]);
  assert.deepEqual(names("ECDHE+AESGCM+AES256"), ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"]);
  // IANA names work too, and TLS 1.3 suites never come from a cipher list.
  assert.deepEqual(names("TLS_RSA_WITH_AES_128_CBC_SHA:TLS_AES_128_GCM_SHA256"), ["AES128-SHA"]);
  assert.deepEqual(expandCipherString("HIGH:NOTACIPHER").unknown, ["NOTACIPHER"]);
});

test("cipher strings: @STRENGTH sorts by key length, @SECLEVEL drops what the level forbids", () => {
  const sorted = names("AES128-SHA:AES256-SHA:@STRENGTH");
  assert.deepEqual(sorted, ["AES256-SHA", "AES128-SHA"]);
  // The common misspelling is read the way it was meant.
  assert.deepEqual(names("AES128-SHA:AES256-SHA:@STRENGHT"), ["AES256-SHA", "AES128-SHA"]);
  assert.deepEqual(expandCipherString("AES128-SHA:@STRENGHT").unknown, []);
  assert.ok(!names("RC4-SHA:AES128-SHA:@SECLEVEL=2").includes("RC4-SHA"));
  assert.deepEqual(names("AES128-SHA:ECDHE-RSA-AES128-SHA:@SECLEVEL=3"), ["ECDHE-RSA-AES128-SHA"]);
  assert.equal(expandCipherString("DEFAULT:@SECLEVEL=3").secLevel, 3);
});

test("named cloud policies list their protocols and suites", () => {
  const old = namedPolicy("ELBSecurityPolicy-2016-08")!;
  assert.deepEqual(old.protocols, ["1.0", "1.1", "1.2"]);
  assert.equal(old.suites.length, 18);
  const res = namedPolicy("ELBSecurityPolicy-TLS13-1-2-Res-2021-06")!;
  assert.equal(res.suites.length, 7);
  assert.equal(namedPolicy("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")!.pq, true);
  assert.deepEqual(namedPolicy("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")!.suites, res.suites);
  assert.ok(!namedPolicy("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04")!.suites.includes("TLS_CHACHA20_POLY1305_SHA256"));
  assert.equal(namedPolicy("ELBSecurityPolicy-TLS13-1-2-Ext3-2021-06")!.suites.length, 19);
  assert.deepEqual(namedPolicy("AppGwSslPolicy20150501")!.protocols, ["1.0", "1.1", "1.2"]);
  assert.equal(namedPolicy("AppGwSslPolicy20220101S")!.suites.length, 6);
  assert.deepEqual(namedPolicy("MODERN")!.suites, []);
  assert.equal(namedPolicy("ELBSecurityPolicy-NoSuchPolicy"), undefined);
  // Every suite a policy names is in the suite table.
  for (const n of ["ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", "AppGwSslPolicy20150501", "AppGwSslPolicy20170401", "AppGwSslPolicy20220101"]) {
    for (const s of namedPolicy(n)!.suites) assert.ok(suiteByName(s), `${n}: ${s}`);
  }
});

test("viability: weak, legacy and strong, each with its source", () => {
  assert.equal(protocolVerdict("1.0").strength, "weak");
  assert.match(protocolVerdict("1.1").source, /RFC 8996/);
  assert.equal(protocolVerdict("1.3").strength, "strong");
  assert.equal(suiteVerdict(suiteByName("DES-CBC3-SHA")!).strength, "weak");
  assert.equal(suiteVerdict(suiteByName("RC4-SHA")!).source, "RFC 7465");
  assert.equal(suiteVerdict(suiteByName("ADH-AES128-GCM-SHA256")!).strength, "weak");
  assert.equal(suiteVerdict(suiteByName("AES128-GCM-SHA256")!).strength, "legacy", "no forward secrecy");
  assert.equal(suiteVerdict(suiteByName("ECDHE-RSA-AES128-SHA")!).strength, "legacy");
  assert.equal(suiteVerdict(suiteByName("ECDHE-RSA-AES128-GCM-SHA256")!).strength, "strong");
  assert.equal(suiteVerdict(suiteByName("TLS_AES_128_GCM_SHA256")!).quantum, "depends");
  assert.equal(sshVerdict("kex", "mlkem768x25519-sha256").quantum, "safe");
  assert.equal(sshVerdict("kex", "diffie-hellman-group14-sha1").strength, "weak");
  assert.equal(sshVerdict("cipher", "aes128-cbc").strength, "weak");
  assert.equal(sshVerdict("hostkey", "ssh-rsa").strength, "weak");
  assert.equal(sshVerdict("hostkey", "rsa-sha2-512").strength, "strong");
});

test("tls versions in every spelling configs use", () => {
  const cases: [string, string | null][] = [["TLSv1", "1.0"], ["TLSv1.1_2016", "1.1"], ["TLSv1.2_2021", "1.2"], ["VersionTLS13", "1.3"], ["TLS1_2", "1.2"], ["Tls12", "1.2"], ["1.3", "1.3"], ["SSLv3", "SSLv3"], ["bogus", null]];
  for (const [raw, want] of cases) assert.equal(tlsVersion(raw), want, raw);
});

test("in use: every version and suite a config turns on, the good ones too", () => {
  const nginx = findProtocols("etc/nginx/site.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL;\n}\n");
  assert.deepEqual(nginx.filter((u) => u.kind === "tls-version").map((u) => u.name), ["TLS 1.2", "TLS 1.3"]);
  const suites = nginx.filter((u) => u.kind === "tls-suite");
  assert.deepEqual(suites.map((u) => [u.name, u.strength]).slice(0, 2), [["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "strong"], ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "weak"]]);
  // TLS 1.3 is on and no TLS 1.3 suites are named: the defaults are listed.
  assert.equal(suites.filter((u) => /^TLS_(AES|CHACHA20)_/.test(u.name)).length, 3);
  const apache = findProtocols("apache2/ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n");
  assert.deepEqual(apache.filter((u) => u.kind === "tls-version").map((u) => u.name), ["TLS 1.2", "TLS 1.3"]);
  const tf = findProtocols("infra/lb.tf", 'resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n');
  assert.equal(tf.filter((u) => u.kind === "tls-policy").length, 1);
  assert.equal(tf.filter((u) => u.kind === "tls-suite").length, 18);
  assert.ok(tf.some((u) => u.name === "TLS 1.0" && u.strength === "weak"));
  const ssh = findProtocols("etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-gcm@openssh.com\nMACs -hmac-sha1\nHostKeyAlgorithms ssh-ed25519\n");
  assert.deepEqual(ssh.map((u) => u.kind), ["ssh-kex", "ssh-kex", "ssh-cipher", "ssh-hostkey"]);
  const go = findProtocols("srv/tls.go", "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tCipherSuites: []uint16{\n\t\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\t},\n}\n");
  assert.ok(go.some((u) => u.name === "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
  const java = findProtocols("App.java", 'engine.setEnabledProtocols(new String[] {"TLSv1.2"});\nengine.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"});\n');
  assert.deepEqual(java.map((u) => u.name), ["TLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"]);
  const py = findProtocols("app/tls.py", 'ctx.minimum_version = ssl.TLSVersion.TLSv1_2\nctx.set_ciphers("ECDHE+AESGCM")\n');
  assert.ok(py.some((u) => u.name === "TLS 1.2") && py.some((u) => u.name === "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));
  const cfn = findProtocols("stack.yaml", "Listener:\n  Properties:\n    SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06\n");
  assert.ok(cfn.some((u) => u.kind === "tls-policy" && u.name === "ELBSecurityPolicy-TLS13-1-2-2021-06"));
  const ing = findProtocols("k8s/ingress.yaml", 'metadata:\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08\n    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2"\n');
  assert.ok(ing.some((u) => u.kind === "tls-policy"));
  assert.ok(ing.some((u) => u.name === "TLS 1.2"));
  // Comments and text files aren't settings.
  assert.equal(findProtocols("etc/nginx/site.conf", "# ssl_protocols TLSv1;\n").length, 0);
  assert.equal(findProtocols("README.md", "ssl_protocols TLSv1;").length, 0);
});

test("CBOM: one protocol component per TLS version, with its cipher suites", () => {
  const scanned = scanFiles([{ path: "nginx.conf", content: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA;\n" }]);
  const bom = buildCbom(scanned.findings, { repo: "x", toolVersion: "0", protocols: scanned.protocols, ref: "abc", dirty: false }, scanned.inventory);
  const tls12 = bom.components.find((c) => c.name === "TLS 1.2") as unknown as { cryptoProperties: { protocolProperties: { version: string; cipherSuites: { name: string; identifiers: string[] }[] } } };
  assert.equal(tls12.cryptoProperties.protocolProperties.version, "1.2");
  assert.deepEqual(tls12.cryptoProperties.protocolProperties.cipherSuites.map((s) => [s.name, s.identifiers]), [
    ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ["0xC0", "0x2F"]],
    ["TLS_RSA_WITH_AES_128_CBC_SHA", ["0x00", "0x2F"]],
  ]);
  const tls13 = bom.components.find((c) => c.name === "TLS 1.3") as unknown as { cryptoProperties: { protocolProperties: { cipherSuites: { name: string }[] } } };
  assert.equal(tls13.cryptoProperties.protocolProperties.cipherSuites.length, 3);
  assert.equal(bom.metadata.component.version, "abc");
  assert.deepEqual(bom.metadata.properties, [{ name: "hardkeel:uncommittedChanges", value: "false" }]);
});

test("scope file: systems, cardholder data, and mistakes caught", () => {
  const s = parseScope("name: Payments\nsystems:\n  - name: Checkout\n    cardholderData: true\n    paths: [services/checkout/]\n    hosts: [pay.example.com]\n  - name: Web\n    paths:\n      - web/**/*.conf\n", "scope.yml");
  assert.equal(s.name, "Payments");
  assert.deepEqual(s.systems.map((x) => [x.name, x.cardholderData]), [["Checkout", true], ["Web", undefined]]);
  assert.deepEqual(parseScope('{"systems":[{"name":"A","paths":["a"]}]}', "s.json").systems[0].paths, ["a"]);
  assert.throws(() => parseScope("systems: []", "s.yml"), ScopeError);
  assert.throws(() => parseScope("systems:\n  - name: A\n", "s.yml"), /names no paths/);
  assert.throws(() => parseScope("systems:\n  - name: A\n    paths: [a]\n  - name: a\n    paths: [b]\n", "s.yml"), /Two systems/);
  assert.throws(() => parseScope("systems:\n  - name: A\n    cardholderData: maybe\n    paths: [a]\n", "s.yml"), /true or false/);
});

test("scope paths: folders, files and globs", () => {
  assert.ok(globMatch("services/checkout/", "services/checkout/nginx.conf"));
  assert.ok(globMatch("services/checkout", "services/checkout/a/b.ts"));
  assert.ok(!globMatch("services/check", "services/checkout/a.ts"));
  assert.ok(globMatch("infra/*.tf", "infra/lb.tf"));
  assert.ok(!globMatch("infra/*.tf", "infra/mod/lb.tf"));
  assert.ok(globMatch("infra/**/*.tf", "infra/mod/lb.tf"));
  assert.ok(globMatch("**/*.conf", "nginx.conf"));
  assert.ok(globMatch("./web/", "web/index.html"));
});

test("purpose: a first guess from how it is used", () => {
  assert.equal(purposeOf({ protocol: "tls", algorithm: "TLS 1.2" }), "Data in transit (TLS)");
  assert.equal(purposeOf({ primitive: "hash", algorithm: "bcrypt" }), "Password storage");
  assert.equal(purposeOf({ primitive: "signature", algorithm: "RSA", ruleId: "js-jwt-sign" }), "Token signing");
  assert.equal(purposeOf({ primitive: "ae", algorithm: "AES-256-GCM", path: "services/db/crypt.ts" }), "Data at rest");
  assert.equal(purposeOf({ primitive: "ae", algorithm: "AES-256-GCM", path: "src/app.ts" }), "Data encryption");
  assert.equal(purposeOf({ primitive: "key-agreement", algorithm: "ECDH" }), "Key exchange");
});

const FILES = [
  { path: "services/checkout/nginx.conf", content: "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers HIGH:!aNULL:DES-CBC3-SHA;\n}\n" },
  { path: "services/checkout/crypt.py", content: "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = AESGCM(k)\n" },
  { path: "data/static/codefixes/tls.conf", content: "ssl_protocols TLSv1.1;\n" },
  { path: "services/checkout/settings.env", content: "DB_PASSWORD=Harbor-lantern-9417-quay\n" },
];

const prov = (): Provenance => ({ tool: "Hard Keel Quantum Scan", version: "0.0.0", rulesUpdated: "2026-12-03", rulesDigest: "d", folder: "shop", liveHosts: [], handshakes: 0, createdAt: "2026-12-03T00:00:00.000Z", command: "quantum-scan evidence shop" });

test("evidence pack: in scope, outside it, secrets apart, no grade", () => {
  const scanned = scanFiles(FILES);
  const scope = parseScope("systems:\n  - name: Checkout\n    cardholderData: true\n    paths: [services/checkout/]\n", "scope.yml");
  const pack = buildEvidence({ scanned, findings: scanned.findings, scope, live: { uses: [], certs: [], errors: [] }, provenance: prov(), title: "Harbor Shop" });
  const checkout = pack.rows.filter((r) => r.system === "Checkout");
  assert.ok(checkout.every((r) => r.inScope && r.cardholderData === "yes"));
  assert.ok(checkout.some((r) => r.item === "TLS 1.2" && r.strength === "strong"), "strong ones are listed too");
  assert.ok(checkout.some((r) => r.item === "TLS 1.0" && r.strength === "weak"));
  assert.ok(checkout.some((r) => r.item === "TLS_RSA_WITH_3DES_EDE_CBC_SHA"));
  assert.ok(checkout.some((r) => r.category === "Algorithm" && /AES/.test(r.item)));
  // The training file is outside the scope, not in the inventory.
  const outside = pack.rows.filter((r) => !r.inScope);
  assert.deepEqual([...new Set(outside.map((r) => r.where))], ["data/static/codefixes/tls.conf"]);
  // The weak finding for the same line isn't listed twice.
  assert.equal(checkout.filter((r) => r.item === "TLS 1.0/1.1").length, 0);
  assert.equal(pack.secrets.length, 1);
  assert.ok(!pack.rows.some((r) => /password|secret/i.test(r.item)));

  const md = evidenceMarkdown(pack);
  assert.match(md, /This is input to your own review\. It is not an assessment by a QSA or a Report on Compliance\./);
  assert.match(md, /## How this pack maps to PCI DSS 12\.3\.3/);
  assert.match(md, /4\.2\.1\.1/);
  assert.match(md, /## Review record/);
  assert.match(md, /Signature: _+/);
  assert.match(md, /## When an algorithm breaks/);
  assert.match(md, /PCI DSS 12\.10/);
  assert.match(md, /Appendix A: found outside the scope/);
  assert.match(md, /Appendix B: leaked secrets/);
  assert.doesNotMatch(md, /Harbor-lantern/, "the secret's value never appears");
  assert.doesNotMatch(md, /\bgrade\b|\/100\b|assess those separately/i);
  assert.ok(md.indexOf("TLS 1.0") < md.indexOf("| TLS 1.2 |"), "weak first within a system");
});

test("evidence pack: CSV is safe to open in a spreadsheet, and changes since the last review", () => {
  const scanned = scanFiles(FILES);
  const pack = buildEvidence({ scanned, findings: scanned.findings, scope: null, live: { uses: [], certs: [], errors: [] }, provenance: prov(), title: "x" });
  assert.ok(pack.rows.every((r) => r.system === "Everything scanned" && r.inScope));
  const csv = evidenceCsv(pack);
  assert.match(csv.split("\n")[0], /^System,Cardholder data,In scope,Category,Item/);
  const evil = { ...pack, rows: [{ ...pack.rows[0], item: "=HYPERLINK(\"x\")" }] };
  assert.match(evidenceCsv(evil), /"'=HYPERLINK\(""x""\)"/);
  const later = scanFiles([...FILES.slice(1), { path: "edge/haproxy.cfg", content: "global\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n" }]);
  const next = buildEvidence({ scanned: later, findings: later.findings, scope: null, live: { uses: [], certs: [], errors: [] }, provenance: prov(), title: "x", previous: JSON.parse(JSON.stringify(pack)) });
  assert.ok(next.changes!.removed.some((r) => r.item === "TLS 1.0"));
  assert.ok(next.changes!.added.some((r) => r.item === "TLS 1.3" && r.where === "edge/haproxy.cfg"));
  assert.ok(!next.changes!.added.some((r) => r.item === "TLS 1.1"), "unchanged rows are not new");
  assert.throws(() => compareEvidence({ kind: "other" }, []), ScopeError);
  assert.match(evidenceMarkdown(next), /## Changes since the last review/);
});

test("rules digest is stable within a version", () => {
  assert.match(rulesDigest(), /^[0-9a-f]{64}$/);
  assert.equal(rulesDigest(), rulesDigest());
});

// ---------- live checks, with fake servers ----------

const fakeHs = (versions: string[], tls13: string[]) => async (_h: string, _p: number, o: { minVersion?: string; ciphers?: string }): Promise<Handshake> => {
  const v = o.minVersion ?? "";
  if (!versions.includes(v)) return { ok: false, error: "tls", message: "no protocol" };
  if (v === "TLSv1.3" && o.ciphers && !tls13.includes(o.ciphers)) return { ok: false, error: "tls", message: "no suite" };
  return { ok: true, protocol: v, cipher: "x" };
};

test("live TLS: versions, every TLS 1.2 suite the server takes, and TLS 1.3 suites", async () => {
  const accepts = [0xc02f, 0xc030, 0x000a];
  const offered: number[][] = [];
  const pick = async (_h: string, _p: number, suites: number[]) => {
    offered.push(suites);
    return accepts.find((a) => suites.includes(a)) ?? null;
  };
  const r = await liveTls({ host: "pay.example.com", port: 443, system: "Checkout" }, { hs: fakeHs(["TLSv1.2", "TLSv1.3"], ["TLS_AES_128_GCM_SHA256"]), pick, gap: 0 });
  assert.deepEqual(r.uses.filter((u) => u.kind === "tls-version").map((u) => u.name), ["TLS 1.2", "TLS 1.3"]);
  assert.deepEqual(r.uses.filter((u) => u.kind === "tls-suite").map((u) => u.code), ["0xC02F", "0xC030", "0x000A", "0x1301"]);
  assert.ok(r.uses.every((u) => u.seen === "live" && u.host === "pay.example.com:443"));
  // Each round offers what's left, until the server picks none.
  assert.equal(offered.length, 4);
  assert.ok(!offered[1].includes(0xc02f));
});

test("live TLS and SSH: unreachable hosts are reported, SSH lists every algorithm", async () => {
  const down = await liveTls({ host: "gone.example", port: 443, system: "x" }, { hs: async () => ({ ok: false, error: "dns", message: "not found" }), gap: 0 });
  assert.deepEqual(down.errors, [{ target: "gone.example:443", message: "not found" }]);
  const ssh = await liveSsh({ host: "bastion", port: 22, system: "x" }, { ssh: async () => ({ banner: "SSH-2.0-OpenSSH_9.9", kex: ["mlkem768x25519-sha256", "diffie-hellman-group1-sha1"], hostKeys: ["ssh-ed25519"], ciphers: ["aes128-ctr"], macs: ["hmac-sha2-256"] }) });
  assert.equal(ssh.uses.length, 5);
  assert.equal(ssh.uses.find((u) => u.name === "diffie-hellman-group1-sha1")!.strength, "weak");
  assert.deepEqual(liveTarget("ssh://bastion.example.com", "x"), { host: "bastion.example.com", port: 22, system: "x", ssh: true });
  assert.deepEqual(liveTarget("pay.example.com:8443", "x"), { host: "pay.example.com", port: 8443, system: "x", ssh: false });
  assert.ok("error" in liveTarget("bad host!", "x"));
});

async function quietly<T>(f: () => Promise<T>): Promise<{ value: T; out: string[]; err: string[] }> {
  const out: string[] = [];
  const err: string[] = [];
  const log = console.log;
  const error = console.error;
  const write = process.stderr.write.bind(process.stderr);
  console.log = (s: unknown) => void out.push(String(s));
  console.error = (s: unknown) => void err.push(String(s));
  process.stderr.write = ((s: string) => (err.push(String(s)), true)) as typeof process.stderr.write;
  try {
    return { value: await f(), out, err };
  } finally {
    console.log = log;
    console.error = error;
    process.stderr.write = write;
  }
}

test("quantum-scan evidence: writes the pack, the CSV, the JSON and a manifest of their hashes", async () => {
  const root = mkdtempSync(join(tmpdir(), "qs-ev-"));
  const dir = join(root, "shop");
  for (const f of FILES) {
    mkdirSync(dirname(join(dir, f.path)), { recursive: true });
    writeFileSync(join(dir, f.path), f.content);
  }
  writeFileSync(join(root, "scope.yml"), "name: Harbor Shop\nsystems:\n  - name: Checkout\n    cardholderData: true\n    paths: [services/checkout/]\n    hosts: [pay.example.com]\n");
  const out = join(root, "pack");
  const { value, out: said } = await quietly(() =>
    run(["evidence", dir, "--scope", join(root, "scope.yml"), "--out", out, "--fail-on", "weak"], { handshake: fakeHs(["TLSv1.2"], []) as never, pick: async () => null }),
  );
  assert.equal(value, 1, "--fail-on weak: TLS 1.0 is in scope");
  assert.match(said.join("\n"), /Wrote .*crypto-inventory\.md/);
  const md = readFileSync(join(out, "crypto-inventory.md"), "utf8");
  assert.match(md, /# Cryptographic inventory: Harbor Shop/);
  assert.match(md, /\| Live \|/);
  assert.match(md, /Live checks: pay\.example\.com:443/);
  const json = JSON.parse(readFileSync(join(out, "crypto-inventory.json"), "utf8"));
  assert.equal(json.kind, "crypto-inventory");
  assert.match(json.provenance.scopeSha256, /^[0-9a-f]{64}$/);
  for (const line of readFileSync(join(out, "manifest.sha256"), "utf8").trim().split("\n")) {
    const [hash, name] = line.split(/\s+/);
    assert.equal(createHash("sha256").update(readFileSync(join(out, name))).digest("hex"), hash, name);
  }
  // A second run against the first lists what changed; --no-live skips the servers.
  const again = await quietly(() => run(["evidence", dir, "--scope", join(root, "scope.yml"), "--out", join(root, "pack2"), "--baseline", join(out, "crypto-inventory.json"), "--no-live"]));
  assert.equal(again.value, 0);
  assert.match(readFileSync(join(root, "pack2", "crypto-inventory.md"), "utf8"), /## Changes since the last review/);
  // Mistakes stop with exit code 2.
  assert.equal((await quietly(() => run(["evidence", dir, "--scope", join(root, "missing.yml")]))).value, 2);
  assert.equal((await quietly(() => run(["evidence", dir, "--colour"]))).value, 2);
  assert.equal((await quietly(() => run(["evidence", dir, "--fail-on", "everything"]))).value, 2);
});

test("quantum-scan tls: options work after the host names", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "qs-tls-")), "tls.json");
  const { value } = await quietly(() =>
    run(["tls", "example.com", "--format", "json", "--output", file], { handshake: (async () => ({ ok: true, protocol: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256", keyExchange: "X25519" })) as never }),
  );
  assert.equal(value, 0);
  const body = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(body.results.length, 1);
  assert.match(JSON.stringify(body.results[0]), /example\.com/);
});
