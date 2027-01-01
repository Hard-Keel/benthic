// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Keys and certificates read from PEM, JSON Web Keys, Ethereum signatures, LMS/XMSS parameter sets,
// TLS group settings, the quick TLS check, the baseline, and the CBOM's certificate assets.
import { test } from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFile, scanFiles } from "../src/scan.ts";
import { findPem } from "../src/der.ts";
import { buildCbom } from "../src/cbom.ts";
import { readinessScore } from "../src/score.ts";
import { findInventory } from "../src/inventory.ts";
import { scanInfra } from "../src/infra.ts";
import { compareBaseline, readBaseline } from "../src/baseline.ts";
import { decodeText } from "../src/walk.ts";
import { scanCommand, tlsCommand } from "../src/cli.ts";
import { checkLiveProfile, checkProfile, cnsa1Interim, liveProfileText, profileText } from "../src/profile.ts";
import { checkSshQuick, checkTlsQuick, tlsTargets, tlsText } from "../src/tls-check.ts";
import { stripTrailingComment } from "../src/comments.ts";
import { findLibraries, purlOf } from "../src/deps.ts";
import type { HandshakeFn } from "../src/map-web.ts";

const EC_CERT = `-----BEGIN CERTIFICATE-----
MIIBhzCCAS2gAwIBAgIUahf/f51t/4wIuldszCmrCcJay08wCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOZWMuZXhhbXBsZS5jb20wHhcNMjYxMTI4MDQyNzE4WhcNMjYx
MjI4MDQyNzE4WjAZMRcwFQYDVQQDDA5lYy5leGFtcGxlLmNvbTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABIjqX7mgTrcIO6uP69oUwpmcSgMvZziYeiW3eMkZ9gK5
VWqgZuWCcuKknndQf/dU3LphPwJfp+kVrkakyffzuk6jUzBRMB0GA1UdDgQWBBTT
fHD04CwDIGF86gxknny3uVRx8TAfBgNVHSMEGDAWgBTTfHD04CwDIGF86gxknny3
uVRx8TAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIC2+TnxSDPjg
MHVbl1o9XPPCoXU+dFAjyiNFGX+8ARXOAiEA8b3fR5pWV+HpSxdhG21L/JEETOOj
GUz4Y1jnj8Sbe+U=
-----END CERTIFICATE-----`;
// Issued by the certificate above and signed with ecdsa-with-SHA1.
const SHA1_LEAF = `-----BEGIN CERTIFICATE-----
MIIBKzCB1AIUMST737BI+spzx1O4rWhm21I1XEwwCQYHKoZIzj0EATAZMRcwFQYD
VQQDDA5lYy5leGFtcGxlLmNvbTAeFw0yNjExMjgwNDI3MThaFw0yNjEyMDgwNDI3
MThaMBsxGTAXBgNVBAMMEGxlYWYuZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAASI6l+5oE63CDurj+vaFMKZnEoDL2c4mHolt3jJGfYCuVVqoGbl
gnLipJ53UH/3VNy6YT8CX6fpFa5GpMn387pOMAkGByqGSM49BAEDRwAwRAIgI4bX
yYxD9fpdR6FCqCos1ShwBBuOkpA6RumT6WIxfQkCIGhpR+ncRhdPVVY4XKtQuDAG
zmhKP5zkigV6Mrua7GhS
-----END CERTIFICATE-----`;
const K1_KEY = `-----BEGIN PUBLIC KEY-----
MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE0ojqJaNKVOmL0Wd5DDsDlhLs5O2X4oZz
feVls8GzVeg9Ev8dkzDVFh+MvKjKPrjhidwfdsBm+3x7c2f899xpiw==
-----END PUBLIC KEY-----`;
const RSA1024_KEY = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDVwLeItu4m0x5G/lxzFr+1bwRP
HvjEUKSa0kSkK9z9F7x2YdUIGRlqxl5aqCpRo8WmF2Jt28jzs4R9LfrvKGiQc/pu
Ek4Q4Y/8DOzj57hoodMFLU7KXE9TLq4ha8QuFX01qiBI+tV9DVYbUffpotbEDmwl
VuvexNBawGWfrLi5BwIDAQAB
-----END PUBLIC KEY-----`;

/** A SubjectPublicKeyInfo with the given algorithm OID and a dummy key of n bytes. */
function spki(oid: string, n: number): string {
  const p = oid.split(".").map(Number);
  const body = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const b = [v & 127];
    for (let x = v >> 7; x; x >>= 7) b.unshift((x & 127) | 128);
    body.push(...b);
  }
  const tl = (tag: number, c: number[]) => [tag, ...(c.length < 128 ? [c.length] : c.length < 256 ? [0x81, c.length] : [0x82, c.length >> 8, c.length & 255]), ...c];
  const der = Buffer.from(tl(0x30, [...tl(0x30, tl(6, body)), ...tl(3, [0, ...new Array(n).fill(7)])]));
  return `-----BEGIN PUBLIC KEY-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
}

test("pem: a certificate's key, curve, subject, dates and signature are read", () => {
  const [f] = scanFile("certs/ec.crt", EC_CERT);
  assert.equal(f.ruleId, "pem-certificate");
  assert.equal(f.algorithm, "ECDSA");
  assert.equal(f.curve, "P-256");
  assert.equal(f.material?.subject, "CN=ec.example.com");
  assert.equal(f.material?.notAfter, "2026-12-28T04:27:18Z");
  assert.equal(f.material?.signatureAlgorithm, "ecdsa-with-SHA256");
  assert.match(f.title, /Certificate \(ec\.example\.com\) uses ECDSA P-256/);
});

test("pem: a weak signature hash counts, except on a self-signed root", () => {
  assert.deepEqual(scanFile("ec.crt", EC_CERT).map((f) => f.algorithm), ["ECDSA"]);
  const leaf = scanFile("leaf.crt", SHA1_LEAF).filter((f) => f.ruleId !== "pem-certificate-expired");
  assert.deepEqual(leaf.map((f) => [f.algorithm, f.risk]), [["ECDSA", "quantum-vulnerable"], ["SHA-1", "weak-now"]]);
});

test("pem: a certificate past its end date is a finding; a root in a bundle and one still valid aren't", () => {
  const lines = (t: string) => t.split("\n").map((text, i) => ({ no: i + 1, text }));
  const after = Date.parse("2026-12-09T00:00:00Z"), before = Date.parse("2026-12-07T00:00:00Z");
  const ex = findPem("conf/leaf.crt", lines(SHA1_LEAF), after).findings.filter((f) => f.ruleId === "pem-certificate-expired");
  assert.equal(ex.length, 1);
  assert.equal(ex[0].title, "Certificate (leaf.example.com) expired on 2026-12-08");
  assert.equal(ex[0].risk, "weak-now");
  assert.equal(findPem("conf/leaf.crt", lines(SHA1_LEAF), before).findings.filter((f) => f.ruleId === "pem-certificate-expired").length, 0);
  // A list of trusted certificates keeps old ones on purpose, whoever signed them. A server's own chain doesn't.
  const many = (n: number) => findPem("conf/trusted.pem", lines(Array(n).fill(SHA1_LEAF.trim()).join("\n")), after).findings.filter((f) => f.ruleId === "pem-certificate-expired").length;
  assert.deepEqual([many(8), many(9)], [8, 0]);
  // It costs points, but an old file by itself breaks nothing, so it doesn't hold the grade the way weak encryption does.
  const score = readinessScore(ex);
  assert.deepEqual([score.score, score.grade, score.holds], [94, "A", []]);
  // A self-signed root, as found in a bundle of trusted roots, is left out even once it has ended.
  assert.equal(findPem("conf/ca.crt", lines(EC_CERT), Date.parse("2030-01-01T00:00:00Z")).findings.filter((f) => f.ruleId === "pem-certificate-expired").length, 0);
});

test("pem: public keys give their size or curve; a short RSA key is weak now", () => {
  assert.deepEqual(scanFile("k1.pub", K1_KEY).map((f) => [f.algorithm, f.curve]), [["EC", "secp256k1"]]);
  const [rsa] = scanFile("old.pem", RSA1024_KEY);
  assert.deepEqual([rsa.algorithm, rsa.keySize, rsa.risk], ["RSA", 1024, "weak-now"]);
});

test("pem: blocks inside JSON strings and concatenated code strings are found, on the right line", () => {
  const json = JSON.stringify({ name: "api", tls: { cert: EC_CERT } }, null, 2);
  const [f] = scanFile("config/tls.json", json);
  assert.equal(f.line, 4);
  assert.equal(f.curve, "P-256");
  const code = ["// verify webhooks", "const KEY =", ...K1_KEY.split("\n").map((l, i, a) => `  "${l}\\n"${i < a.length - 1 ? " +" : ";"}`)].join("\n");
  const [g] = scanFile("src/hook.ts", code);
  assert.deepEqual([g.line, g.curve], [3, "secp256k1"]);
});

test("pem: private keys, test fixtures and docs are left alone", () => {
  assert.equal(scanFile("test/fixtures/ec.crt", EC_CERT).length, 0);
  assert.equal(scanFile("docs/setup.md", EC_CERT).length, 0);
  assert.ok(scanFile("k.pem", "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----").every((f) => f.kind !== "crypto"));
});

test("pem: post-quantum and hash-based keys go to the inventory, not the findings", () => {
  const r = scanFiles([
    { path: "keys/sign.pub", content: spki("2.16.840.1.101.3.4.3.18", 1952) },
    { path: "keys/kem.pub", content: spki("2.16.840.1.101.3.4.4.2", 1184) },
    { path: "keys/fw.pub", content: spki("1.2.840.113549.1.9.16.3.17", 60) },
  ]);
  assert.equal(r.findings.length, 0);
  assert.deepEqual(r.inventory.map((i) => [i.algorithm, i.nistQuantumLevel]), [["ML-DSA-65", 3], ["ML-KEM-768", 3], ["HSS/LMS", undefined]]);
});

test("pem: a JWKS x5c certificate chain is read without PEM armor", () => {
  const b64 = EC_CERT.split("\n").slice(1, -1).join("");
  const [f] = scanFile("jwks.json", JSON.stringify({ keys: [{ kty: "EC", crv: "P-256", x5c: [b64] }] }));
  assert.ok(f);
  const all = scanFile("jwks.json", JSON.stringify({ keys: [{ kty: "EC", crv: "P-256", x5c: [b64] }] }));
  assert.ok(all.some((x) => x.ruleId === "pem-certificate" && x.material?.subject === "CN=ec.example.com"));
  assert.ok(all.some((x) => x.ruleId === "jwk-kty" && x.curve === "P-256"));
});

test("ssh: the RSA key size is read from the key itself", () => {
  const n = Buffer.alloc(384, 0xab);
  const part = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, (b.length >> 8) & 255, b.length & 255]), b]);
  const blob = Buffer.concat([part(Buffer.from("ssh-rsa")), part(Buffer.from([1, 0, 1])), part(Buffer.concat([Buffer.from([0]), n]))]).toString("base64");
  const [f] = scanFile("deploy/authorized_keys", `ssh-rsa ${blob} ci@build`);
  assert.equal(f.keySize, 3072);
});

test("jwk: keys in JSON are found, one finding per key, with the curve", () => {
  const jwks = JSON.stringify({ keys: [{ kty: "EC", crv: "P-384", use: "sig", x: "a", y: "b" }, { kty: "OKP", crv: "X25519", x: "c" }, { kty: "RSA", use: "enc", n: "d", e: "AQAB" }] }, null, 2);
  const f = scanFile(".well-known/jwks.json", jwks);
  assert.deepEqual(f.map((x) => [x.algorithm, x.curve ?? null]), [["EC", "P-384"], ["X25519", null], ["RSA encryption", null]]);
  // One line, as JWKS endpoints usually serve it.
  assert.deepEqual(scanFile("jwks.json", JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", x: "c" }] })).map((x) => x.algorithm), ["Ed25519"]);
});

test("jose: signing algorithms in settings count; deny lists don't", () => {
  const yaml = ["auth:", "  jwt_algorithm: ES256", "  disallowed_algorithms: [RS256, HS256]", 'id_token_signing_alg_values_supported: ["RS256"]', "blockedAlgs: PS256"].join("\n");
  const f = scanFile("config/auth.yaml", yaml);
  assert.deepEqual(f.map((x) => [x.line, x.algorithm, x.curve ?? null]), [[2, "ECDSA", "P-256"], [4, "RSA signature", null]]);
  assert.deepEqual(scanFile(".env", "JWT_ALGORITHM=RS256").map((x) => x.algorithm), ["RSA signature"]);
});

test("ethereum: EIP-712, EIP-3009, permits and ecrecover are ECDSA over secp256k1", () => {
  const js = [
    "const sig = await signer.signTypedData(domain, types, value);",
    'const t = { primaryType: "TransferWithAuthorization" };',
    "const who = ethers.verifyMessage(msg, sig);",
    "const x = 1;",
  ].join("\n");
  assert.deepEqual(scanFile("src/pay.ts", js).map((f) => [f.line, f.algorithm, f.curve]), [[1, "ECDSA", "secp256k1"], [2, "ECDSA", "secp256k1"], [3, "ECDSA", "secp256k1"]]);
  const sol = ["contract Token is ERC20, EIP712 {", "  function f() public { address a = ecrecover(h, v, r, s); }", "}"].join("\n");
  assert.deepEqual(scanFile("contracts/Token.sol", sol).map((f) => [f.line, f.curve]), [[1, "secp256k1"], [2, "secp256k1"]]);
  assert.deepEqual(scanFile("app.py", "signed = Account.sign_message(message, private_key=key)").map((f) => f.curve), ["secp256k1"]);
  assert.deepEqual(scanFile("abi.json", '{"name": "transferWithAuthorization", "type": "function"}').map((f) => f.algorithm), ["ECDSA"]);
});

test("curves: an EC key's curve is read from the line when the code names it", () => {
  assert.equal(scanFile("a.py", "k = ec.generate_private_key(ec.SECP384R1())")[0].curve, "P-384");
});

test("lms/xmss: SHA-256 sets and non-SP 800-208 sets are worth a look; SHAKE256 sets are fine", () => {
  const inv = findInventory("fw/sign.c", ["cfg.lms = LMS_SHA256_M32_H10; cfg.ots = LMOTS_SHA256_N32_W4;", 'p = "XMSS-SHAKE_10_256";', 'q = "XMSS-SHAKE256_10_256";', "r = LMSigParameters.lms_shake256_n24_h15;", 's = "XMSSMT-SHA2_20/2_256";'].join("\n"));
  const by = Object.fromEntries(inv.map((i) => [i.algorithm, i]));
  assert.equal(by["LMS-SHA256-M32-H10"].risk, "check");
  assert.match(by["LMS-SHA256-M32-H10"].caution!, /multi-target/);
  assert.equal(by["LM-OTS-SHA256-N32-W4"].risk, "check");
  assert.match(by["XMSS-SHAKE_10_256"].caution!, /SHAKE128.*SP 800-208/);
  assert.equal(by["XMSS-SHAKE256_10_256"].risk, "quantum-safe");
  assert.equal(by["LMS-SHAKE-M24-H15"].risk, "quantum-safe");
  assert.match(by["XMSSMT-SHA2_20/2_256"].caution!, /pre|fixed-length hash/);
  assert.ok(inv.every((i) => /Stateful/.test(i.note ?? "")));
});

test("lms/xmss: a caution reaches the CBOM and never the grade", async () => {
  const { readinessScore } = await import("../src/score.ts");
  const r = scanFiles([{ path: "src/sign.go", content: 'const set = "LMS_SHA256_M32_H10"' }]);
  assert.equal(r.findings.length, 0);
  assert.equal(readinessScore(r.findings, r.pqc).score, 100);
  const c = buildCbom(r.findings, { repo: "r", toolVersion: "0" }, r.inventory).components[0];
  assert.equal(c.properties.find((p) => p.name === "hardkeel:risk")?.value, "check");
  assert.ok(c.properties.some((p) => p.name === "hardkeel:caution"));
});

test("tls groups: a group list without ML-KEM turns post-quantum key exchange off", () => {
  const lines = (s: string) => s.split("\n").map((text, i) => ({ no: i + 1, text }));
  const hit = (path: string, s: string) => scanInfra(path, lines(s)).filter((f) => f.algorithm === "TLS key exchange").map((f) => f.line);
  assert.deepEqual(hit("nginx.conf", "server {\n  ssl_ecdh_curve X25519:prime256v1;\n  ssl_conf_command Groups X25519MLKEM768:X25519;\n  ssl_ecdh_curve auto;\n}"), [2]);
  assert.deepEqual(hit("apache2.conf", "SSLOpenSSLConfCmd Curves X25519:secp384r1"), [1]);
  assert.deepEqual(hit("haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\nfrontend f\n  bind :443 ssl crt /c.pem curves X25519MLKEM768:X25519"), [2]);
  assert.deepEqual(hit("openssl.cnf", "[system_default_sect]\nGroups = X25519:P-256"), [2]);
  assert.deepEqual(hit("envoy.yaml", "tls_params:\n  ecdh_curves: [X25519, P-256]"), [2]);
  assert.deepEqual(hit("Caddyfile", "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}"), [3]);
  assert.deepEqual(hit("deploy.sh", 'JAVA_OPTS="-Djdk.tls.namedGroups=x25519,secp256r1"'), [1]);
  assert.deepEqual(hit("lb.tf", 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\nssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"'), [1]);
  assert.deepEqual(scanFile("src/server.ts", 'tls.createServer({ ecdhCurve: "P-256:X25519" })').map((f) => f.algorithm), ["TLS key exchange"]);
  assert.equal(scanFile("src/server.ts", 'tls.createServer({ ecdhCurve: "X25519MLKEM768:X25519" })').length, 0);
});

const cert = new X509Certificate(EC_CERT);
const fakeTls =
  (hybrid: boolean, protocol = "TLSv1.3"): HandshakeFn =>
  async (_h, _p, opts) =>
    opts.ecdhCurve && !hybrid ? { ok: false, error: "tls", message: "no shared group" } : { ok: true, protocol, keyExchange: opts.ecdhCurve ? undefined : "X25519", cert };

test("tls: two handshakes per named host, the certificate key, and no quantum-safe option flagged", async () => {
  const [t] = tlsTargets(["shop.example.com"]).targets;
  const calls: string[] = [];
  const spy: HandshakeFn = async (h, p, o) => {
    calls.push(String(o.ecdhCurve ?? "normal"));
    return fakeTls(false)(h, p, o);
  };
  const r = await checkTlsQuick(t, spy, true);
  assert.deepEqual(calls, ["normal", "X25519MLKEM768:SecP256r1MLKEM768"]);
  assert.equal(r.hybrid, false);
  assert.equal(r.certificate?.key, "EC P-256");
  assert.deepEqual(r.findings.map((f) => f.algorithm), ["TLS key exchange", "ECDSA"]);
  const ok = await checkTlsQuick(t, fakeTls(true), true);
  assert.equal(ok.hybrid, true);
  assert.deepEqual(ok.findings.map((f) => f.algorithm), ["ECDSA"]);
  const old = await checkTlsQuick(t, fakeTls(false, "TLSv1.2"), true);
  assert.match(old.findings[0].title, /TLSv1\.2/);
});

test("tls --profile cnsa2: ML-KEM-1024, AES-256 and the certificate key, host by host", async () => {
  const [t] = tlsTargets(["shop.example.com"]).targets;
  // Takes X25519MLKEM768 but not SecP384r1MLKEM1024; takes the AES-256 suite.
  const pqOnly: HandshakeFn = async (_h, _p, o) =>
    o.ecdhCurve === "SecP384r1MLKEM1024" ? { ok: false, error: "tls", message: "no shared group" } : { ok: true, protocol: "TLSv1.3", keyExchange: o.ecdhCurve ? "X25519MLKEM768" : "X25519", cert };
  const calls: string[] = [];
  const spy: HandshakeFn = async (h, p, o) => {
    calls.push(String(o.ecdhCurve ?? o.ciphers ?? "normal"));
    return pqOnly(h, p, o);
  };
  const r = await checkTlsQuick(t, spy, true, true);
  assert.deepEqual(calls, ["normal", "X25519MLKEM768:SecP256r1MLKEM768", "SecP384r1MLKEM1024", "TLS_AES_256_GCM_SHA384"]);
  assert.deepEqual(r.cnsa, { kex: false, aes256: true });
  const p = checkLiveProfile("cnsa2", [r]);
  assert.equal(p.meets.length, 0);
  assert.deepEqual(p.gaps.map((g) => g.why.split(" ")[0]), ["Key", "The"]);
  assert.match(p.gaps[0].why, /SecP384r1MLKEM1024/);
  assert.match(p.gaps[1].why, /EC P-256/);
  // Without the profile, no extra handshakes.
  assert.equal((await checkTlsQuick(t, pqOnly, true)).cnsa, undefined);
  // A Node.js that can't offer ML-KEM says so rather than marking the host down.
  const untested = checkLiveProfile("cnsa2", [await checkTlsQuick(t, pqOnly, false, true)]);
  assert.match(untested.untested[0].why, /OpenSSL 3\.5/);
  // TLS 1.2 is a gap of its own; SSH needs mlkem1024nistp384-sha384.
  const old = checkLiveProfile("cnsa2", [await checkTlsQuick(t, fakeTls(false, "TLSv1.2"), true, true)]);
  assert.match(old.gaps[0].why, /TLS 1\.3/);
  const ssh = checkLiveProfile("cnsa2", [{ target: "git.example.com:22", kind: "ssh", ok: true, hybrid: true, ssh: { banner: "SSH-2.0-OpenSSH_10.0", kex: ["mlkem768x25519-sha256"], hostKeys: [] }, findings: [] }]);
  assert.match(ssh.gaps[0].why, /post-quantum, but not ML-KEM-1024/);
  assert.match(liveProfileText(p), /shop\.example\.com:443/);
  const dir = mkdtempSync(join(tmpdir(), "qs-tls-cnsa-"));
  const out = join(dir, "r.json");
  assert.equal(await tlsCommand(["shop.example.com", "--profile", "cnsa2", "--format", "json", "--output", out], pqOnly), 0);
  assert.equal(JSON.parse(readFileSync(out, "utf8")).profile.gaps.length, 2);
  assert.equal(await tlsCommand(["shop.example.com", "--profile", "fips", "--output", out], pqOnly), 2);
});

test("cnsa2 profile: RSA-3072 and P-384 are counted as what CNSA 1.0 still accepts", () => {
  const f = (algorithm: string, extra: object) => ({ kind: "crypto", ruleId: "x", title: "", algorithm, primitive: "signature", risk: "quantum-vulnerable", severity: "high", file: "a", line: 1, snippet: "", fix: "", ...extra }) as any;
  assert.equal(cnsa1Interim(f("RSA", { keySize: 3072 })), true);
  assert.equal(cnsa1Interim(f("RSA", { keySize: 2048 })), false);
  assert.equal(cnsa1Interim(f("ECDSA", { curve: "P-384" })), true);
  assert.equal(cnsa1Interim(f("ECDSA", { curve: "P-256" })), false);
  assert.equal(cnsa1Interim(f("Ed25519", {})), false);
  assert.equal(cnsa1Interim(f("DSA", { keySize: 3072 })), false);
  const p = checkProfile("cnsa2", [f("RSA", { keySize: 4096 }), f("RSA", { keySize: 2048 })], []);
  assert.deepEqual([p.findings, p.interim], [2, 1]);
  assert.match(profileText(p), /1 of them uses RSA-3072 or larger/);
});

test("tls: only hostnames are taken, and --require-pq sets the exit code", async () => {
  assert.deepEqual(tlsTargets(["10.0.0.1", "ssh://git.example.com", "a.example.com", "a.example.com:443"]).targets.map((t) => [t.label, t.kind]), [["git.example.com:22", "ssh"], ["a.example.com:443", "tls"]]);
  const dir = mkdtempSync(join(tmpdir(), "qs-tls-"));
  const out = join(dir, "r.json");
  assert.equal(await tlsCommand(["a.example.com", "--format", "json", "--output", out], fakeTls(false)), 0);
  assert.equal(JSON.parse(readFileSync(out, "utf8")).results[0].hybrid, false);
  assert.equal(await tlsCommand(["a.example.com", "--output", out, "--require-pq"], fakeTls(false)), 1);
  assert.equal(await tlsCommand(["a.example.com", "--output", out, "--require-pq"], fakeTls(true)), 0);
  assert.equal(await tlsCommand(["a.example.com", "--format", "cyclonedx", "--output", out], fakeTls(false)), 0);
  const bom = JSON.parse(readFileSync(out, "utf8"));
  assert.ok(bom.components.some((c: { cryptoProperties: { assetType: string } }) => c.cryptoProperties.assetType === "certificate"));
});

test("cbom: certificates and their keys are assets that point at their algorithms", () => {
  const r = scanFiles([{ path: "certs/ec.crt", content: EC_CERT }]);
  const bom = buildCbom(r.findings, { repo: "r", toolVersion: "0" }, r.inventory);
  const by = (t: string) => bom.components.filter((c) => (c.cryptoProperties as { assetType: string }).assetType === t) as unknown as Record<string, any>[];
  const [certC] = by("certificate");
  const [keyC] = by("related-crypto-material");
  const refs = new Set(bom.components.map((c) => c["bom-ref"]));
  assert.equal(certC.cryptoProperties.certificateProperties.subjectName, "CN=ec.example.com");
  assert.equal(certC.cryptoProperties.certificateProperties.subjectPublicKeyRef, keyC["bom-ref"]);
  assert.ok(refs.has(certC.cryptoProperties.certificateProperties.signatureAlgorithmRef));
  assert.ok(refs.has(keyC.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef));
  const alg = by("algorithm").find((c) => c.name === "ECDSA P-256")!;
  assert.deepEqual([alg.cryptoProperties.algorithmProperties.curve, alg.cryptoProperties.algorithmProperties.classicalSecurityLevel], ["P-256", 128]);
  assert.equal(bom.$schema, "http://cyclonedx.org/schema/bom-1.6.schema.json");
  assert.ok(bom.dependencies[0].dependsOn.length >= 3);
});

test("cbom: key exchange derives keys as well as making them", () => {
  const bom = buildCbom(scanFile("a.js", "const e = crypto.createECDH('prime256v1')"), { repo: "r", toolVersion: "0" });
  assert.deepEqual((bom.components[0].cryptoProperties as any).algorithmProperties.cryptoFunctions, ["keygen", "keyderive"]);
});

test("baseline: more than the earlier CBOM is an increase; fewer is shown as progress", () => {
  const before = scanFiles([{ path: "a.py", content: "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nh = hashlib.md5(password)" }]);
  const base = readBaseline(JSON.stringify(buildCbom(before.findings, { repo: "r", toolVersion: "0" }, before.inventory)));
  const after = scanFiles([{ path: "a.py", content: "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nk2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nx = createECDH" }, { path: "b.js", content: "const e = crypto.createECDH('prime256v1')" }]);
  const d = compareBaseline(base, after.findings, after.inventory);
  assert.deepEqual(d.up, [{ name: "ECDH P-256", before: 0, after: 1 }, { name: "RSA-2048", before: 1, after: 2 }]);
  assert.deepEqual(d.down, [{ name: "MD5", before: 1, after: 0 }]);
  // The --format json report works as a baseline too.
  assert.equal(readBaseline(JSON.stringify({ findings: before.findings })).get("RSA-2048")?.count, 1);
  assert.throws(() => readBaseline("{}"), /isn't a Benthic/);
});

test("files: UTF-16 text is read, and committed CBOM and SARIF reports aren't scanned", () => {
  const src = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)";
  const le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(src, "utf16le")]);
  assert.equal(decodeText(le), src);
  assert.equal(scanFile("a.py", decodeText(le)).length, 1);
  const cbom = JSON.stringify(buildCbom(scanFile("a.py", src), { repo: "r", toolVersion: "0" }), null, 2) + '\n{"kty": "EC"}';
  assert.equal(scanFiles([{ path: "cbom.json", content: cbom }]).findings.length, 0);
  const sarif = JSON.stringify({ $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs: [{ results: [{ message: { text: '"kty": "RSA"' } }] }] });
  assert.equal(scanFiles([{ path: "results.sarif", content: sarif }]).findings.length, 0);
});

test("ssh: the quick check reads what the server offers and flags no quantum-safe option", async () => {
  const offer = (kex: string[]) => async () => ({ banner: "SSH-2.0-OpenSSH_9.6", kex, hostKeys: ["ssh-ed25519", "rsa-sha2-512"], ciphers: ["aes256-gcm@openssh.com"], macs: ["hmac-sha2-256-etm@openssh.com"] });
  const t = tlsTargets(["ssh://git.example.com"]).targets[0];
  const old = await checkSshQuick(t, offer(["curve25519-sha256", "ecdh-sha2-nistp256", "kex-strict-s-v00@openssh.com"]));
  assert.equal(old.hybrid, false);
  assert.deepEqual(old.findings.map((f) => f.ruleId), ["ssh-kex", "ssh-host-key"]);
  const pq = await checkSshQuick(t, offer(["mlkem768x25519-sha256", "curve25519-sha256"]));
  assert.equal(pq.hybrid, true);
  assert.equal(pq.keyExchange, "mlkem768x25519-sha256");
  assert.ok(!pq.findings.some((f) => f.ruleId === "ssh-kex"));
  const down = await checkSshQuick(t, async () => ({ error: "timeout" as const, message: "timed out" }));
  assert.equal(down.ok, false);
  assert.match(tlsText([old, pq, down]), /ssh:\/\/git\.example\.com:22[\s\S]*no quantum-safe option[\s\S]*quantum-safe hybrid offered[\s\S]*Couldn't connect: timed out/);
});

test("comments: a note after the code is not code, and quoted # and // stay", () => {
  assert.equal(stripTrailingComment('token = jwt.encode(p, k, algorithm="HS256")  # was RS256', "app.py"), 'token = jwt.encode(p, k, algorithm="HS256")');
  assert.equal(stripTrailingComment('color: "#fff" # RSA', "a.yaml"), 'color: "#fff"');
  assert.equal(stripTrailingComment("url = http://x.example/#frag", "a.toml"), "url = http://x.example/#frag");
  assert.equal(stripTrailingComment('const u = "https://a.example"; // uses RSA', "a.ts"), 'const u = "https://a.example";');
  assert.equal(stripTrailingComment("const k = /* RSA-2048 */ makeKey();", "a.ts"), "const k =   makeKey();");
  assert.equal(stripTrailingComment("x = a // b  # integer division", "a.py"), "x = a // b");
  assert.equal(stripTrailingComment('{"alg": "RS256"} // not JSON', "a.json"), '{"alg": "RS256"} // not JSON');
  assert.deepEqual(scanFile("app.py", 'token = jwt.encode(p, k, algorithm="HS256")  # was RS256\nsig = key.sign(m, padding.PSS(mgf), h)  # TODO: ML-DSA\n').map((f) => [f.line, f.algorithm]), [[2, "RSA signature"]]);
  // A plan in a comment is not post-quantum use.
  assert.deepEqual(scanFiles([{ path: "kex.py", content: "kex = x25519()  # move to ML-KEM-768\n" }]).pqc, []);
});

test("dependencies: encryption libraries in manifests are listed, runtime ones only", () => {
  const pkg = JSON.stringify({ dependencies: { jsonwebtoken: "^9.0.2", "@noble/post-quantum": "0.2.1", express: "^4" }, devDependencies: { "node-forge": "1.3.1" } }, null, 2);
  assert.deepEqual(findLibraries("package.json", pkg).map((l) => [l.name, l.risk, l.line]), [["jsonwebtoken", "quantum-vulnerable", 3], ["@noble/post-quantum", "quantum-safe", 4]]);
  assert.deepEqual(findLibraries("requirements.txt", "cryptography==43.0.1  # TLS\nPyJWT>=2.8\n-r base.txt\nrequests\n").map((l) => [l.name, l.version ?? null]), [["cryptography", "43.0.1"], ["PyJWT", null]]);
  assert.deepEqual(findLibraries("pyproject.toml", '[project]\nname = "x"\ndependencies = [\n  "pynacl>=1.5",\n  "httpx",\n]\n[tool.other]\nrsa = "1"\n').map((l) => l.name), ["pynacl"]);
  assert.deepEqual(findLibraries("go.mod", "module x\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgithub.com/cloudflare/circl v1.5.0 // indirect\n)\n").map((l) => [l.name, l.risk]), [["github.com/golang-jwt/jwt/v5", "quantum-vulnerable"], ["github.com/cloudflare/circl", "mixed"]]);
  assert.deepEqual(findLibraries("svc/pom.xml", "<project><dependencies>\n<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.79</version></dependency>\n<dependency><groupId>com.nimbusds</groupId><artifactId>nimbus-jose-jwt</artifactId><scope>test</scope></dependency>\n</dependencies></project>").map((l) => [l.name, l.line]), [["org.bouncycastle:bcprov-jdk18on", 2]]);
  assert.deepEqual(findLibraries("Cargo.toml", '[dependencies]\nring = "0.17"\nml-kem = { version = "0.2.1" }\n[dev-dependencies]\nrsa = "0.9"\n').map((l) => [l.name, l.version]), [["ring", "0.17"], ["ml-kem", "0.2.1"]]);
  assert.deepEqual(findLibraries("Gemfile", "gem 'jwt', '~> 2.8'\ngem 'rails'\n").map((l) => l.name), ["jwt"]);
  assert.deepEqual(findLibraries("composer.json", '{"require": {"firebase/php-jwt": "^6.0"}}').map((l) => l.name), ["firebase/php-jwt"]);
  assert.deepEqual(findLibraries("api/Api.csproj", '<PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="8.0.1" />').map((l) => [l.name, l.version]), [["System.IdentityModel.Tokens.Jwt", "8.0.1"]]);
  assert.equal(purlOf(findLibraries("package.json", pkg)[1]), "pkg:npm/%40noble/post-quantum@0.2.1");
  assert.equal(purlOf(findLibraries("package.json", pkg)[0]), "pkg:npm/jsonwebtoken");
});

test("dependencies: libraries reach the CBOM as library components and never change the grade", () => {
  const pkg = JSON.stringify({ dependencies: { jsonwebtoken: "9.0.2" } }, null, 2);
  const withLib = scanFiles([{ path: "package.json", content: pkg }]);
  assert.equal(withLib.findings.length, 0);
  const bom = buildCbom(withLib.findings, { repo: "x", toolVersion: "0" }, withLib.inventory, withLib.libraries);
  const lib = bom.components.find((c) => (c as { type: string }).type === "library") as unknown as { purl: string; version: string; properties: { name: string; value: string }[] };
  assert.equal(lib.purl, "pkg:npm/jsonwebtoken@9.0.2");
  assert.equal(lib.version, "9.0.2");
  assert.ok(lib.properties.some((p) => p.name === "hardkeel:risk" && p.value === "quantum-vulnerable"));
});

test("wallet addresses: listed in the inventory to check, not as findings", () => {
  const yaml = 'treasury_address: "0x52908400098527886E0F7030069857D2E4169EE7"\nzero_address: "0x0000000000000000000000000000000000000000"\ncommit_sha: "0x52908400098527886E0F7030069857D2E4169EE7"\nlabel: "0x52908400098527886E0F7030069857D2E4169EE7"\n';
  const r = scanFiles([{ path: "deploy/config.yaml", content: yaml }]);
  assert.equal(r.findings.length, 0);
  assert.deepEqual(r.inventory.map((i) => [i.line, i.algorithm, i.risk]), [[1, "Ethereum address (secp256k1)", "check"]]);
  const sol = scanFiles([{ path: "src/Vault.sol", content: "address constant OWNER = 0x52908400098527886E0F7030069857D2E4169EE7;\n" }]);
  assert.equal(sol.inventory[0]?.algorithm, "Ethereum address (secp256k1)");
});

test("profile: CNSA 2.0 lists what the suite rules out, and --fail-on profile uses it", () => {
  const files = [{ path: "enc.py", content: 'h = hashlib.sha256(data)\nh2 = hashlib.sha384(data)\nkem = "ML-KEM-768"\nkem2 = "ML-KEM-1024"\nsig = "ML-DSA-87"\nslh = "SLH-DSA-SHA2-128s"\n' }];
  const r = scanFiles(files);
  const p = checkProfile("cnsa2", r.findings, r.inventory);
  assert.deepEqual(p.gaps.map((g) => g.algorithm).sort(), ["ML-KEM-768", "SHA-256", "SLH-DSA-SHA2-128"]);
  assert.equal(p.findings, 0);
  assert.match(profileText(p), /ML-KEM-1024/);
  const dir = mkdtempSync(join(tmpdir(), "qs-prof-"));
  writeFileSync(join(dir, "enc.py"), files[0].content);
  assert.equal(scanCommand([dir, "--offline", "--quiet", "--profile", "cnsa2", "--fail-on", "profile", "--output", join(dir, "out.txt")]).code, 1);
  assert.equal(scanCommand([dir, "--offline", "--quiet", "--fail-on", "profile", "--output", join(dir, "out.txt")]).code, 2);
  assert.equal(scanCommand([dir, "--offline", "--quiet", "--profile", "fips", "--output", join(dir, "out.txt")]).code, 2);
});
