// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import test from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CHAIN_MAX, chainVerdict, p256Authorities, P256_CUTOFF, signerCurve } from "../src/ca-trust.ts";
import { checkTls, handshake, type HandshakeFn, type WebTarget } from "../src/map-web.ts";
import { checkTlsQuick } from "../src/tls-check.ts";
import { emptyResult } from "../src/map-types.ts";
import { ActivityLog } from "../src/map-activity.ts";

const dir = mkdtempSync(join(tmpdir(), "bca-"));
let n = 0;
interface Made { id: string; pem: string; key: string; x: X509Certificate }
function make(name: string, curve: "prime256v1" | "secp384r1" | "rsa", by?: Made, days = 400): Made {
  const id = join(dir, `c${++n}`);
  const site = Boolean(by) && name.includes(".");
  const newkey = curve === "rsa" ? ["-newkey", "rsa:2048"] : ["-newkey", "ec", "-pkeyopt", `ec_paramgen_curve:${curve}`];
  execFileSync("openssl", ["req", "-new", ...newkey, "-nodes", "-keyout", `${id}.key`, "-out", `${id}.csr`, "-subj", site ? `/CN=${name}` : `/O=Test Trust/CN=${name}`], { stdio: "ignore" });
  writeFileSync(`${id}.ext`, site ? `subjectAltName=DNS:${name}\n` : "basicConstraints=critical,CA:TRUE\n");
  execFileSync("openssl", ["x509", "-req", "-in", `${id}.csr`, ...(by ? ["-CA", `${by.id}.pem`, "-CAkey", `${by.id}.key`, "-set_serial", String(n)] : ["-signkey", `${id}.key`]), "-days", String(days), "-sha384", "-extfile", `${id}.ext`, "-out", `${id}.pem`], { stdio: "ignore" });
  const pem = readFileSync(`${id}.pem`, "utf8");
  return { id, pem, key: readFileSync(`${id}.key`, "utf8"), x: new X509Certificate(pem) };
}

const root = make("Good Root", "secp384r1");
const ca256 = make("Issuer P256", "prime256v1", root);
const ca384 = make("Issuer P384", "secp384r1", root);
const root256 = make("Old Root P256", "prime256v1");
const NOW = Date.parse("2026-12-22T00:00:00Z");

async function served<T>(leaf: Made, chain: Made[], f: (t: WebTarget, hs: HandshakeFn) => Promise<T>, trust: Made[] = [root, root256]): Promise<T> {
  const srv = tls.createServer({ key: leaf.key, cert: [leaf, ...chain].map((c) => c.pem).join("") }, (s) => s.end());
  srv.on("tlsClientError", () => {});
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  try {
    return await f({ host: "127.0.0.1", port, label: "shop.example:443" } as WebTarget, (h, p, o) => handshake(h, p, { ...o, servername: "shop.example", ca: trust.map((c) => c.pem) }));
  } finally {
    srv.close();
  }
}
const mapIds = (leaf: Made, chain: Made[], trust?: Made[]) =>
  served(leaf, chain, async (t, hs) => {
    const res = emptyResult("web");
    await checkTls(t, new ActivityLog(), res, hs, 0, async () => false, false);
    return res.findings.filter((x) => x.ruleId === "web-cert-p256-authority");
  }, trust);

test("a certificate shows what kind of key signed it", () => {
  for (let i = 0; i < 6; i++) {
    assert.equal(signerCurve(new Uint8Array(make("shop.example", "secp384r1", ca256).x.raw)), "P-256");
    assert.equal(signerCurve(new Uint8Array(make("shop.example", "prime256v1", ca384).x.raw)), "P-384");
  }
  assert.equal(signerCurve(new Uint8Array(make("RSA Root", "rsa").x.raw)), null);
  assert.equal(signerCurve(new Uint8Array([0x30, 0x03, 1])), null);
  assert.equal(CHAIN_MAX, 11);
});

test("the authority counts, not the site's own key", () => {
  assert.deepEqual(p256Authorities([make("shop.example", "secp384r1", ca256).x, ca256.x, root.x]), ["Issuer P256, Test Trust"]);
  assert.deepEqual(p256Authorities([make("shop.example", "prime256v1", ca384).x, ca384.x, root.x]), []);
  assert.deepEqual(p256Authorities([root256.x]), []);
});

test("what it says turns on whether the certificate outlives the date", () => {
  const long = [make("shop.example", "secp384r1", ca256, 400).x, ca256.x];
  const ends = Date.parse(long[0].validTo);
  assert.ok(ends > P256_CUTOFF);
  assert.match(chainVerdict(long, NOW)!.title, /will block this site from March 15, 2027/);
  assert.equal(chainVerdict(long, NOW)!.outlives, true);
  assert.match(chainVerdict(long, P256_CUTOFF)!.title, /^Browsers block this site/);
  assert.match(chainVerdict(long, P256_CUTOFF)!.fix, /^Now, replace/);
  const short = [{ subject: "CN=a", issuer: "O=T\nCN=I", raw: long[0].raw, validTo: "Feb  1 00:00:00 2027 GMT" } as unknown as X509Certificate];
  assert.equal(chainVerdict(short, NOW)!.outlives, false);
  assert.match(chainVerdict(short, NOW)!.title, /next certificate has to come from a different authority/);
});

test("benthic map and benthic tls both report it for a site browsers trust today", async () => {
  const leaf = make("shop.example", "secp384r1", ca256);
  const f = await mapIds(leaf, [ca256]);
  assert.deepEqual([f.length, f[0].severity, f[0].risk], [1, "high", "exposed"]);
  assert.match(f[0].title, /Issuer P256, Test Trust/);
  const quick = await served(leaf, [ca256], (t, hs) => checkTlsQuick(t, hs, false));
  assert.ok(quick.findings.some((x) => x.ruleId === "tls-cert-p256-authority"));
  assert.deepEqual(await mapIds(make("shop.example", "prime256v1", ca384), [ca384]), []);
  // Only the root is P-256, and servers don't send the root.
  const under = make("Issuer Under Old Root", "secp384r1", root256);
  assert.match((await mapIds(make("shop.example", "secp384r1", under), [under]))[0].title, /Old Root P256/);
});

test("a private authority isn't part of the change", async () => {
  assert.deepEqual(await mapIds(make("shop.example", "secp384r1", ca256), [ca256], [ca384]), []);
});
