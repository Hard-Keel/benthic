// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Container images from a registry, encryption built into programs, and Java keystores. The registry
// here is a small server on this machine; nothing is pulled from the internet.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { imageScanInput, loadImage, makeTar } from "../src/image.ts";
import { binaryFormat, embeddedLibraries, readKeystore } from "../src/native.ts";
import { pemKeyTypes, pgpKeyTypes } from "../src/der.ts";
import { findCredential, loadFromRegistry, looksLikeImageRef, parseImageRef } from "../src/registry.ts";
import { run } from "../src/cli.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "qs-containers-test-"));
const ELF = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]);
const program = (...texts: string[]) => Buffer.concat([ELF, Buffer.alloc(600 * 1024), ...texts.flatMap((t) => [Buffer.from(t, "latin1"), Buffer.alloc(64)])]);

const pem = readFileSync(new URL("../fixtures/cbom/ec.crt", import.meta.url), "utf8");
const CERT = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");

/** A JKS keystore: one private key entry with its certificate chain, one trusted certificate. */
function jks(): Buffer {
  const u16 = (n: number) => Buffer.from([n >> 8, n & 0xff]);
  const u32 = (n: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  const utf = (s: string) => Buffer.concat([u16(Buffer.byteLength(s)), Buffer.from(s)]);
  const cert = Buffer.concat([utf("X.509"), u32(CERT.length), CERT]);
  const key = Buffer.alloc(48, 7); // stands in for the encrypted key
  return Buffer.concat([
    u32(0xfeedfeed), u32(2), u32(2),
    u32(1), utf("server"), Buffer.alloc(8), u32(key.length), key, u32(1), cert,
    u32(2), utf("partner-ca"), Buffer.alloc(8), cert,
    Buffer.alloc(20), // the keystore's integrity hash
  ]);
}

/** The start of a PKCS #12 file: version 3, then pkcs7-data. */
const P12 = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30, 0x82, 0x00, 0xf0, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]), Buffer.alloc(240)]);

test("image names: registries, Docker Hub's short names, tags and digests", () => {
  assert.deepEqual(parseImageRef("nginx"), { display: "nginx", registry: "docker.io", host: "registry-1.docker.io", repository: "library/nginx", tag: "latest" });
  assert.equal(parseImageRef("bitnami/redis:7.4")?.repository, "bitnami/redis");
  const g = parseImageRef(`docker://ghcr.io/org/app@sha256:${"a".repeat(64)}`)!;
  assert.deepEqual([g.registry, g.repository, g.tag, g.digest], ["ghcr.io", "org/app", undefined, `sha256:${"a".repeat(64)}`]);
  assert.deepEqual([parseImageRef("localhost:5000/shop/api:1.4")?.host, parseImageRef("localhost:5000/shop/api:1.4")?.tag], ["localhost:5000", "1.4"]);
  assert.equal(parseImageRef("Has Spaces"), null);
  assert.equal(parseImageRef("app@sha256:short"), null);
  assert.ok(looksLikeImageRef("nginx:1.27"));
  assert.ok(!looksLikeImageRef("./api.tar") && !looksLikeImageRef("api.tar") && !looksLikeImageRef("/var/images/rootfs"));
});

test("credentials: podman's file first, then docker's, then its helpers; never a password in the source", () => {
  const home = tmp();
  const ref = parseImageRef("ghcr.io/org/app:1")!;
  assert.equal(findCredential(ref, { env: {}, home, helper: () => null }), undefined);
  mkdirSync(join(home, ".docker"));
  writeFileSync(join(home, ".docker", "config.json"), JSON.stringify({ auths: { "ghcr.io": { auth: Buffer.from("bot:docker-secret").toString("base64") } } }));
  assert.deepEqual(findCredential(ref, { env: {}, home }), { username: "bot", password: "docker-secret", source: "docker's config" });
  mkdirSync(join(home, ".config", "containers"), { recursive: true });
  writeFileSync(join(home, ".config", "containers", "auth.json"), JSON.stringify({ auths: { "ghcr.io/org": { auth: Buffer.from("pod:podman-secret").toString("base64") } } }));
  assert.equal(findCredential(ref, { env: {}, home })?.username, "pod", "a per-repository podman entry");
  // A helper for one registry, and an identity token.
  const h2 = tmp();
  mkdirSync(join(h2, "d"));
  writeFileSync(join(h2, "d", "config.json"), JSON.stringify({ auths: { "myreg.azurecr.io": {} }, credHelpers: { "myreg.azurecr.io": "acr-env" } }));
  const asked: string[] = [];
  const c = findCredential(parseImageRef("myreg.azurecr.io/app")!, { env: { DOCKER_CONFIG: join(h2, "d") }, home: h2, helper: (name, server) => (asked.push(`${name} ${server}`), JSON.stringify({ Username: "<token>", Secret: "refresh" })) });
  assert.deepEqual(asked, ["acr-env myreg.azurecr.io"]);
  assert.deepEqual(c, { identityToken: "refresh", source: "docker-credential-acr-env" });
  assert.ok(!JSON.stringify(c?.source).includes("refresh"));
});

test("built-in encryption libraries are found by their version text", () => {
  assert.equal(binaryFormat(ELF), "elf");
  assert.equal(binaryFormat(Buffer.from("MZ\x90\x00", "latin1")), "pe");
  assert.equal(binaryFormat(Buffer.from("#!/bin/sh\n")), null);
  const libs = embeddedLibraries(program("OpenSSL error: bad thing", "OpenSSL 1.1.1w  11 Sep 2023", 'OPENSSLDIR: "/usr/local/ssl"', "ring_core_0_17_8_bn_mul_mont"));
  assert.deepEqual(libs.map((l) => [l.product, l.version]), [["OpenSSL", "1.1.1w"], ["ring (Rust)", "0.17.8"]]);
  // AWS-LC prints an OpenSSL-compatible version too; only AWS-LC is reported.
  assert.deepEqual(embeddedLibraries(program("OpenSSL 1.1.1 (compatible; AWS-LC 1.48.2)", "OpenSSL 1.1.1  11 Sep 2018")).map((l) => l.product), ["AWS-LC"]);
  assert.deepEqual(embeddedLibraries(program("Mbed TLS 3.6.2")).map((l) => [l.product, l.version]), [["Mbed TLS", "3.6.2"]]);
  assert.deepEqual(embeddedLibraries(program("a program that talks about OpenSSL 3 in its help")), []);
  // nginx links to the system's libssl but prints the version it was built against: not a copy of its own.
  assert.deepEqual(embeddedLibraries(program("libssl.so.3", "libcrypto.so.3", "built with OpenSSL 3.3.3 11 Feb 2025", 'OPENSSLDIR: "/etc/ssl"'), "usr/sbin/nginx"), []);
  assert.deepEqual(embeddedLibraries(program("OpenSSL 3.3.3 11 Feb 2025"), "usr/bin/tool"), [], "version text with none of the library's own code");
  // The library itself names its own file and libcrypto: still a copy.
  assert.equal(embeddedLibraries(program("libcrypto.so.3", "OpenSSL 3.0.13 30 Jan 2024", 'OPENSSLDIR: "/opt/ssl"'), "opt/app/lib/libcrypto.so.3")[0]?.version, "3.0.13");
});

test("Java keystores: private key entries and the certificates stored with them; PKCS #12 recognized", () => {
  const ks = readKeystore(jks())!;
  assert.equal(ks.format, "JKS");
  assert.deepEqual(ks.entries.map((e) => [e.alias, e.kind, e.certificates.length]), [["server", "private-key", 1], ["partner-ca", "trusted-certificate", 1]]);
  assert.equal(ks.entries[0].certificates[0].key?.algorithm, "EC");
  assert.equal(ks.sealed, false);
  assert.deepEqual(readKeystore(P12), { format: "PKCS12", entries: [], sealed: true });
  assert.equal(readKeystore(Buffer.from("not a keystore at all, just text")), null);
  // Cut short: what was read is kept.
  assert.equal(readKeystore(jks().subarray(0, 60))?.sealed, true);
});

/** An OpenPGP keyring: a v4 RSA 4096 key, its user ID, a v4 Ed25519 key and a v6 ML-DSA-87+Ed448 key. */
function keyring(): Buffer {
  const time = [0x65, 0, 0, 0];
  const rsa = Buffer.from([4, ...time, 1, 0x10, 0x00, ...Buffer.alloc(512, 0xc3), 0, 17, 1, 0, 1]);
  const uid = Buffer.from("Example Archive Signing Key");
  const ed = Buffer.from([4, ...time, 22, 9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01, 1, 7, 0x40, ...Buffer.alloc(32, 1)]);
  const pq = Buffer.from([6, ...time, 31, 0, 0, 0, 8, ...Buffer.alloc(8, 2)]);
  return Buffer.concat([
    Buffer.from([0x99, rsa.length >> 8, rsa.length & 0xff]), rsa, // old-style header, two-byte length
    Buffer.from([0xcd, uid.length]), uid,
    Buffer.from([0xc6, ed.length]), ed,
    Buffer.from([0xc6, pq.length]), pq,
  ]);
}
const SPKI = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString();

test("package signing keys: PEM and OpenPGP, binary or armored, by type and size", () => {
  assert.deepEqual(pgpKeyTypes(keyring()), ["RSA 4096", "EdDSA Ed25519", "ML-DSA-87+Ed448"]);
  const armored = `-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: archive key\n\n${keyring().toString("base64").replace(/.{64}/g, "$&\n")}\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n`;
  assert.deepEqual(pgpKeyTypes(Buffer.from(armored)), ["RSA 4096", "EdDSA Ed25519", "ML-DSA-87+Ed448"]);
  assert.deepEqual(pemKeyTypes(SPKI), ["RSA 2048"]);
  assert.deepEqual(pgpKeyTypes(Buffer.from("not a keyring")), []);
});

function appLayer(): Buffer {
  return makeTar([
    { name: "etc/os-release", data: 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n' },
    { name: "usr/local/bin/gateway", data: program("OpenSSL 1.1.1w  11 Sep 2023", 'OPENSSLDIR: "/usr/local/ssl"'), mode: 0o755 },
    { name: "usr/local/bin/proxy", data: program("libssl.so.3", "OpenSSL 3.0.15 3 Sep 2024", 'OPENSSLDIR: "/usr/lib/ssl"'), mode: 0o755 }, // linked to the system's
    { name: "usr/local/lib/libcrypto.so.3", data: program("libcrypto.so.3", "OpenSSL 3.0.13 30 Jan 2024", 'OPENSSLDIR: "/usr/local/ssl"'), mode: 0o644 },
    { name: "usr/lib/x86_64-linux-gnu/libssl.so.3", data: program("OpenSSL 3.0.15 3 Sep 2024"), mode: 0o644 }, // the system's, from its package
    { name: "opt/app/conf/server.jks", data: jks() },
    { name: "opt/app/conf/client.p12", data: P12 },
    { name: "usr/lib/jvm/java-17/lib/security/cacerts", data: jks() }, // the JVM's trust store: skipped
    { name: "etc/apt/trusted.gpg.d/debian-archive.gpg", data: keyring() },
    { name: "etc/apk/keys/vendor.rsa.pub", data: SPKI },
  ]);
}

test("an image with OpenSSL built in, a hand-built libcrypto and keystores", async () => {
  const dir = tmp();
  mkdirSync(join(dir, "blobs/sha256"), { recursive: true });
  const put = (b: Buffer) => {
    const h = createHash("sha256").update(b).digest("hex");
    writeFileSync(join(dir, "blobs/sha256", h), b);
    return { digest: `sha256:${h}`, size: b.length };
  };
  const l = put(gzipSync(appLayer()));
  const c = put(Buffer.from(JSON.stringify({ os: "linux", architecture: "amd64", config: {}, history: [] })));
  const m = put(Buffer.from(JSON.stringify({ schemaVersion: 2, config: c, layers: [{ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", ...l }] })));
  writeFileSync(join(dir, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}');
  writeFileSync(join(dir, "index.json"), JSON.stringify({ schemaVersion: 2, manifests: [m] }));
  const input = imageScanInput(await loadImage(dir), dir);
  assert.deepEqual(input.summary.builtIn.map((b) => [b.path, b.product, b.version, b.risk]), [
    ["usr/local/bin/gateway", "OpenSSL", "1.1.1w", "quantum-vulnerable"],
    ["usr/local/lib/libcrypto.so.3", "OpenSSL", "3.0.13", "quantum-vulnerable"],
  ]);
  assert.ok(input.libraries.some((x) => x.ecosystem === "generic" && x.name === "openssl" && x.version === "1.1.1w" && x.file === "usr/local/bin/gateway"));
  assert.deepEqual(input.summary.keystores.map((k) => [k.path, k.format, k.privateKeys]), [["opt/app/conf/server.jks", "JKS", 1], ["opt/app/conf/client.p12", "PKCS12", 0]]);
  const f = input.findings.map((x) => `${x.file} ${x.ruleId} ${x.algorithm}`);
  assert.ok(f.includes("opt/app/conf/server.jks image-keystore JKS keystore"), f.join("\n"));
  assert.ok(f.includes("opt/app/conf/client.p12 image-keystore PKCS12 keystore"));
  assert.equal(f.filter((x) => x.startsWith("opt/app/conf/server.jks pem-certificate ECDSA")).length, 1, "the same certificate twice is reported once");
  assert.ok(!f.some((x) => x.includes("cacerts")));
  // The distribution's signing keys are counted in the summary, not reported one by one.
  assert.deepEqual(input.summary.signingKeys, { "RSA 4096": 1, "EdDSA Ed25519": 1, "ML-DSA-87+Ed448": 1, "RSA 2048": 1 });
  assert.ok(!f.some((x) => /trusted\.gpg|apk\/keys/.test(x)), f.join("\n"));
});

/** A registry on this machine that wants a token, which it hands out for the right login only. */
function fakeRegistry(blobs: Map<string, Buffer>, manifests: Map<string, { type: string; body: Buffer }>) {
  const hits: string[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://x");
    hits.push(`${req.method} ${url.pathname}`);
    const port = (server.address() as { port: number }).port;
    if (url.pathname === "/token") {
      const ok = req.headers.authorization === `Basic ${Buffer.from("ci:s3cret").toString("base64")}` && url.searchParams.get("scope") === "repository:shop/api:pull";
      res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
      return res.end(ok ? JSON.stringify({ token: "pull-token" }) : "{}");
    }
    if (req.method !== "GET") {
      res.writeHead(405);
      return res.end();
    }
    if (req.headers.authorization !== "Bearer pull-token") {
      res.writeHead(401, { "www-authenticate": `Bearer realm="http://127.0.0.1:${port}/token",service="test-registry"` });
      return res.end();
    }
    const m = url.pathname.match(/^\/v2\/shop\/api\/(manifests|blobs)\/(.+)$/);
    const item = m && (m[1] === "manifests" ? manifests.get(m[2]) : blobs.has(m[2]) ? { type: "application/octet-stream", body: blobs.get(m[2])! } : undefined);
    if (!item) {
      res.writeHead(404);
      return res.end();
    }
    res.writeHead(200, { "content-type": item.type });
    res.end(item.body);
  });
  return { server, hits };
}

test("pull from a registry with the login on this machine, read-only, and cache layers by digest", async (t) => {
  const blobs = new Map<string, Buffer>();
  const manifests = new Map<string, { type: string; body: Buffer }>();
  const blob = (b: Buffer) => {
    const d = `sha256:${createHash("sha256").update(b).digest("hex")}`;
    blobs.set(d, b);
    return { digest: d, size: b.length };
  };
  const layer = blob(gzipSync(appLayer()));
  const cfg = blob(Buffer.from(JSON.stringify({ os: "linux", architecture: "amd64", config: { Env: ["TLS_KEYSTORE_PASSWORD=Xk82mQ7pLw4zRt9v"] }, history: [] })));
  const manifest = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json", config: cfg, layers: [{ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", ...layer }] }));
  const mDigest = `sha256:${createHash("sha256").update(manifest).digest("hex")}`;
  manifests.set(mDigest, { type: "application/vnd.oci.image.manifest.v1+json", body: manifest });
  const index = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests: [{ mediaType: "application/vnd.oci.image.manifest.v1+json", digest: mDigest, size: manifest.length, platform: { os: "linux", architecture: "amd64" } }, { mediaType: "application/vnd.oci.image.manifest.v1+json", digest: `sha256:${"b".repeat(64)}`, size: 1, platform: { os: "linux", architecture: "arm64" } }] }));
  manifests.set("1.4", { type: "application/vnd.oci.image.index.v1+json", body: index });

  const { server, hits } = fakeRegistry(blobs, manifests);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = (server.address() as { port: number }).port;
  const home = tmp();
  mkdirSync(join(home, ".docker"));
  writeFileSync(join(home, ".docker", "config.json"), JSON.stringify({ auths: { [`127.0.0.1:${port}`]: { auth: Buffer.from("ci:s3cret").toString("base64") } } }));
  const cacheDir = tmp();
  const before = process.env.QUANTUM_SCAN_CACHE;
  process.env.QUANTUM_SCAN_CACHE = cacheDir;
  t.after(() => {
    if (before === undefined) delete process.env.QUANTUM_SCAN_CACHE;
    else process.env.QUANTUM_SCAN_CACHE = before;
  });
  const ref = `127.0.0.1:${port}/shop/api:1.4`;
  const cache = { scanner: "test", enabled: true };

  const img = await loadFromRegistry(ref, { cache, credentials: { env: {}, home } });
  assert.equal(img.format, "registry");
  assert.equal(img.platform, "linux/amd64");
  assert.equal(img.cachedLayers, undefined);
  assert.match(img.notes.join(" "), /with the credentials from docker's config; image digest sha256:/);
  assert.match(img.notes.join(" "), /2 platforms/);
  const input = imageScanInput(img, ref);
  assert.deepEqual(input.summary.builtIn.map((b) => b.version), ["1.1.1w", "3.0.13"]);
  assert.ok(hits.every((h) => h.startsWith("GET ")), "nothing but reads");
  assert.ok(!JSON.stringify(input).includes("s3cret"));

  // The second pull reads the layer from the cache and fetches only the manifest and config.
  hits.length = 0;
  const again = await loadFromRegistry(ref, { cache, credentials: { env: {}, home } });
  assert.equal(again.cachedLayers, 1);
  assert.ok(!hits.includes(`GET /v2/shop/api/blobs/${layer.digest}`), hits.join("\n"));
  assert.deepEqual(imageScanInput(again, ref).summary.builtIn.map((b) => b.version), ["1.1.1w", "3.0.13"]);

  // Without the login: refused, with a plain next step.
  await assert.rejects(loadFromRegistry(ref, { cache, credentials: { env: {}, home: tmp() } }), /refused to let this scan read shop\/api without credentials\. Log in first/);
  // No arm64 build of this tag behind the index... the one listed is missing.
  await assert.rejects(loadFromRegistry(ref, { platform: "linux/s390x", cache, credentials: { env: {}, home } }), /has no linux\/s390x image\. It has: linux\/amd64, linux\/arm64/);
  // A layer whose bytes don't match its digest is refused, and not cached.
  blobs.set(layer.digest, gzipSync(makeTar([{ name: "etc/os-release", data: "ID=evil\n" }])));
  await assert.rejects(loadFromRegistry(ref, { cache: { scanner: "test-2", enabled: true }, credentials: { env: {}, home } }), /don't match its digest/);

  // The image command takes a registry name too.
  blobs.set(layer.digest, gzipSync(appLayer()));
  const logs: string[] = [];
  const orig = console.log;
  console.log = (s: string) => logs.push(String(s));
  const dockerConfig = process.env.DOCKER_CONFIG;
  process.env.DOCKER_CONFIG = join(home, ".docker");
  let code: number;
  try {
    code = await run(["image", ref, "--offline", "--format", "json", "--no-cache"], { send: async () => true });
  } finally {
    console.log = orig;
    if (dockerConfig === undefined) delete process.env.DOCKER_CONFIG;
    else process.env.DOCKER_CONFIG = dockerConfig;
  }
  assert.equal(code, 1);
  const out = JSON.parse(logs.join("\n"));
  assert.equal(out.image.format, "registry");
  assert.ok(out.findings.some((x: { ruleId: string }) => x.ruleId === "image-keystore"));
  assert.ok(out.libraries.some((x: { ecosystem: string; name: string }) => x.ecosystem === "generic" && x.name === "openssl"));
  assert.ok(out.findings.some((x: { kind: string; file: string }) => x.kind === "secret" && x.file === "image-config/Dockerfile"), "the keystore password in ENV");
});
