// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Container images: archives built here byte by byte, so nothing is pulled and nothing runs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import * as zlib from "node:zlib";
import { apkPackages, configAsDockerfile, dpkgPackages, goBuildInfo, imageScanInput, judgeGo, judgePackage, loadImage, makeTar, readTar, upstreamVersion } from "../src/image.ts";
import { run } from "../src/cli.ts";
import { buildCbom } from "../src/cbom.ts";

function sshRsaPub(bits: number): string {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  const jwk = publicKey.export({ format: "jwk" }) as { n: string; e: string };
  const mpint = (b64: string) => {
    let b = Buffer.from(b64, "base64url");
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return b;
  };
  const str = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, 0].map((_, i) => (b.length >>> (24 - 8 * i)) & 0xff)), b]);
  const blob = Buffer.concat([str(Buffer.from("ssh-rsa")), str(mpint(jwk.e)), str(mpint(jwk.n))]);
  return `ssh-rsa ${blob.toString("base64")} root@build\n`;
}

/** A tiny stand-in for a Go program: an ELF start and the build information block Go writes. */
function fakeGoBinary(goVersion: string, deps: [string, string][]): Buffer {
  const head = Buffer.alloc(32);
  Buffer.from("\xff Go buildinf:", "latin1").copy(head, 0);
  head[14] = 8;
  head[15] = 2;
  const mod = "0".repeat(16) + `path\texample.com/app\nmod\texample.com/app\t(devel)\t\n` + deps.map(([n, v]) => `dep\t${n}\t${v}\th1:abc=\n`).join("") + "1".repeat(16);
  const varint = (n: number) => {
    const out: number[] = [];
    while (n >= 0x80) {
      out.push((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    out.push(n);
    return Buffer.from(out);
  };
  const body = Buffer.concat([head, varint(goVersion.length), Buffer.from(goVersion), varint(Buffer.byteLength(mod)), Buffer.from(mod)]);
  const elf = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);
  return Buffer.concat([elf, Buffer.alloc(600 * 1024), body]);
}

const DPKG = `Package: openssl
Status: install ok installed
Version: 3.0.15-1~deb12u1

Package: libssl3
Status: install ok installed
Version: 3.0.15-1~deb12u1

Package: openssh-server
Status: install ok installed
Version: 1:9.2p1-2+deb12u3

Package: openjdk-17-jre-headless
Status: install ok installed
Version: 17.0.12+7-2~deb12u1

Package: curl
Status: install ok installed
Version: 7.88.1-10+deb12u7

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0
`;

const FAKE_PRIVATE = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";

function layer1(): Buffer {
  return makeTar([
    { name: "etc/", type: "5" },
    { name: "usr/lib/os-release", data: 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\n' },
    { name: "etc/os-release", type: "2", linkname: "../usr/lib/os-release" },
    { name: "var/lib/dpkg/status", data: DPKG },
    { name: "etc/ssh/sshd_config", data: "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n" },
    { name: "etc/ssh/ssh_host_rsa_key.pub", data: sshRsaPub(1024) },
    { name: "etc/ssh/ssh_host_ed25519_key", data: FAKE_PRIVATE, mode: 0o600 },
    { name: "etc/ssl/certs/ca-certificates.crt", data: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".repeat(3) },
    { name: "app/server.py", data: "from cryptography.hazmat.primitives.asymmetric import rsa\nKEY_BITS = 1024\nkey = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n" },
    { name: "app/old.py", data: "import hashlib\ndef check_password(p):\n    return hashlib.md5(p.encode()).hexdigest()\n" },
    { name: "app/node_modules/jsonwebtoken/package.json", data: '{"name":"jsonwebtoken","version":"9.0.2"}' },
    { name: "usr/lib/python3/dist-packages/cryptography-38.0.4.dist-info/METADATA", data: "Metadata-Version: 2.1\nName: cryptography\nVersion: 38.0.4\n" },
    { name: "usr/lib/x86_64-linux-gnu/libssl.so.3", data: Buffer.alloc(1024), mode: 0o755 },
  ]);
}

function layer2(): Buffer {
  return makeTar([
    { name: "app/.wh.old.py" },
    { name: "usr/local/bin/api", data: fakeGoBinary("go1.22.3", [["golang.org/x/crypto", "v0.21.0"], ["github.com/golang-jwt/jwt/v5", "v5.2.1"], ["github.com/spf13/cobra", "v1.8.0"]]), mode: 0o755 },
  ]);
}

const CONFIG = {
  architecture: "amd64",
  os: "linux",
  config: { Env: ["PATH=/usr/local/bin:/usr/bin", "DB_PASSWORD=hJ8kQ2mZp4Lw9xVt"], WorkingDir: "/app" },
  history: [{ created_by: "/bin/sh -c #(nop) ADD file:abc in / " }, { created_by: "RUN /bin/sh -c ssh-keygen -t rsa -b 1024 -f /etc/ssh/ssh_host_rsa_key -N '' # buildkit" }, { created_by: "ENV DB_PASSWORD=hJ8kQ2mZp4Lw9xVt" }],
};

function dockerArchive(): Buffer {
  const l1 = layer1();
  const l2 = gzipSync(layer2());
  const cfg = Buffer.from(JSON.stringify(CONFIG));
  return makeTar([
    { name: "blobs/sha256/l1", data: l1 },
    { name: "blobs/sha256/l2", data: l2 },
    { name: "blobs/sha256/cfg", data: cfg },
    { name: "manifest.json", data: JSON.stringify([{ Config: "blobs/sha256/cfg", RepoTags: ["shop/api:1.4"], Layers: ["blobs/sha256/l1", "blobs/sha256/l2"] }]) },
  ]);
}

const tmp = () => mkdtempSync(join(tmpdir(), "qs-image-test-"));

test("tar reading keeps the files asked for, with long names", async () => {
  const long = "a/" + "b".repeat(120) + "/file.txt";
  const tar = makeTar([{ name: "x.txt", data: "hello" }, { name: long, data: "long" }, { name: "skip.bin", data: Buffer.alloc(3000) }]);
  const got: Record<string, string> = {};
  await readTar([tar.subarray(0, 700), tar.subarray(700)], (h) => (h.name.endsWith(".txt") ? "keep" : "skip"), (h, d) => {
    if (d) got[h.name] = d.toString();
  });
  assert.deepEqual(got, { "x.txt": "hello", [long]: "long" });
});

test("system packages: versions read and judged", () => {
  const pkgs = dpkgPackages(DPKG, "var/lib/dpkg/status");
  assert.deepEqual(pkgs.map((p) => p.name), ["openssl", "libssl3", "openssh-server", "openjdk-17-jre-headless", "curl"]);
  assert.equal(upstreamVersion("1:9.2p1-2+deb12u3"), "9.2p1");
  assert.equal(upstreamVersion("3.1.4-r5"), "3.1.4");
  assert.equal(upstreamVersion("3.5.0-1"), "3.5.0");
  assert.equal(judgePackage("libssl3", "3.0.15-1~deb12u1")?.risk, "quantum-vulnerable");
  assert.equal(judgePackage("openssl", "3.5.1-1")?.risk, "mixed");
  assert.equal(judgePackage("openssh-server", "1:8.4p1-5")?.risk, "quantum-vulnerable");
  assert.equal(judgePackage("openssh-server", "1:9.2p1-2")?.risk, "mixed");
  assert.equal(judgePackage("openjdk-25-jre-headless", "25.0.1")?.risk, "mixed");
  assert.equal(judgePackage("curl", "7.88.1"), null);
  const apk = apkPackages("C:Q1abc=\nP:libssl3\nV:3.3.2-r0\n\nP:busybox\nV:1.36.1-r2\n", "lib/apk/db/installed");
  assert.deepEqual(apk.map((p) => [p.name, p.version]), [["libssl3", "3.3.2-r0"], ["busybox", "1.36.1-r2"]]);
});

test("Go programs: version and modules from the build information", () => {
  const go = goBuildInfo(fakeGoBinary("go1.24.1", [["golang.org/x/crypto", "v0.31.0"]]));
  assert.equal(go?.goVersion, "go1.24.1");
  assert.deepEqual(go?.deps, [{ name: "golang.org/x/crypto", version: "v0.31.0" }]);
  assert.equal(judgeGo("go1.24.1").risk, "mixed");
  assert.equal(judgeGo("go1.23.4").risk, "check");
  assert.equal(judgeGo("go1.21.0").risk, "quantum-vulnerable");
  assert.equal(goBuildInfo(Buffer.from("not a program")), null);
});

test("build history reads as a Dockerfile", () => {
  assert.equal(configAsDockerfile({ env: ["A=1"], history: ["/bin/sh -c #(nop)  CMD [\"x\"]", "/bin/sh -c apt-get update", "RUN /bin/sh -c make # buildkit"] }), 'CMD ["x"]\nRUN apt-get update\nRUN /bin/sh -c make\nENV A=1\n');
});

test("a docker save archive: layers, deletions, packages, keys, code and settings", async () => {
  const dir = tmp();
  const file = join(dir, "api.tar");
  writeFileSync(file, dockerArchive());
  const img = await loadImage(file);
  assert.equal(img.format, "docker-archive");
  assert.equal(img.layers, 2);
  assert.equal(img.platform, "linux/amd64");
  assert.equal(img.fs.read("app/old.py"), null, "the second layer deleted it");
  assert.equal(img.fs.files.has("usr/lib/x86_64-linux-gnu/libssl.so.3"), false, "system libraries aren't kept");
  const input = imageScanInput(img, file);
  assert.equal(input.summary.os, "Debian GNU/Linux 12 (bookworm)");
  assert.equal(input.summary.trustedAuthorities, 3);
  assert.deepEqual(input.summary.system.map((p) => [p.product, p.risk]), [["OpenSSL", "quantum-vulnerable"], ["OpenSSL", "quantum-vulnerable"], ["OpenSSH", "mixed"], ["Java 17", "quantum-vulnerable"]]);
  assert.deepEqual(input.summary.goPrograms, [{ path: "usr/local/bin/api", goVersion: "go1.22.3", risk: "quantum-vulnerable" }]);
  const libs = input.libraries.map((l) => `${l.ecosystem}:${l.name}`);
  for (const want of ["deb:openssl", "deb:openssh-server", "golang:stdlib", "golang:golang.org/x/crypto", "golang:github.com/golang-jwt/jwt/v5", "npm:jsonwebtoken", "pypi:cryptography"]) assert.ok(libs.includes(want), want);
  assert.ok(!libs.includes("golang:github.com/spf13/cobra"), "only encryption libraries");
  // The SSH host key and the SSH server settings, checked as on a machine.
  const host = input.findings.map((f) => `${f.ruleId} ${f.file}`);
  assert.ok(host.includes("host-key-small-rsa etc/ssh/ssh_host_rsa_key.pub"), host.join(", "));
  assert.ok(input.findings.some((f) => f.file === "etc/ssh/sshd_config" && f.risk === "weak-now"), "SHA-1 key exchange in sshd_config");
});

test("the image command: report, exit code, JSON and CBOM", async () => {
  const dir = tmp();
  const file = join(dir, "api.tar");
  writeFileSync(file, dockerArchive());
  const logs: string[] = [];
  const orig = console.log;
  console.log = (s: string) => logs.push(String(s));
  let code: number;
  try {
    code = await run(["image", file, "--offline", "--format", "json"], { send: async () => true });
  } finally {
    console.log = orig;
  }
  assert.equal(code, 1, "a private key and RSA-1024 fail the default check");
  const out = JSON.parse(logs.join("\n"));
  assert.equal(out.image.tags[0], "shop/api:1.4");
  const f = out.findings.map((x: { ruleId: string; file: string; line: number; keySize?: number; title: string }) => `${x.file}:${x.line} ${x.ruleId}${x.keySize ? ` ${x.keySize}` : ""}`);
  assert.ok(f.includes("app/server.py:3 py-rsa-generate 1024"), f.join("\n"));
  assert.ok(out.findings.some((x: { kind: string; file: string; title: string }) => x.kind === "secret" && x.file === "etc/ssh/ssh_host_ed25519_key" && /stored in the image/.test(x.title)));
  assert.ok(out.findings.some((x: { kind: string; file: string }) => x.kind === "secret" && x.file === "image-config/Dockerfile"), "ENV password");
  assert.ok(f.some((x: string) => x.startsWith("image-config/Dockerfile:2 ")), "ssh-keygen -b 1024 in the build history");
  assert.ok(!f.some((x: string) => x.startsWith("app/old.py")), "deleted in a later layer");
  // The CBOM lists system packages with purls.
  const cbom = buildCbom(out.findings, { repo: "shop/api:1.4", toolVersion: "test" }, out.inventory, out.libraries);
  const purls = (cbom.components as { purl?: string }[]).map((c) => c.purl).filter(Boolean);
  assert.ok(purls.includes("pkg:deb/debian/openssh-server@1%3A9.2p1-2%2Bdeb12u3"), purls.join("\n"));
  assert.ok(purls.includes("pkg:golang/stdlib@1.22.3"));
});

test("an OCI layout with several platforms and a zstd layer", async (t) => {
  const zstd = (zlib as unknown as { zstdCompressSync?: (b: Buffer) => Buffer }).zstdCompressSync;
  if (!zstd) return t.skip("this Node.js has no zstd");
  const dir = tmp();
  mkdirSync(join(dir, "blobs/sha256"), { recursive: true });
  const put = (b: Buffer) => {
    const h = createHash("sha256").update(b).digest("hex");
    writeFileSync(join(dir, "blobs/sha256", h), b);
    return { digest: `sha256:${h}`, size: b.length };
  };
  const layer = zstd(makeTar([{ name: "lib/apk/db/installed", data: "P:libssl3\nV:3.5.4-r0\n\nP:openssh-server\nV:10.0_p1-r7\n" }, { name: "etc/os-release", data: 'ID=alpine\nPRETTY_NAME="Alpine Linux v3.22"\n' }]));
  const l = put(layer);
  const c = put(Buffer.from(JSON.stringify({ os: "linux", architecture: "arm64", config: {}, history: [] })));
  const arm = put(Buffer.from(JSON.stringify({ schemaVersion: 2, config: { mediaType: "application/vnd.oci.image.config.v1+json", ...c }, layers: [{ mediaType: "application/vnd.oci.image.layer.v1.tar+zstd", ...l }] })));
  const amdLayer = put(gzipSync(makeTar([{ name: "lib/apk/db/installed", data: "P:libssl3\nV:3.5.4-r0\n" }])));
  const amdCfg = put(Buffer.from(JSON.stringify({ os: "linux", architecture: "amd64", config: {}, history: [] })));
  const amd = put(Buffer.from(JSON.stringify({ schemaVersion: 2, config: amdCfg, layers: [amdLayer] })));
  writeFileSync(join(dir, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}');
  writeFileSync(join(dir, "index.json"), JSON.stringify({ schemaVersion: 2, manifests: [{ ...arm, platform: { os: "linux", architecture: "arm64" } }, { ...amd, platform: { os: "linux", architecture: "amd64" } }] }));
  const img = await loadImage(dir);
  assert.equal(img.platform, "linux/amd64", "amd64 is picked when there's a choice");
  assert.match(img.notes.join(" "), /2 platforms/);
  // Only the arm64 image here; it uses zstd.
  writeFileSync(join(dir, "index.json"), JSON.stringify({ schemaVersion: 2, manifests: [{ ...arm, platform: { os: "linux", architecture: "arm64" } }] }));
  const input = imageScanInput(await loadImage(dir), dir);
  assert.deepEqual(input.summary.system.map((p) => [p.product, p.version, p.risk]), [["OpenSSL", "3.5.4-r0", "mixed"], ["OpenSSH", "10.0_p1-r7", "mixed"]]);
  assert.equal(input.libraries[0].namespace, "alpine");
});

test("an unpacked root filesystem, and a plain tar that isn't an image", async () => {
  const dir = tmp();
  mkdirSync(join(dir, "etc/ssh"), { recursive: true });
  mkdirSync(join(dir, "var/lib/dpkg"), { recursive: true });
  writeFileSync(join(dir, "etc/os-release"), "ID=ubuntu\n");
  writeFileSync(join(dir, "var/lib/dpkg/status"), "Package: openssh-server\nStatus: install ok installed\nVersion: 1:8.9p1-3ubuntu0.10\n");
  const input = imageScanInput(await loadImage(dir), dir);
  assert.deepEqual(input.summary.system.map((p) => [p.product, p.risk]), [["OpenSSH", "quantum-vulnerable"]]);
  const plain = join(dir, "plain.tar");
  writeFileSync(plain, makeTar([{ name: "readme.txt", data: "hi" }]));
  await assert.rejects(loadImage(plain), /not a saved image/);
  await assert.rejects(loadImage(join(dir, "nope.tar")), /no such file/);
});
