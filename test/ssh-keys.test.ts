// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// SSH keys that sign with a quantum-safe method. Their names often hold "ed25519" too, and that isn't what they rest on.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ActivityLog } from "../src/map-activity.ts";
import { runHost, sshPublicKey, type HostIO } from "../src/map-host.ts";
import { checkSsh, parseTarget, sshFindings, type WebTarget } from "../src/map-web.ts";
import { emptyResult } from "../src/map-types.ts";
import { findProtocols } from "../src/protocols.ts";
import { scanFile } from "../src/scan.ts";
import { PQC_NAMES } from "../src/share.ts";
import { sshQuantumSafeKey, sshVerdict } from "../src/suites.ts";

const SAFE = ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384", "ssh-mldsa-44", "ssh-mldsa-65", "ssh-mldsa-87", "ssh-mldsa44-ed25519-cert", "ssh-mldsa87-p384-cert", "ssh-mldsa44-ed25519-cert-v01@openssh.com"];
const TRIAL = ["ssh-mldsa44-ed25519@openssh.com", "ssh-xmss@openssh.com", "ssh-falcon512", "ssh-rsa3072-falcon512", "ssh-ecdsa-nistp256-dilithium2", "ssh-p256-mldsa-44"];
const BREAKABLE = ["ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com", "ssh-ed448", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "rsa-sha2-512", "rsa-sha2-256-cert-v01@openssh.com", "ssh-rsa", "ssh-dss"];
const BODY = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const offers = (hostKeys: string[]) => ({ kex: ["mlkem768x25519-sha256"], ciphers: ["aes256-gcm@openssh.com"], macs: ["hmac-sha2-256-etm@openssh.com"], hostKeys }) as Parameters<typeof sshFindings>[0];
const hostKeyFindings = (keys: string[]) => sshFindings(offers(keys), "web", "h", true).findings.filter((f) => f.ruleId === "ssh-host-key");

test("each key name is read for what it rests on", () => {
  for (const n of SAFE) {
    assert.equal(sshQuantumSafeKey(n), "standard", n);
    const v = sshVerdict("hostkey", n);
    assert.deepEqual([v.quantum, v.strength], ["safe", "strong"], n);
    assert.equal(/key that signed it/.test(v.why), n.includes("-cert"), n);
  }
  for (const n of TRIAL) {
    assert.equal(sshQuantumSafeKey(n), "trial", n);
    assert.deepEqual([sshVerdict("hostkey", n).quantum, sshVerdict("hostkey", n).strength], ["safe", "legacy"], n);
  }
  for (const n of BREAKABLE) {
    assert.equal(sshQuantumSafeKey(n), null, n);
    assert.equal(sshVerdict("hostkey", n).quantum, "breakable", n);
  }
  for (const n of ["ssh-mldsa44", "ssh-mldsa44-ed25519x", "x-ssh-mldsa44-ed25519", ""]) assert.notEqual(sshQuantumSafeKey(n), "standard", n);
});

test("a server's host keys: only the breakable ones are reported", () => {
  for (const n of SAFE) assert.deepEqual(hostKeyFindings([n]), [], n);
  const [plain] = hostKeyFindings(["ssh-ed25519", "rsa-sha2-512"]);
  assert.deepEqual([plain.title, plain.severity], ["SSH host keys use Ed25519, RSA", "medium"]);
  assert.match(plain.fix, /OpenSSH 10\.6 and later can make one with ssh-keygen -t mldsa44-ed25519/);
  const [both] = hostKeyFindings(["ssh-mldsa44-ed25519", "ssh-ed25519", "rsa-sha2-512"]);
  assert.deepEqual([both.title, both.severity, both.risk], ["SSH also offers older host keys: Ed25519, RSA", "low", "quantum-vulnerable"]);
  assert.match(both.fix, /already has a quantum-safe host key \(ssh-mldsa44-ed25519\)/);
  assert.equal(hostKeyFindings(["ssh-mldsa44-ed25519@openssh.com", "ssh-ed25519"])[0].title, "SSH host keys use Ed25519", "a test version's key earns nothing");
});

test("a live check counts a quantum-safe host key as one", async () => {
  const run = async (keys: string[]) => {
    const res = emptyResult("web");
    await checkSsh(parseTarget("ssh://git.example.com") as WebTarget, new ActivityLog(), res, async () => ({ banner: "SSH-2.0-OpenSSH_10.6", ...offers(keys) }));
    return res.strengths.map((s) => s.algorithm);
  };
  assert.deepEqual(await run(["ssh-mldsa44-ed25519"]), ["Hybrid SSH key exchange", "ML-DSA"]);
  assert.deepEqual(await run(["ssh-ed25519"]), ["Hybrid SSH key exchange"]);
  assert.ok(PQC_NAMES.includes("ML-DSA"));
});

test("key files on this computer: the new key is a strength, plain Ed25519 is still reported", () => {
  const files: Record<string, string> = {
    "/etc/ssh/ssh_host_mldsa44_ed25519_key.pub": `ssh-mldsa44-ed25519 ${BODY} root@h`,
    "/etc/ssh/ssh_host_ed25519_key.pub": `ssh-ed25519 ${BODY} root@h`,
    "/home/me/.ssh/id_mldsa44_ed25519.pub": `ssh-mldsa44-ed25519 ${BODY} me`,
    "/home/me/.ssh/old.pub": `ssh-mldsa44-ed25519@openssh.com ${BODY} me`,
  };
  const io = {
    platform: "linux", home: "/home/me", env: {},
    read: (p: string) => files[p.split("\\").join("/")] ?? null,
    list: (d: string) => { const at = `${d.split("\\").join("/")}/`; const n = Object.keys(files).filter((f) => f.startsWith(at)).map((f) => f.slice(at.length)); return n.length ? n : null; },
    run: () => null,
  } as unknown as HostIO;
  const res = runHost(new ActivityLog(), io);
  assert.deepEqual(res.findings.filter((f) => f.ruleId.startsWith("host-key")).map((f) => [f.target, f.algorithm]), [["/etc/ssh/ssh_host_ed25519_key.pub", "Ed25519"]]);
  assert.deepEqual(res.strengths.filter((s) => s.algorithm === "ML-DSA").map((s) => s.title), ["SSH host key is quantum-safe (ssh-mldsa44-ed25519)", "Your SSH key is quantum-safe (ssh-mldsa44-ed25519)"]);
  assert.match(res.skipped.find((s) => s.target.endsWith("old.pub"))!.reason, /test version/);
  assert.equal(sshPublicKey(`ssh-something-else ${BODY}`), null);
});

test("settings, scripts and key lists: the same split", () => {
  const uses = findProtocols("etc/ssh/sshd_config", "HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519\n");
  assert.deepEqual(uses.map((u) => [u.name, u.quantum]), [["ssh-mldsa44-ed25519", "safe"], ["ssh-ed25519", "breakable"]]);
  const algs = (path: string, src: string) => scanFile(path, src).map((f) => f.algorithm);
  for (const n of [...SAFE, ...TRIAL]) assert.deepEqual(algs("home/.ssh/authorized_keys", `${n} ${BODY} me@laptop\n`), [], n);
  assert.deepEqual(algs("home/.ssh/authorized_keys", `ssh-ed25519 ${BODY} me@laptop\n`), ["Ed25519"]);
  assert.deepEqual(algs("setup.sh", "ssh-keygen -t mldsa44-ed25519 -f key\n"), []);
  assert.deepEqual(algs("setup.sh", "ssh-keygen -t ed25519 -f key\n"), ["Ed25519"]);
  assert.deepEqual(algs("keys.py", 'KEY = "ssh-mldsa87-p384"\n'), []);
});
