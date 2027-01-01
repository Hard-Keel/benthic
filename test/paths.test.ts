// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Attack paths: what is joined, what is called a maybe, and what is never joined. Keys are made fresh on every run.

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { securityGrade } from "../src/audit-grade.ts";
import { awsLeakedKeys } from "../src/cloud-aws-services.ts";
import { allowedKeys, keyId, privateKeyId } from "../src/key-ids.ts";
import { ActivityLog } from "../src/map-activity.ts";
import { boxClue } from "../src/map-documents.ts";
import type { HostIO } from "../src/map-host.ts";
import { codeClues, joinPaths, matchServices, PATHS_SHOWN, pathsCoverage } from "../src/map-paths.ts";
import { buildMapReport, mapHtml, mapText } from "../src/map-report.ts";
import { runMap } from "../src/map-run.ts";
import { emptyResult, type AreaResult, type Clues } from "../src/map-types.ts";

const pem = (k: KeyObject, type: "pkcs8" | "pkcs1" | "sec1" = "pkcs8") => k.export({ type: type as any, format: "pem" }).toString();
const blob = (...parts: Buffer[]) => Buffer.concat(parts.flatMap((p) => { const n = Buffer.alloc(4); n.writeUInt32BE(p.length); return [n, p]; }));
const sshLine = (pub: KeyObject) => `ssh-ed25519 ${blob(Buffer.from("ssh-ed25519"), Buffer.from((pub.export({ format: "jwk" }) as any).x, "base64url")).toString("base64")} someone@laptop`;

test("the same key has the same name in every form", () => {
  const ed = generateKeyPairSync("ed25519");
  const id = privateKeyId(pem(ed.privateKey))!;
  const line = sshLine(ed.publicKey);
  assert.equal(id.id, `SHA256:${createHash("sha256").update(Buffer.from(line.split(" ")[1], "base64")).digest("base64").replace(/=+$/, "")}`, "what ssh-keygen -l prints");
  assert.deepEqual(allowedKeys(`# note\n${line}\nfrom="10.0.0.0/8,host" ${line}\ncommand="rsync --server \\"a b\\"",no-pty ${line}\n`), [{ id: id.id, from: false, command: false }, { id: id.id, from: true, command: false }, { id: id.id, from: false, command: true }]);
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-521" });
  assert.equal(privateKeyId(pem(rsa.privateKey, "pkcs1"))!.id, keyId(rsa.publicKey));
  assert.equal(privateKeyId(pem(ec.privateKey, "sec1"))!.id, keyId(ec.publicKey));
  assert.equal(privateKeyId(`KEY="${pem(rsa.privateKey).trim().replace(/\n/g, "\\n")}"`)!.id, keyId(rsa.publicKey), "on one line, as in a settings file");
  // OpenSSH's form, with and without a passphrase. Only the public half is read.
  const open = (cipher: string) => `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.concat([Buffer.from("openssh-key-v1\0"), blob(Buffer.from(cipher), Buffer.from("none"), Buffer.alloc(0)), Buffer.from([0, 0, 0, 1]), blob(Buffer.from(line.split(" ")[1], "base64"), Buffer.alloc(40))]).toString("base64").replace(/(.{70})/g, "$1\n")}\n-----END OPENSSH PRIVATE KEY-----`;
  assert.deepEqual(privateKeyId(open("none")), { id: id.id, locked: false });
  assert.deepEqual(privateKeyId(open("aes256-ctr")), { id: id.id, locked: true });
  assert.equal(privateKeyId("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"), null);
  assert.equal(privateKeyId(open("none").slice(0, 120)), null);
});

const host = (clues: Clues): AreaResult => ({ ...emptyResult("host"), coverage: [{ check: "Missing patches", state: "done" }], clues });
const code = (clues: Clues): AreaResult => ({ ...emptyResult("code"), clues });
const KEY = { id: "SHA256:k", target: "deploy/key:1", locked: false };
const DOOR = { id: "SHA256:k", account: "deploy", from: false, command: false };
const OPEN: Clues = { doors: [DOOR], ssh: "open", rights: { root: "root", deploy: "root", www: "own" }, backups: [{ at: "/srv/backups", who: "root" }] };

test("a leaked key that opens this machine, all the way to the backups", () => {
  const r = joinPaths([code({ keys: [KEY] }), host(OPEN)]);
  assert.deepEqual(r.paths.map((p) => [p.proven, p.title, p.steps.length]), [[true, "Whoever can read your code takes over this machine and its backups", 4]]);
  assert.deepEqual(r.findings.map((f) => `${f.area} ${f.ruleId} ${f.severity}`), ["host leaked-key-opens-machine critical"]);
  const h = host(OPEN);
  assert.equal(securityGrade([h], [...h.findings, ...r.findings])!.grade, "D");
  // An administrator who has to type a password isn't root yet.
  const asks = joinPaths([code({ keys: [KEY] }), host({ ...OPEN, rights: { deploy: "asks" } })]);
  assert.deepEqual([asks.paths[0].title, asks.paths[0].proven, asks.findings.length], ["Whoever can read your code may take over this machine", false, 1]);
  const plain = joinPaths([code({ keys: [KEY] }), host({ ...OPEN, rights: { deploy: "own" } })]);
  assert.equal(plain.paths[0].title, "Whoever can read your code gets deploy's files on this machine");
});

test("anything that might stop it makes a maybe, and a maybe adds no finding", () => {
  const maybe = (k: Partial<typeof KEY>, d: Partial<typeof DOOR>, more: Clues = {}) => { const r = joinPaths([code({ keys: [{ ...KEY, ...k }] }), host({ ...OPEN, ...more, doors: [{ ...DOOR, ...d }] })]); return [r.paths[0]?.proven, r.findings.length]; };
  assert.deepEqual(maybe({ locked: true }, {}), [false, 0]);
  assert.deepEqual(maybe({}, { from: true }), [false, 0]);
  assert.deepEqual(maybe({}, { command: true }), [false, 0]);
  assert.deepEqual(maybe({}, {}, { ssh: "unseen" }), [false, 0]);
  assert.deepEqual(maybe({}, {}, { ssh: "closed" }), [undefined, 0], "no door, no path");
  assert.deepEqual(maybe({}, { id: "SHA256:other" }), [undefined, 0], "another key");
});

test("a flaw in a program that other machines reach goes as far as that program's account", () => {
  const io = { link: (p: string) => (p === "/proc/7/exe" ? "/usr/sbin/webd" : p === "/proc/8/exe" ? "/usr/sbin/other" : null), run: (c: string, a: string[]) => (c === "dpkg" && a[1] === "/sbin/webd" ? "webd:amd64: /sbin/webd\n" : c === "dpkg" && a[1] === "/usr/sbin/other" ? "other: /usr/sbin/other\n" : "dpkg-query: no path found") } as unknown as HostIO;
  const at = (account: string, backups: Clues["backups"], reach: "open" | "unseen" = "open") => {
    const h = host({ rights: { root: "root", www: "own" }, backups, reachable: { family: "deb", holes: [{ source: "webd", packages: ["webd", "webd-common"], cves: ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"] }] }, services: [{ port: 80, program: "webd", account, reach, holes: [], pid: "7" }, { port: 81, program: "other", account, reach, holes: [], pid: "8" }] });
    matchServices(io, new ActivityLog(), h);
    return joinPaths([h]).paths;
  };
  const www = at("www", [{ at: "/srv/backups", who: "root" }]);
  assert.equal(www.length, 1, "the other program has no such flaw");
  assert.deepEqual([www[0].title, www[0].proven], ["Whoever reaches port 80 gets www's files on this machine", true]);
  assert.match(www[0].steps[1].what, /webd has flaws attackers use, CVE-2026-1, CVE-2026-2 and 1 more/);
  assert.equal(at("www", [{ at: "/srv/backups", who: "www" }])[0].title, "Whoever reaches port 80 reaches the backups");
  assert.equal(at("root", [{ at: "/mnt/b", who: "root" }])[0].title, "Whoever reaches port 80 takes over this machine and its backups");
  assert.equal(at("root", [], "unseen")[0].proven, false);
  const docker = joinPaths([host({ services: [{ port: 2375, program: "dockerd", account: "root", reach: "open", holes: [], hands: "x" }] })]).paths;
  assert.deepEqual([docker.length, docker[0].proven], [1, false], "it may ask for a certificate");
});

test("backups on a storage box that anyone may open, joined by address and folder", () => {
  const box = (o: { nfs?: { path: string; to: string[] }[]; forwards?: { outside: number; inside: number }[]; pages?: string[] }) => ({ ...emptyResult("network"), clues: { boxes: [boxClue({ ip: "10.0.0.9", kind: "storage", label: "nas", text: "", frontPort: 443, ...o })] } });
  const mounted = host({ backups: [{ at: "/mnt/nas", who: "root", from: "10.0.0.9", path: "/volume1/backup/web" }] });
  const titles = (...r: AreaResult[]) => joinPaths(r).paths.map((p) => `${p.proven ? "" : "? "}${p.title}`);
  assert.deepEqual(titles(mounted, box({ nfs: [{ path: "/volume1/backup", to: [] }] })), ["Anyone on the network reaches this machine's backups (beta feature)"]);
  assert.deepEqual(titles(mounted, box({ nfs: [{ path: "/volume1/back", to: [] }] })), [], "another folder on the same box");
  assert.deepEqual(titles(mounted, box({ nfs: [{ path: "/volume1/backup", to: ["10.0.0.5"] }] })), [], "named computers only");
  assert.deepEqual(titles(mounted, box({ nfs: [{ path: "/volume1/backup", to: [] }], forwards: [{ outside: 2049, inside: 2049 }] })), ["Anyone on the internet reaches this machine's backups (beta feature)"]);
  assert.deepEqual(titles(box({ pages: ["Address Book"], forwards: [{ outside: 8443, inside: 443 }] })), ["Anyone on the internet gets into 10.0.0.9 (nas) (beta feature)"]);
  assert.deepEqual(titles(box({ pages: ["Address Book"], forwards: [{ outside: 9100, inside: 9100 }] })), [], "the forward leads to another port");
});

test("an AWS key is asked about by its id alone, and only a working key of this account counts", async () => {
  const id = ["AKIA", "Q7RTZ2MPLXW4NB6D"].join("");
  const ask = async (answers: Record<string, any>) => {
    const calls: string[][] = [];
    const found: any[] = [];
    const out = await awsLeakedKeys({ svc: async (_s, _t, a) => { calls.push(a); return answers[a[1]] ?? null; }, push: (f) => { if (f) found.push(f); }, inv: () => {}, now: new Date() }, "AWS 1", [{ id, target: "app/.env:3" }]);
    return { out, calls, found };
  };
  const on = { "get-access-key-last-used": { UserName: "ci" }, "list-access-keys": { AccessKeyMetadata: [{ AccessKeyId: id, Status: "Active" }] }, "list-groups-for-user": { Groups: [{ GroupName: "admins" }] }, "list-attached-group-policies": { AttachedPolicies: [{ PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }] } };
  const r = await ask(on);
  assert.deepEqual(r.out, [{ target: "app/.env:3", owner: "AWS 1 IAM user ci", admin: true }]);
  assert.equal(r.found[0].ruleId, "cloud-leaked-key");
  assert.ok(!JSON.stringify(r.found).includes(id));
  assert.deepEqual((await ask({ ...on, "list-access-keys": { AccessKeyMetadata: [{ AccessKeyId: id, Status: "Inactive" }] } })).out, []);
  const other = await ask({ "get-access-key-last-used": { absent: true } });
  assert.deepEqual([other.out.length, other.calls.length], [0, 1], "another account's key");
  const p = joinPaths([{ ...emptyResult("cloud"), clues: { cloudKeys: r.out } }]).paths[0];
  assert.deepEqual([p.title, p.proven], ["Whoever can read your code takes over the cloud account", true]);
});

test("the key of a website's certificate", () => {
  const r = joinPaths([code({ keys: [KEY] }), { ...emptyResult("web"), clues: { sites: [{ id: "SHA256:k", target: "shop.example" }, { id: "SHA256:z", target: "other.example" }] } }]);
  assert.deepEqual([r.paths.length, r.paths[0].title, r.paths[0].proven], [1, "Whoever can read your code can pose as shop.example", false]);
  assert.deepEqual(r.findings.map((f) => `${f.area} ${f.ruleId} ${f.target}`), ["web leaked-key-of-site shop.example"]);
});

test("the report shows three at most, proven ones first, and never a key or its fingerprint", () => {
  assert.equal(PATHS_SHOWN, 3);
  const results = [code({ keys: [KEY] }), host({ ...OPEN, services: [2375, 2376, 2377].map((port) => ({ port, program: "d", account: "root", reach: "open" as const, holes: [], hands: "x" })) })];
  const j = joinPaths(results);
  assert.deepEqual(j.paths.map((p) => p.proven), [true, false, false, false]);
  const report = buildMapReport(results, [], "0", new Date(0), [], { cloudKeys: [], people: null, paths: j.paths });
  const text = mapText(report);
  assert.match(text, /How an intruder could get in and on \(4 ways\)\n   1\. Whoever can read your code/);
  assert.match(text, /\.\.\.and 1 more in map\.json/);
  assert.match(mapHtml(report, []), /<ol class="steps">/);
  for (const t of [text, JSON.stringify(report), mapHtml(report, [])]) assert.ok(!t.includes("SHA256:k"));
  assert.match(pathsCoverage(results)[0].why!, /Add websites, network and cloud accounts to join more/);
  assert.deepEqual(pathsCoverage([results[0]]), []);
});

test("a whole run joins the code folder with this machine, and an accepted key joins nothing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "hk-paths-"));
  try {
    const ed = generateKeyPairSync("ed25519");
    mkdirSync(join(dir, "app", "deploy"), { recursive: true });
    writeFileSync(join(dir, "app", "deploy", "server-key"), pem(ed.privateKey));
    writeFileSync(join(dir, "scope.json"), JSON.stringify({ version: 1, areas: { code: { folders: ["app"] }, host: {} } }));
    const files: Record<string, string> = {
      "/etc/passwd": "root:x:0:0::/root:/bin/bash\n", "/etc/ssh/sshd_config": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n", "/root/.ssh/authorized_keys": sshLine(ed.publicKey), "/etc/shadow": "root:*:20000::::::\n",
      "/proc/net/tcp": "  sl\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1\n",
    };
    const io: HostIO = { platform: "linux", home: "/root", read: (p) => files[p] ?? null, list: () => null, run: () => null, stat: (p) => (files[p] ? { dir: false, file: true, size: 1, born: 0, mode: 0o644, uid: 0 } : null) };
    const run = async () => { await runMap({ scopePath: join(dir, "scope.json"), outDir: join(dir, "out"), cwd: dir, version: "0", settings: {} as any, sharingOn: false, interactive: false, hostIO: io, write: () => {} }); return readFileSync(join(dir, "out", "map.json"), "utf8"); };
    const out = console.log;
    const made = await run();
    console.log = out;
    const r = JSON.parse(made);
    assert.equal(r.paths[0].title, "Whoever can read your code takes over this machine");
    assert.ok(r.findings.some((f: any) => f.ruleId === "leaked-key-opens-machine"));
    assert.ok(!made.includes("SHA256:"));
    writeFileSync(join(dir, "app", ".benthic-ignore"), "deploy/server-key\n");
    assert.deepEqual(JSON.parse(await run()).paths, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("only keys behind a finding that counts are read from the code", () => {
  const k = generateKeyPairSync("ed25519");
  const files = [{ path: "a", content: `x\n${pem(k.privateKey)}` }, { path: "b", content: pem(generateKeyPairSync("ed25519").privateKey) }];
  const c = codeClues(files, [{ ruleId: "private-key", file: "a", line: 2 }]);
  assert.deepEqual(c.keys, [{ id: keyId(k.publicKey), target: "a:2", locked: false }]);
});
