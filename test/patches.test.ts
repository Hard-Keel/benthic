// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Missing patches: version order, the match against a distribution's record, Windows builds and programs, the signed
// lists, the findings and the security grade.

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { securityGrade } from "../src/audit-grade.ts";
import { ActivityLog } from "../src/map-activity.ts";
import { runHost, type HostIO } from "../src/map-host.ts";
import { linuxSystem, NAMED_MAX, oldCopies, patchFindings, patchListFor, supportFinding, updateCommand, windowsFindings } from "../src/map-patches.ts";
import { rank } from "../src/map-rank.ts";
import { buildMapReport, mapHtml, mapText } from "../src/map-report.ts";
import { emptyResult, type AreaResult, type MapFinding } from "../src/map-types.ts";
import { checkIndex, indexBytes, loadPatchData, type PatchData, type PatchIndex } from "../src/patch-data.ts";
import { HOTPATCH_GAP, matchBuild, matchPrograms, moveTo, parseInstalled, parseUpdates, programOf, stillOpen, type WindowsFile } from "../src/patch-windows.ts";
import { compareApk, compareRpm, matchPatches, PATCH_FORMAT, readApk, readDpkg, readRpm, type KevFile, type PatchFile, type PatchRow } from "../src/patches.ts";
import { linuxSupport, windowsSupport } from "../src/supported.ts";

const KEV: KevFile = { format: PATCH_FORMAT, distro: "kev", issuedAt: "2027-01-01T00:00:00Z", newest: "2026-12-31", source: "", terms: "", cves: { "2026-1111": ["2026-12-20", 1], "2026-2222": ["2026-11-02", 0], "2026-9999": ["2026-12-30", 0] } };
const list = (rows: PatchRow[], more: Partial<PatchFile> = {}): PatchFile => ({ format: PATCH_FORMAT, distro: "ubuntu", release: "24.04", issuedAt: KEV.issuedAt, newest: "2026-12-31", source: "Ubuntu", terms: "", rows, open: [], ...more });
const dpkg = (...p: [name: string, version: string, source?: string][]) => p.map(([n, v, s]) => `Package: ${n}\nStatus: install ok installed\nArchitecture: amd64\n${s ? `Source: ${s}\n` : ""}Version: ${v}\n`).join("\n");

// ---------- version order ----------

const sign_ = (n: number) => Math.sign(n);
test("RPM's version order, with its own odd cases", () => {
  const cases: [string, string, number][] = [
    ["1.0", "1.0", 0], ["1.0", "2.0", -1], ["2.0.1", "2.0", 1], ["2.0.1a", "2.0.1", 1], ["5.5p1", "5.5p10", -1], ["10xyz", "10.1xyz", -1], ["xyz10", "xyz10.1", -1], ["6.0.rc1", "6.0", 1],
    ["1.0~rc1", "1.0", -1], ["1.0~rc1", "1.0~rc2", -1], ["1.0^", "1.0", 1], ["1.0^git1", "1.0.1", -1], ["1.0^git1~pre", "1.0^git1", -1], ["2_0", "2.0", 0], ["0:3.0.7-27.el9", "0:3.0.7-27.el9_4.2", -1],
    ["1:1.0-1", "0:9.0-1", 1], ["007", "7", 0],
  ];
  for (const [a, b, want] of cases) {
    assert.equal(sign_(compareRpm(a, b)), want, `${a} against ${b}`);
    assert.equal(sign_(compareRpm(b, a)), want === 0 ? 0 : -want, `${b} against ${a}`);
  }
});

test("Alpine's version order", () => {
  const cases: [string, string, number][] = [["1.2.3-r0", "1.2.3-r1", -1], ["1.2.3_rc1-r0", "1.2.3-r0", -1], ["1.2.3_p1-r0", "1.2.3-r5", 1], ["1.10.0-r0", "1.9.9-r9", 1], ["3.3.2a-r0", "3.3.2-r0", 1], ["1.2.3_alpha2-r0", "1.2.3_beta1-r0", -1]];
  for (const [a, b, want] of cases) assert.equal(sign_(compareApk(a, b)), want, `${a} against ${b}`);
});

// ---------- the match ----------

test("a fix that was carried back is a fix, whatever the program's own number says", () => {
  const f = list([[["openssl"], "3.0.13-0ubuntu3.9", "h", ["2026-5000"]]]);
  const at = (v: string) => matchPatches("deb", readDpkg(dpkg(["libssl3t64", v, "openssl"])), f, KEV, null).holes;
  assert.equal(at("3.0.13-0ubuntu3.9").length, 0);
  assert.equal(at("3.0.13-0ubuntu3.10").length, 0);
  const [h] = at("3.0.13-0ubuntu3.4");
  assert.deepEqual([h.source, h.packages, h.fixed, h.cves, h.attacked], ["openssl", ["libssl3t64"], "3.0.13-0ubuntu3.9", ["CVE-2026-5000"], []]);
});

test("flaws under attack come first, newest first, and one package is one finding", () => {
  const f = list([[["a"], "2", "c", ["2026-1", "2026-2"]], [["b"], "2", "l", ["2026-2222"]], [["c"], "2", "l", ["2026-1111"]], [["c"], "3", "m", ["2026-3"]]]);
  const r = matchPatches("deb", readDpkg(dpkg(["a", "1"], ["b", "1"], ["c", "1"])), f, KEV, null);
  assert.deepEqual(r.holes.map((h) => h.source), ["c", "b", "a"]);
  assert.equal(r.holes[0].fixed, "3");
  assert.deepEqual(r.holes[0].attacked, [{ cve: "CVE-2026-1111", added: "2026-12-20", ransomware: true }]);
});

test("a flaw without a fix is counted, and named only when attackers use it", () => {
  const f = list([], { open: [["perl", 12], ["vim", 3, ["2026-9999"]], ["nothere", 5, ["2026-1111"]]] });
  const r = matchPatches("deb", readDpkg(dpkg(["perl-base", "5.38", "perl"], ["vim", "9.1"])), f, KEV, null);
  assert.equal(r.holes.length, 0);
  assert.equal(r.waiting, 15);
  assert.deepEqual(r.noFixYet.map((n) => n.source), ["vim"]);
});

test("only the kernel that runs is judged, and a fixed one that waits is a restart", () => {
  const f = list([[["linux"], "6.8.0-90.91", "h", ["2026-1111"]]]);
  const old = ["linux-image-6.8.0-31-generic", "6.8.0-31.31", "linux-signed"] as [string, string, string];
  const fixed = ["linux-image-6.8.0-90-generic", "6.8.0-90.91", "linux-signed"] as [string, string, string];
  const headers = ["linux-headers-6.8.0-31", "6.8.0-31.31", "linux"] as [string, string, string];
  const at = (run: string | null, ...p: [string, string, string][]) => matchPatches("deb", readDpkg(dpkg(...p)), f, KEV, run);
  assert.equal(at("6.8.0-90-generic", old, fixed, headers).holes.length, 0, "an old kernel left on disk isn't a hole");
  assert.equal(at("6.8.0-31-generic", old, headers).holes.length, 1);
  const waits = at("6.8.0-31-generic", old, fixed);
  assert.equal(waits.holes.length, 0);
  assert.deepEqual([waits.restart?.running, waits.restart?.waiting], ["6.8.0-31-generic", "6.8.0-90-generic"]);
  assert.match(at("6.18.1-custom", old).kernelNote!, /didn't come from a package installed here/);
  assert.match(at(null, old).kernelNote!, /couldn't be read/);
});

test("packages from somebody else's repository are named, not judged", () => {
  const f = list([[["nginx"], "1.24.0-2ubuntu7.9", "h", ["2026-5000"]], [["postgresql-16"], "16.20-0ubuntu0.24.04.1", "h", ["2026-5001"]]]);
  const r = matchPatches("deb", readDpkg(dpkg(["nginx", "1.22.1-1~noble"], ["postgresql-16", "16.2-1.pgdg24.04+1"])), f, KEV, null);
  assert.equal(r.holes.length, 0);
  assert.deepEqual(r.foreign.map((x) => x.packages[0]).sort(), ["nginx", "postgresql-16"]);
});

test("headers and debugging files aren't called left over, and go up with their library", () => {
  const f = list([[["glibc"], "2.39-0ubuntu8.14", "m", ["2026-5000"]]], { built: { glibc: ["libc6", "libc-bin"] } });
  const r = matchPatches("deb", readDpkg(dpkg(["libc6", "2.39-0ubuntu8.1", "glibc"], ["libc6-dev", "2.39-0ubuntu8.1", "glibc"], ["libc6-oldthing", "2.39-0ubuntu8.1", "glibc"])), f, KEV, null);
  assert.deepEqual(r.holes[0].packages, ["libc6"]);
  assert.deepEqual(r.holes[0].together, ["libc6", "libc6-dev"]);
  assert.deepEqual(r.gone, ["libc6-oldthing"]);
});

test("Ubuntu Pro: a fix only members get is its own kind, and members who have it are fine", () => {
  const f = list([[["ffmpeg"], "7:6.1.1-3ubuntu5+esm3", "m", ["2026-5000"], { note: "pro" }]]);
  const at = (v: string) => matchPatches("deb", readDpkg(dpkg(["ffmpeg", v])), f, KEV, null).holes;
  assert.equal(at("7:6.1.1-3ubuntu5")[0].subscription, true);
  assert.equal(at("7:6.1.1-3ubuntu5+esm3").length, 0);
});

const rpm = (name: string, evr: string, more: { srpm?: string; vendor?: string; label?: string } = {}) => {
  const [, e, v, r] = /^(?:(\d+):)?(.+)-([^-]+)$/.exec(evr)!;
  return [name, e ?? "0", v, r, "x86_64", more.srpm ?? `${name}-${v}-${r}.src.rpm`, more.vendor ?? "Red Hat, Inc.", more.label ?? "(none)"].join("\t");
};

test("RPM: module streams are compared inside their own stream, and a long-term branch's fix counts", () => {
  const rows: PatchRow[] = [
    [["nodejs"], "1:20.19.5-1.module+el9+1+a", "h", ["2026-5000"], { stream: "nodejs:20" }], [["nodejs"], "1:22.20.0-1.module+el9+2+b", "h", ["2026-5000"], { stream: "nodejs:22" }],
    [["openssl"], "1:3.2.2-9.el9", "h", ["2026-5001"]], [["openssl"], "1:3.0.7-28.el9_4.7", "h", ["2026-5001"], { note: "eus" }],
  ];
  const f = list(rows, { distro: "rhel", release: "9" });
  const at = (...l: string[]) => matchPatches("rpm", readRpm(l.join("\n"), "rhel"), f, KEV, null).holes.map((h) => h.source);
  assert.deepEqual(at(rpm("nodejs", "1:20.19.5-1.module+el9+1+a", { label: "nodejs:20:9050:x" })), [], "fixed in its own stream, though lower than the other's");
  assert.deepEqual(at(rpm("nodejs", "1:22.10.0-1.module+el9+2+a", { label: "nodejs:22:9050:x" })), ["nodejs"]);
  assert.deepEqual(at(rpm("openssl", "1:3.0.7-28.el9_4.7")), []);
  assert.deepEqual(at(rpm("openssl", "1:3.0.7-27.el9")), ["openssl"]);
  assert.deepEqual(at(rpm("openssl", "1:3.0.7-27.el9", { vendor: "Example Corp" })), [], "another maker's package isn't judged");
});

test("Alpine: by origin package", () => {
  const db = "P:libssl3\nV:3.3.1-r0\no:openssl\nA:x86_64\n\nP:musl\nV:1.2.5-r1\no:musl\nA:x86_64\n";
  const r = matchPatches("apk", readApk(db), list([[["openssl"], "3.3.2-r1", "h", ["2026-5000"]], [["musl"], "1.2.5-r1", "h", ["2026-5001"]]]), KEV, null);
  assert.deepEqual(r.holes.map((h) => h.packages), [["libssl3"]]);
});

// ---------- Windows ----------

test("programs: each line of releases has its own fix", () => {
  const fx = { cve: "2024-9680", added: "2024-10-15", fixed: ["131.0.2", "128.3.1", "115.16.1"] };
  for (const [v, want] of [["131.0.2", false], ["132.0", false], ["131.0", true], ["129.0", true], ["128.3.1", false], ["128.3.0", true], ["115.16.1", false], ["115.2", true], ["60.0", true]] as const) assert.equal(stillOpen(v, fx), want, v);
  const tc = { cve: "x", added: "", fixed: ["2026.1.7", "2026.2.3", "2026.3"] };
  for (const [v, want] of [["2026.1.7", false], ["2026.1.6", true], ["2026.2.2", true], ["2026.2.3", false], ["2026.3", false], ["2025.11.9", true]] as const) assert.equal(stillOpen(v, tc), want, v);
  assert.equal(moveTo("2026.1.2", tc), "2026.1.7");
  assert.equal(moveTo("2025.1", tc), "2026.3");
  const span = { cve: "x", added: "", span: [["7.4.5", "7.4.6"]] as [string, string][] };
  for (const [v, want] of [["7.4.4", false], ["7.4.5.1000", true], ["7.4.6.2200", true], ["7.4.7", false]] as const) assert.equal(stillOpen(v, span), want, v);
  assert.equal(stillOpen("9.9", { cve: "x", added: "", fixed: ["10.8.5", "11.3.4_23"], from: "10" }), false);
  assert.equal(stillOpen("11.3.4_22", { cve: "x", added: "", fixed: ["10.8.5", "11.3.4_23"], from: "10" }), true);
  assert.equal(stillOpen("unknown", fx), null);
});

const WIN: WindowsFile = { format: PATCH_FORMAT, distro: "windows", release: "all", issuedAt: KEV.issuedAt, newest: "", source: "", terms: "", builds: { "server-20348": [[4000, "2026-2222", "2026-11-02", 0], [6019, "2026-1111", "2026-12-20", 1]], "server-26100": [[34034, "2026-1111", "2026-12-20", 1]], "desktop-26100": [[10251, "2026-1111", "2026-12-20", 1]] }, programs: { winrar: [{ cve: "2025-8088", added: "2025-08-12", ransomware: 1, fixed: ["7.13"] }], "7zip": [{ cve: "2025-0411", added: "2025-02-06", fixed: ["24.09"] }] } };

test("Windows builds: servers and desktops apart, and hotpatching isn't called a hole", () => {
  assert.deepEqual(matchBuild(20348, 6019, true, "ServerStandard", WIN), { open: [], unsure: [], need: 0 });
  assert.deepEqual(matchBuild(20348, 5900, true, "ServerStandard", WIN)?.open, [["CVE-2026-1111", "2026-12-20", 1]]);
  assert.equal(matchBuild(20348, 3000, true, "ServerStandard", WIN)?.open.length, 2);
  assert.equal(HOTPATCH_GAP, 127);
  assert.deepEqual(matchBuild(26100, 34034 - HOTPATCH_GAP, true, "ServerDatacenter", WIN)?.unsure, ["CVE-2026-1111"]);
  assert.equal(matchBuild(26100, 34034 - HOTPATCH_GAP - 1, true, "ServerDatacenter", WIN)?.open.length, 1);
  assert.equal(matchBuild(26100, 10251, false, "Enterprise", WIN)?.open.length, 0);
  assert.equal(matchBuild(19999, 1, false, "", WIN), null);
});

test("Windows programs: matched by name and maker, and the rest is counted", () => {
  const p = (name: string, version: string, publisher = "") => ({ name, version, publisher });
  assert.equal(programOf(p("WinRAR 7.11 (64-bit)", "7.11.0", "win.rar GmbH"))?.key, "winrar");
  assert.equal(programOf(p("WinRAR 7.11 (64-bit)", "7.11.0", "Somebody Else")), null);
  assert.equal(programOf(p("Adobe Acrobat (64-bit)", "24.001.30159", "Adobe"))?.key, "acrobat-classic");
  assert.equal(programOf(p("Adobe Acrobat (64-bit)", "26.001.21411", "Adobe"))?.key, "acrobat");
  assert.equal(programOf(p("Google Chrome Remote Desktop Host", "1.0", "Google LLC")), null);
  const r = matchPrograms([p("WinRAR 7.11 (64-bit)", "7.11.0", "win.rar GmbH"), p("WinRAR 7.11 (64-bit)", "7.11.0", "win.rar GmbH"), p("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov"), p("Contoso", "1", "Contoso")], WIN);
  assert.deepEqual(r.open.map((o) => [o.program.key, o.moveTo]), [["winrar", "7.13"]]);
  assert.deepEqual([r.judged, r.others], [["7-Zip", "WinRAR"], 1]);
});

const facts = (o: object) => JSON.stringify({ build: "20348", ubr: 6019, type: "Server", edition: "ServerStandard", programs: [], exchange: "", restart: false, ...o });
test("Windows: what its own update record says", () => {
  const now = Date.parse("2027-01-01T12:00:00Z");
  const w = parseInstalled(facts({ programs: { n: "WinRAR 7.11 (64-bit)", v: "7.11.0", p: "win.rar GmbH" } }))!;
  const u = parseUpdates(JSON.stringify({ last: "2026-10-01", updates: [
    { t: "2026-12 Cumulative Update for Microsoft server operating system (KB5070001)", s: "Critical", k: ["5070001"], c: ["Security Updates"], d: "2026-12-10" },
    { t: "Security Intelligence Update for Microsoft Defender Antivirus", s: "", k: [], c: ["Definition Updates"], d: "2026-12-31" },
    { t: "2026-12 Cumulative Update Preview for Windows", s: "", k: [], c: ["Updates"], d: "2026-12-20" }] }))!;
  assert.equal(u.missing.length, 1);
  const r = windowsFindings(w, u, { kev: KEV, windows: WIN, age: 0, issuedAt: KEV.issuedAt, from: "folder" }, now);
  assert.deepEqual(r.findings.map((f) => f.ruleId).sort(), ["patch-program-attacked", "patch-windows-stale", "patch-windows-update"]);
  assert.match(r.findings.find((f) => f.ruleId === "patch-windows-stale")!.title, /92 days/);
  assert.equal(parseUpdates('{"error":"0x80240438"}'), null);
  assert.deepEqual(parseUpdates('{"last":"2026-12-31","updates":[]}'), { last: "2026-12-31", missing: [] });
  assert.equal(parseInstalled("nothing"), null);
});

// ---------- support dates ----------

test("systems past their support date, judged on the day", () => {
  const on = (d: string) => Date.parse(`${d}T12:00:00Z`);
  assert.equal(windowsSupport(14393, true, on("2027-01-01"))?.state, "soon");
  assert.equal(windowsSupport(14393, true, on("2027-01-13"))?.state, "paid");
  assert.equal(windowsSupport(9600, true, on("2027-01-01"))?.state, "over");
  assert.equal(windowsSupport(20348, true, on("2027-01-01"))?.state, "ok");
  assert.equal(linuxSupport("centos", "7", "CentOS 7", on("2027-01-01"))?.state, "over");
  assert.equal(linuxSupport("ubuntu", "20.04", "Ubuntu 20.04", on("2027-01-01"))?.state, "paid");
  assert.equal(linuxSupport("gentoo", "", "", on("2027-01-01")), null);
  assert.equal(supportFinding(windowsSupport(9600, true, on("2027-01-01")))?.severity, "critical");
  assert.equal(supportFinding(windowsSupport(20348, true, on("2027-01-01"))), null);
});

// ---------- which system ----------

test("which system, and which list", () => {
  const sys = (t: string | null) => linuxSystem(t);
  assert.deepEqual([sys('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\nID_LIKE=debian')?.list, sys('ID=ubuntu\nVERSION_ID="24.04"')?.family], ["ubuntu-24.04", "deb"]);
  assert.equal(sys('ID="rhel"\nVERSION_ID="9.4"\nID_LIKE="fedora"')?.list, "rhel-9");
  assert.equal(sys('ID=alpine\nVERSION_ID=3.23.4')?.list, "alpine-3.23");
  assert.equal(sys('ID="opensuse-tumbleweed"\nVERSION_ID="20261230"\nID_LIKE="opensuse suse"')?.list, "opensuse-tumbleweed-rolling");
  assert.equal(sys('ID="sles"\nVERSION_ID="15.7"\nID_LIKE="suse"')?.list, "sles-15.7");
  assert.equal(sys('ID="ol"\nVERSION_ID="9.7"\nID_LIKE="fedora"')?.list, null, "Oracle isn't judged by Red Hat's list");
  assert.equal(sys('NAME="CentOS Stream"\nID="centos"\nVERSION_ID="9"\nID_LIKE="rhel fedora"')?.id, "centos-stream");
  assert.equal(sys(null), null);
});

test("the command for each system", () => {
  assert.equal(updateCommand({ id: "debian", family: "deb" }, ["b", "a", "b"]), "sudo apt-get update && sudo apt-get install --only-upgrade a b");
  assert.equal(updateCommand({ id: "debian", family: "deb" }, ["linux-image-1"], true), "sudo apt-get update && sudo apt-get --with-new-pkgs upgrade");
  assert.equal(updateCommand({ id: "rocky", family: "rpm" }, ["openssl"]), "sudo dnf upgrade --refresh openssl");
  assert.equal(updateCommand({ id: "opensuse-tumbleweed", family: "rpm" }, ["openssl"]), "sudo zypper refresh && sudo zypper dup");
  assert.equal(NAMED_MAX, 41);
  assert.equal(updateCommand({ id: "rocky", family: "rpm" }, Array.from({ length: NAMED_MAX + 1 }, (_, i) => `p${i}`)), "sudo dnf upgrade --refresh");
});

// ---------- the signed lists ----------

const pair = generateKeyPairSync("ed25519");
const KEYS = [{ keyId: "00000000000000aa", ed25519: pair.publicKey.export({ type: "spki", format: "pem" }).toString() }];
function site(files: Record<string, unknown>, issuedAt = "2027-01-01T00:00:00Z") {
  const bytes = new Map<string, Buffer>();
  const index: PatchIndex = { format: PATCH_FORMAT, issuedAt, files: {}, sig: { keyId: KEYS[0].keyId, ed25519: "" } };
  for (const [name, j] of Object.entries(files)) {
    const b = gzipSync(JSON.stringify(j));
    const sha256 = createHash("sha256").update(b).digest("hex");
    index.files[name] = { path: `${name}.${sha256.slice(0, 16)}.json.gz`, sha256, size: b.length, rows: 1, newest: "2026-12-31", issuedAt };
    bytes.set(index.files[name].path, b);
  }
  index.sig.ed25519 = sign(null, indexBytes(index), pair.privateKey).toString("base64");
  const asked: string[] = [];
  const fetch_ = (async (u: string) => {
    const name = String(u).split("/").pop()!;
    asked.push(String(u));
    if (name === "index.json") return new Response(JSON.stringify(index));
    const b = bytes.get(name);
    return b ? new Response(new Uint8Array(b)) : new Response("", { status: 404 });
  }) as typeof fetch;
  return { index, bytes, fetch: fetch_, asked };
}
const DATA = { kev: KEV, "ubuntu-24.04": list([[["openssl"], "3.0.13-0ubuntu3.9", "h", ["2026-1111"]]]) };
const fresh = () => ({ BENTHIC_CONFIG: join(mkdtempSync(join(tmpdir(), "hk-pd-")), "benthic.json") }) as NodeJS.ProcessEnv;
const now = Date.parse("2027-01-01T06:00:00Z");

test("the download asks for the release's list and nothing else, then works offline", async () => {
  const s = site(DATA);
  const env = fresh();
  const r = await loadPatchData("ubuntu-24.04", { env, fetch: s.fetch, keys: KEYS, now });
  assert.ok("data" in r);
  assert.equal(r.data.from, "download");
  assert.equal(s.asked.length, 3);
  for (const u of s.asked) assert.match(u, /^https:\/\/feed\.hardkeel\.com\/benthic\/patches\/v1\/[a-z0-9.-]+$/);
  const later = await loadPatchData("ubuntu-24.04", { env, offline: true, fetch: (() => assert.fail("opened a connection")) as any, keys: KEYS, now: now + 5 * 86_400_000 });
  assert.ok("data" in later);
  assert.deepEqual([later.data.from, Math.floor(later.data.age / 86_400_000)], ["kept copy", 5]);
  const again = await loadPatchData("ubuntu-24.04", { env, fetch: s.fetch, keys: KEYS, now });
  assert.ok("data" in again);
  assert.equal(s.asked.length, 4, "files already here aren't fetched twice");
});

test("lists that were changed, signed by someone else or older than ones already used are refused", async () => {
  const s = site(DATA);
  const env = fresh();
  assert.ok("data" in (await loadPatchData("ubuntu-24.04", { env, fetch: s.fetch, keys: KEYS, now })));
  const old = site(DATA, "2026-12-01T00:00:00Z");
  const r = await loadPatchData("ubuntu-24.04", { env, fetch: old.fetch, keys: KEYS, now });
  assert.ok("data" in r && r.data.from === "kept copy" && r.data.issuedAt.startsWith("2027"), "the older one isn't taken, the kept one is");
  const bent = site(DATA);
  bent.index.files["ubuntu-24.04"].rows = 2;
  const b = await loadPatchData("ubuntu-24.04", { env: fresh(), fetch: bent.fetch, keys: KEYS, now });
  assert.ok("error" in b && /signature doesn't match/.test(b.error));
  assert.equal(checkIndex(s.index).ok, false, "the test key isn't Hard Keel's");
  const swapped = site(DATA);
  for (const k of swapped.bytes.keys()) if (k.startsWith("ubuntu")) swapped.bytes.set(k, gzipSync("{}"));
  const w = await loadPatchData("ubuntu-24.04", { env: fresh(), fetch: swapped.fetch, keys: KEYS, now });
  assert.ok("error" in w && /checksum/.test(w.error));
  assert.deepEqual(await loadPatchData("ubuntu-20.04", { env: fresh(), fetch: s.fetch, keys: KEYS, now }), { none: true });
});

test("lists carried over by hand", async () => {
  const s = site(DATA);
  const dir = mkdtempSync(join(tmpdir(), "hk-pd-"));
  writeFileSync(join(dir, "index.json"), JSON.stringify(s.index));
  for (const [n, b] of s.bytes) writeFileSync(join(dir, n), b);
  const r = await loadPatchData("ubuntu-24.04", { dir, env: fresh(), fetch: (() => assert.fail("opened a connection")) as any, keys: KEYS, now });
  assert.ok("data" in r && r.data.from === "folder");
  mkdirSync(join(dir, "empty"));
  assert.ok("error" in (await loadPatchData("ubuntu-24.04", { dir: join(dir, "empty"), env: fresh(), keys: KEYS, now })));
});

// ---------- a whole machine ----------

const OS = 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\n';
const machine = (files: Record<string, string>): HostIO => ({
  platform: "linux", home: "/root", run: () => null,
  read: (p) => files[p] ?? null,
  list: (d) => { const l = [...new Set(Object.keys(files).filter((f) => f.startsWith(`${d}/`)).map((f) => f.slice(d.length + 1).split("/")[0]))]; return l.length ? l : null; },
  stat: (p) => (files[p] !== undefined ? { dir: false, file: true, size: files[p].length, born: 0 } : null),
  head: (p, n) => (files[p] !== undefined ? Buffer.from(files[p]).subarray(0, n) : null),
});
const given = (age = 0): { data: PatchData } => ({ data: { kev: KEV, linux: DATA["ubuntu-24.04"] as PatchFile, age, issuedAt: KEV.issuedAt, from: "folder" } });
const report = (r: AreaResult) => buildMapReport([r], rank(r.findings), "test", new Date("2027-01-01T00:00:00Z"));
const kernel = { "/proc/sys/kernel/osrelease": "6.8.0-90-generic\n" };
const image = ["linux-image-6.8.0-90-generic", "6.8.0-90.91", "linux-signed"] as [string, string, string];

test("a machine behind on a flaw under attack is graded D, apart from quantum readiness", () => {
  const io = machine({ "/etc/os-release": OS, "/var/lib/dpkg/status": dpkg(["libssl3t64", "3.0.13-0ubuntu3.4", "openssl"], image), ...kernel });
  assert.equal(patchListFor(io), "ubuntu-24.04");
  const r = report(runHost(new ActivityLog(), io, given()));
  assert.equal(r.security?.grade, "D");
  assert.equal(r.score.grade, "A", "a missing patch says nothing about quantum readiness");
  const f = r.findings[0];
  assert.deepEqual([f.ruleId, f.severity, f.attacked, f.rating], ["patch-attacked", "critical", true, "high"]);
  assert.match(f.fix, /^Run: sudo apt-get update && sudo apt-get install --only-upgrade libssl3t64, then restart .* closes CVE-2026-1111, .* by ransomware crews too/);
  assert.match(mapText(r), /Security of this machine: D\. 1 thing on this machine has a flaw attackers are using now/);
  assert.match(mapHtml(r, []), /Security of this machine/);
});

test("the same machine with the update is graded A, and only with every check run in full", () => {
  const files = { "/etc/passwd": "root:x:0:0::/root:/bin/bash\n", "/etc/shadow": "root:*:20000::::::\n", "/etc/sudoers": "", "/proc/net/tcp": "  sl\n", "/etc/os-release": OS, "/var/lib/dpkg/status": dpkg(["libssl3t64", "3.0.13-0ubuntu3.9", "openssl"], image), ...kernel, "/proc/1/maps": "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libssl.so.3\n" };
  const at = (extra: Record<string, string>, g: Parameters<typeof runHost>[2] = given()) => report(runHost(new ActivityLog(), machine({ ...files, ...extra }), g));
  assert.deepEqual([at({}).security?.grade, at({}).security?.gaps], ["A", []]);
  assert.equal(at({}, given(20 * 86_400_000)).security?.grade, "B", "an old list can't give a clean result");
  assert.match(mapText(at({}, given(20 * 86_400_000))), /too old to call this machine up to date/);
  const none = at({}, { error: "the patch lists couldn't be downloaded (offline)" });
  assert.equal(none.security?.grade, null);
  assert.match(mapText(none), /Security of this machine: not graded, because missing patches couldn't be checked: the patch lists couldn't be downloaded/);
  const old = at({ "/proc/7/maps": "7f00-7f01 r-xp 00000000 08:01 1                 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n", "/proc/7/comm": "nginx\n" });
  assert.deepEqual([old.security?.grade, old.findings[0].ruleId, old.findings[0].target], ["B", "patch-old-copy-running", "nginx"]);
});

test("programs running old copies: libraries count, scratch files don't", () => {
  const line = (p: string, mode = "r-xp") => `7f00-7f01 ${mode} 00000000 08:01 1                 ${p}\n`;
  const io = machine({ "/proc/1/maps": line("/memfd:x (deleted)"), "/proc/2/maps": line("/tmp/a.so (deleted)"), "/proc/3/maps": line("/usr/lib/locale/C (deleted)", "r--p"), "/proc/4/maps": line("/usr/sbin/sshd (deleted)"), "/proc/4/comm": "sshd\n", "/proc/5/status": "x" });
  assert.deepEqual(oldCopies(io), { programs: ["sshd"], files: ["/usr/sbin/sshd"], seen: 4, hidden: 1 });
});

test("the security grade, letter by letter", () => {
  const f = (o: Partial<MapFinding>): MapFinding => ({ area: "host", target: "x", ruleId: "r", title: "t", algorithm: "a", primitive: "setting", risk: "exposed", severity: "low", fix: "", internetFacing: false, audit: true, ...o });
  const res = (state: "done" | "part" | "no" = "done"): AreaResult => ({ ...emptyResult("host"), coverage: [{ check: "Missing patches", state }] });
  const g = (list_: MapFinding[], state?: "done" | "part" | "no") => securityGrade([res(state)], list_)?.grade;
  assert.equal(g([]), "A");
  assert.equal(g([], "part"), "B");
  assert.equal(g([], "no"), null);
  assert.equal(g([f({})]), "B");
  assert.equal(g([f({ severity: "high" })]), "C");
  assert.equal(g([f({ severity: "high", attacked: true, ruleId: "patch-none-yet" })]), "C", "nothing to install yet");
  assert.equal(g([f({ severity: "critical", attacked: true })], "no"), "D");
  assert.equal(g([f({ severity: "critical", ruleId: "system-unsupported" })], "no"), "D");
  assert.equal(g([f({ severity: "critical", ruleId: "web-shell" }), f({ attacked: true })]), "F");
  assert.equal(g([f({ area: "web", severity: "critical" })]), "A", "other places aren't this machine");
  assert.equal(securityGrade([emptyResult("code")], []), null);
});

test("a restart that is due, and a fix that doesn't exist yet, say what to do", () => {
  const s = linuxSystem(OS)!;
  const k = list([[["linux"], "6.8.0-90.91", "h", ["2026-1111", "2026-7"]]], { open: [["vim", 1, ["2026-9999"]]] });
  const r = matchPatches("deb", readDpkg(dpkg(["linux-image-6.8.0-31-generic", "6.8.0-31.31", "linux-signed"], image, ["vim", "9.1"])), k, KEV, "6.8.0-31-generic");
  const found = patchFindings(s, r);
  assert.deepEqual(found.map((f) => [f.ruleId, f.severity]), [["patch-kernel-restart", "critical"], ["patch-none-yet", "high"]]);
  assert.match(found[0].fix, /^Restart the machine\. .* with 2 flaws the new one closes, CVE-2026-1111 among them/);
  assert.match(found[1].title, /Attackers are using a flaw in vim, and Ubuntu 24\.04\.5 LTS has no fix yet/);
});
