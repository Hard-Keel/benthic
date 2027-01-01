// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A check can have several sources. When the one that showed a problem didn't answer this time, gone isn't fixed.

import assert from "node:assert/strict";
import { test } from "node:test";
import { securityGrade } from "../src/audit-grade.ts";
import { ActivityLog } from "../src/map-activity.ts";
import { emptyResult, type AreaResult } from "../src/map-types.ts";
import type { HostIO } from "../src/map-host.ts";
import { checkIntruder } from "../src/map-intruder.ts";
import { checkPatches } from "../src/map-patches.ts";
import { checkWaysIn } from "../src/map-ways-in.ts";
import type { PatchData } from "../src/patch-data.ts";
import { compareRuns } from "../src/recheck.ts";

const NOW = Date.parse("2027-01-01T12:00:00Z");
const KEV = { kind: "kev", issuedAt: "2026-12-31T00:00:00Z", newest: "2026-12-30", cves: { "2026-1": ["2026-12-20", 0] } } as any;
const again = (before: AreaResult, now: AreaResult) => Object.fromEntries(compareRuns({ findings: before.findings, coverage: JSON.parse(JSON.stringify(before.coverage)) }, { findings: now.findings, results: [now] }).results.map((r) => [r.finding.ruleId, r.outcome]));
const look = (io: HostIO, step: (io: HostIO, log: ActivityLog, res: AreaResult) => void): AreaResult => {
  const res = emptyResult("host");
  step(io, new ActivityLog(), res);
  return res;
};

// ---------- Windows ----------

const WIN = { source: "Microsoft's security data", terms: "", newest: "2026-12-30", issuedAt: KEV.issuedAt, builds: { "server-20348": [[5000, "2026-1", "2026-12-20", 0]], "server-26100": [[5000, "2026-1", "2026-12-20", 0]] }, programs: { winrar: [{ cve: "2026-1", added: "2026-12-20", fixed: ["7.13"] }] } } as any;
const LIST = { data: { kev: KEV, windows: WIN, age: 0, issuedAt: KEV.issuedAt, from: "download" } as PatchData };
const GONE = { error: "the patch lists couldn't be downloaded (fetch failed)" };
interface Win { ubr?: number; build?: string; programs?: object[]; last?: string; updates?: object[] | null }
const windows = (w: Win): HostIO => ({
  platform: "win32", home: "C:/Users/me", read: () => null, list: () => null,
  run: (_c, a) => (/CurrentBuildNumber/.test(a[3]) ? JSON.stringify({ build: w.build ?? "20348", ubr: w.ubr ?? 9000, type: "Server", edition: "ServerStandard", programs: w.programs ?? [], exchange: "", restart: false }) : w.updates === null ? null : JSON.stringify({ last: w.last ?? "", updates: w.updates ?? [] })),
});
const patches = (w: Win, given: any = LIST) => look(windows(w), (io, log, res) => checkPatches(io, log, res, given, NOW));
const UPDATE = { t: "2026-12 Cumulative Update (KB5070001)", s: "Critical", k: ["5070001"], c: ["Security Updates"], d: "2026-12-10" };

test("Windows: in part with the list, then in part without it", () => {
  const rar = (v: string) => [{ n: "WinRAR (64-bit)", v, p: "win.rar GmbH" }];
  const first = patches({ ubr: 4000, programs: rar("7.11") });
  assert.deepEqual([first.coverage!.find((c) => c.check === "Missing patches")!.state, again(first, patches({ ubr: 4000, programs: rar("7.11") }))], ["part", { "patch-windows-attacked": "open", "patch-program-attacked": "open" }]);
  assert.deepEqual(again(first, patches({ ubr: 4000, programs: rar("7.11") }, GONE)), { "patch-windows-attacked": "unknown", "patch-program-attacked": "unknown" }, "nothing was installed");
  assert.deepEqual(again(first, patches({ ubr: 5001, programs: rar("7.13") })), { "patch-windows-attacked": "fixed", "patch-program-attacked": "fixed" });
  assert.deepEqual(again(first, patches({ ubr: 5001, programs: rar("beta") })), { "patch-windows-attacked": "fixed", "patch-program-attacked": "unknown" }, "a version nobody can read");
});

test("Windows: its own update record didn't answer the second time", () => {
  const old = { data: { ...LIST.data, age: 20 * 86_400_000 } };
  const first = patches({ last: "2026-11-01", updates: [UPDATE] }, old);
  assert.deepEqual(again(first, patches({ updates: null }, old)), { "patch-windows-update": "unknown", "patch-windows-stale": "unknown" });
  assert.deepEqual(again(first, patches({ updates: [] }, old)), { "patch-windows-update": "fixed", "patch-windows-stale": "unknown" }, "it doesn't say when it last looked");
  assert.deepEqual(again(first, patches({ last: "2027-01-01" }, old)), { "patch-windows-update": "fixed", "patch-windows-stale": "fixed" });
});

test("Windows: a build the list can't judge, and just below the fix where hotpatching hides it", () => {
  const first = patches({ build: "26100", ubr: 1000 });
  assert.deepEqual(Object.keys(again(first, first)), ["patch-windows-attacked"]);
  assert.deepEqual(again(first, patches({ build: "26100", ubr: 4990 })), { "patch-windows-attacked": "unknown" });
  assert.deepEqual(again(first, patches({ build: "29999", ubr: 1 })), { "patch-windows-attacked": "unknown" });
});

test("Windows without the list gets no grade, whatever Windows Update says", () => {
  const grade = (r: AreaResult) => securityGrade([r], r.findings);
  const blind = grade(patches({ last: "2027-01-01", updates: [UPDATE] }, GONE))!;
  assert.equal(blind.grade, null);
  assert.match(blind.why, /^Not graded, .*couldn't be downloaded/);
  assert.equal(grade(patches({ last: "2027-01-01", updates: [UPDATE] }))!.grade, "C");
  assert.equal(grade(patches({ updates: null }))!.grade, "B", "the list alone is enough for a grade, never an A");
});

// ---------- Linux ----------

const pkg = (name: string, version: string, more = "") => `Package: ${name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: ${version}\n${more}\n`;
const DEB = { source: "Ubuntu's security data", terms: "", newest: "2026-12-30", issuedAt: KEV.issuedAt, rows: [[["nginx"], "1.24.0-2ubuntu7.5", "h", ["2026-9"]]], open: [] } as any;
const ubuntu = (status: string, over: Record<string, string> = {}): HostIO => {
  const files: Record<string, string> = { "/etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"', "/var/lib/dpkg/status": status, "/proc/sys/kernel/osrelease": "6.8.0-custom", ...over };
  return { platform: "linux", home: "/root", read: (p) => files[p] ?? null, list: () => null, run: () => null, stat: () => null };
};
const deb = (status: string) => look(ubuntu(status), (io, log, res) => checkPatches(io, log, res, { data: { kev: KEV, linux: DEB, age: 0, issuedAt: KEV.issuedAt, from: "download" } as PatchData }, NOW));

test("Linux: a package that now comes from somewhere the list doesn't cover", () => {
  const first = deb(pkg("nginx", "1.24.0-2ubuntu7"));
  assert.equal(first.coverage!.find((c) => c.check === "Missing patches")!.state, "part", "the kernel isn't from a package");
  assert.deepEqual(again(first, deb(pkg("nginx", "1.24.0-2ubuntu7.5"))), { "patch-serious": "fixed" });
  const moved = deb(pkg("nginx", "1.22.0-1~jammy", "Maintainer: NGINX Packaging <nginx-packaging@f5.com>\n"));
  assert.equal(moved.coverage!.find((c) => c.check === "Missing patches")!.state, "part");
  assert.deepEqual(again(first, moved), { "patch-serious": "unknown" });
  assert.deepEqual(again(first, deb(pkg("curl", "8"))), { "patch-serious": "fixed" }, "removed");
});

test("Linux: root the first time, not the second, with a gap both times", () => {
  const proc = (root: boolean): HostIO => {
    const files: Record<string, string> = { "/etc/passwd": "root:x:0:0::/root:/bin/bash\n", "/proc/9/cmdline": "x", "/proc/9/comm": "x", "/proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n", ...(root ? { "/etc/shadow": "root::1::::::\n", "/etc/sudoers": "ALL ALL=(ALL) NOPASSWD: ALL\n" } : {}) };
    return { platform: "linux", home: "/root", read: (p) => files[p] ?? null, list: (d) => (d === "/proc" ? ["9"] : null), run: (c) => (c === "nft" ? (root ? "" : "Operation not permitted") : null), link: () => (root ? "/tmp/x" : null), stat: () => null };
  };
  const all = (root: boolean) => look(proc(root), (io, log, res) => { checkWaysIn(io, log, res, NOW); checkIntruder(io, log, res, NOW); });
  const first = all(true);
  for (const c of ["Open ports and firewall", "Signs of a break-in"]) assert.equal(first.coverage!.find((x) => x.check === c)!.state, "part", c);
  const r = again(first, all(false));
  for (const id of ["firewall-none", "program-in-temp", "account-no-password", "admin-everyone"]) assert.equal(r[id], "unknown", id);
  assert.ok(Object.values(again(first, all(true))).every((o) => o === "open"));
});
