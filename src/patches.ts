// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Missing patches: what is installed on this machine against the distribution's own record of which package version
// carries the fix. Everything here is a comparison between two lists, so it can be tested without a machine.
//
// Why the distribution's record and not a public list of version numbers: distributions fix a hole without raising the
// program's version. Ubuntu's OpenSSL still says 3.0.13 after years of fixes. Compared by number it looks open; compared
// with Ubuntu's own record it is judged right. The whole package version is compared, by the distribution's own rules.

import { compareDeb } from "./feed.ts";

export const PATCH_FORMAT = "hardkeel-benthic-patches/v1";

/** critical, high, medium, low, unknown (the source gave no rating). "n" never reaches a file. */
export type Sev = "c" | "h" | "m" | "l" | "u" | "n";
export const SEV_WORD: Record<Sev, string> = { c: "critical", h: "high", m: "medium", l: "low", u: "not rated", n: "negligible" };
const SEV_RANK: Record<Sev, number> = { c: 0, h: 1, m: 2, u: 3, l: 4, n: 5 };

/** Packages, the version that carries the fix, how serious, which flaws (without "CVE-"), and what is special about it. */
export type PatchRow = [names: string[], fixed: string, sev: Sev, cves: string[], extra?: { note?: "pro" | "eus"; stream?: string; /** From the maker this system is rebuilt from. */ kin?: 1 }];

/**
 * 2.48-10.el9_7.1 beside 2.48-10.el9_8.1: the same package with as many fixes on top, built for an earlier minor
 * release. The list of another maker can't show that it lacks one, so it isn't called open.
 */
export function rebuiltBefore(have: string, fixed: string): boolean {
  const read = (v: string) => /^(?:\d+:)?(.+)\.el(\d+)_\d+\.(\d+)$/.exec(v);
  const a = read(have);
  const b = read(fixed);
  return Boolean(a && b) && a![1] === b![1] && a![2] === b![2] && Number(a![3]) >= Number(b![3]);
}

export interface PatchFile {
  format: string;
  distro: string;
  release: string;
  issuedAt: string;
  newest: string; // day of the newest record it was made from
  source: string;
  terms: string;
  rows: PatchRow[];
  /** Flaws with no fix yet: the package, how many, and the ones attackers use. */
  open: [string, number, string[]?][];
  /** Ubuntu: the packages each source still builds, where that isn't just one of the same name. */
  built?: Record<string, string[]>;
}

export interface KevFile {
  format: string;
  distro: "kev";
  issuedAt: string;
  newest: string;
  source: string;
  terms: string;
  /** reach 1: its public record says it works over the network, with no sign-in and nobody tricked. */
  cves: Record<string, [added: string, ransomware: 0 | 1, reach?: 1]>;
}

// ---------- version order ----------

/** RPM's version order for one part (version or release). */
export function rpmPart(a: string, b: string): number {
  let i = 0;
  let j = 0;
  const plain = (c: string | undefined) => c !== undefined && /[A-Za-z0-9~^]/.test(c);
  for (;;) {
    while (i < a.length && !plain(a[i])) i++;
    while (j < b.length && !plain(b[j])) j++;
    // ~ sorts before anything, the end included. ^ sorts after the end and before anything else.
    if (a[i] === "~" || b[j] === "~") {
      if (a[i] !== "~") return 1;
      if (b[j] !== "~") return -1;
      i++; j++;
      continue;
    }
    if (a[i] === "^" || b[j] === "^") {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== "^") return 1;
      if (b[j] !== "^") return -1;
      i++; j++;
      continue;
    }
    if (i >= a.length || j >= b.length) return i >= a.length ? (j >= b.length ? 0 : -1) : 1;
    const digits = /\d/.test(a[i]);
    const kind = digits ? /^\d+/ : /^[A-Za-z]+/;
    const x = kind.exec(a.slice(i))![0];
    const y = kind.exec(b.slice(j))?.[0];
    if (y === undefined) return digits ? 1 : -1; // a number is newer than letters
    i += x.length;
    j += y.length;
    if (digits) {
      const p = x.replace(/^0+/, "");
      const q = y.replace(/^0+/, "");
      if (p.length !== q.length) return p.length - q.length;
      if (p !== q) return p < q ? -1 : 1;
    } else if (x !== y) return x < y ? -1 : 1;
  }
}

/** RPM's order for epoch:version-release. A missing epoch is 0. */
export function compareRpm(a: string, b: string): number {
  const split = (v: string) => {
    const e = /^(\d+):(.*)$/.exec(v);
    const rest = e ? e[2] : v;
    const i = rest.lastIndexOf("-");
    return { epoch: e ? Number(e[1]) : 0, version: i < 0 ? rest : rest.slice(0, i), release: i < 0 ? "" : rest.slice(i + 1) };
  };
  const A = split(a);
  const B = split(b);
  return A.epoch - B.epoch || rpmPart(A.version, B.version) || (A.release && B.release ? rpmPart(A.release, B.release) : 0);
}

const APK_SUFFIX = ["alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"];
/** Alpine's order: numbers, one letter, suffixes such as _rc1 or _p2, then the -r build number. */
export function compareApk(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^(\d+(?:\.\d+)*)([a-z]?)((?:_[a-z]+\d*)*)(?:-r(\d+))?$/.exec(v.trim());
    return m ? { nums: m[1].split("."), letter: m[2], suffix: [...m[3].matchAll(/_([a-z]+)(\d*)/g)].map((s) => [APK_SUFFIX.indexOf(s[1]), Number(s[2] || 0)]), rel: Number(m[4] ?? 0) } : null;
  };
  const A = parse(a);
  const B = parse(b);
  if (!A || !B) return a === b ? 0 : rpmPart(a, b);
  for (let i = 0; i < Math.max(A.nums.length, B.nums.length); i++) {
    if (A.nums[i] === undefined) return -1;
    if (B.nums[i] === undefined) return 1;
    const d = Number(A.nums[i]) - Number(B.nums[i]);
    if (d) return d;
  }
  if (A.letter !== B.letter) return A.letter < B.letter ? -1 : 1;
  const none = [APK_SUFFIX.indexOf(""), 0];
  for (let i = 0; i < Math.max(A.suffix.length, B.suffix.length); i++) {
    const [p, n] = A.suffix[i] ?? none;
    const [q, k] = B.suffix[i] ?? none;
    if (p !== q) return p - q;
    if (n !== k) return n - k;
  }
  return A.rel - B.rel;
}

// ---------- what is installed ----------

export interface Installed {
  name: string;
  version: string; // epoch included where there is one
  /** The source package it was built from, and that package's version where it differs. */
  source: string;
  sourceVersion: string;
  /** RPM module stream, e.g. nodejs:24. */
  stream?: string;
  arch?: string;
  /** Who it came from, when not the distribution. */
  foreign?: string;
}

/** Marks that other people's repositories put in a Debian package's version. */
const FOREIGN_DEB: [RegExp, string][] = [
  [/\.pgdg\d/, "PostgreSQL's own repository"],
  [/sury|\+0~\d{8}/, "the Sury repository"],
  [/nodesource/, "NodeSource"],
  [/~ppa|ppa\d/i, "a personal package archive"],
  [/~(?:ubuntu\.\d\d\.\d\d|debian\.\d+)~/, "the maker's own repository"], // Docker's
  [/^\d[\d.]*-\d+~(?:bookworm|trixie|bullseye|jammy|noble|focal|resolute)$/, "the maker's own repository"], // nginx.org's
  [/\+maria~|~mariadb/, "MariaDB's own repository"],
];
const foreignDeb = (v: string) => FOREIGN_DEB.find(([re]) => re.test(v))?.[1];

/** Debian and Ubuntu: every package that is really installed, with the source it was built from. */
export function readDpkg(status: string): Installed[] {
  const out: Installed[] = [];
  for (const block of status.split(/\r?\n\r?\n/)) {
    const f = (k: string) => new RegExp(`^${k}: *(.+?) *$`, "m").exec(block)?.[1];
    const name = f("Package");
    const version = f("Version");
    const state = f("Status");
    if (!name || !version || (state && !/ installed$/.test(state))) continue;
    const src = /^(\S+)(?: \(([^)]+)\))?$/.exec(f("Source") ?? "");
    const foreign = foreignDeb(version);
    out.push({ name, version, source: src?.[1] ?? name, sourceVersion: src?.[2] ?? version, arch: f("Architecture"), ...(foreign ? { foreign } : {}) });
  }
  return out;
}

/** Alpine: the installed list, with each package's origin. */
export function readApk(db: string): Installed[] {
  return db.split(/\r?\n\r?\n/).flatMap((b) => {
    const f = (k: string) => new RegExp(`^${k}:(.+)$`, "m").exec(b)?.[1].trim();
    const name = f("P");
    const version = f("V");
    return name && version ? [{ name, version, source: f("o") ?? name, sourceVersion: version, arch: f("A") }] : [];
  });
}

/** The question for rpm: one package a line, parts split by tabs. */
export const RPM_ASK = "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{VENDOR}\\t%{MODULARITYLABEL}\\n";
export const RPM_ASK_OLD = RPM_ASK.replace("\\t%{MODULARITYLABEL}", "");

/** Who signs off on packages in each distribution. Anyone else's package isn't judged by its record. */
const RPM_VENDOR: Record<string, RegExp> = {
  rhel: /^Red Hat/i, almalinux: /^(?:AlmaLinux|CloudLinux)/i, rocky: /^Rocky/i, "opensuse-leap": /^(?:SUSE|openSUSE)/i, "opensuse-tumbleweed": /^(?:SUSE|openSUSE)/i, sles: /^(?:SUSE|openSUSE)/i,
};

export function readRpm(text: string, distro: string): Installed[] {
  return text.split(/\r?\n/).flatMap((l) => {
    const p = l.split("\t");
    if (p.length < 7 || p[0] === "gpg-pubkey") return [];
    const [name, epoch, version, release, arch, srpm, vendor, label] = p;
    const evr = `${Number(epoch) || 0}:${version}-${release}`;
    const s = /^(.+)-([^-]+)-([^-]+)\.(?:no)?src\.rpm$/.exec(srpm);
    const stream = label && !/^\(none\)$|^$/.test(label) ? label.split(":").slice(0, 2).join(":") : undefined;
    const ours = RPM_VENDOR[distro];
    const foreign = ours && !ours.test(vendor) ? (/^\(none\)$|^$/.test(vendor) ? "an unnamed maker" : vendor.slice(0, 60)) : undefined;
    return [{ name, version: evr, source: s?.[1] ?? name, sourceVersion: s ? `${Number(epoch) || 0}:${s[2]}-${s[3]}` : evr, arch, ...(stream ? { stream } : {}), ...(foreign ? { foreign } : {}) }];
  });
}

// ---------- the match ----------

export interface Hole {
  /** The source package: what an update replaces as one. */
  source: string;
  /** The installed packages that came from it and are behind. */
  packages: string[];
  /** Everything installed from that source. Updated together, since headers and libraries insist on the same version. */
  together: string[];
  installed: string;
  /** The version that closes all of them. */
  fixed: string;
  sev: Sev;
  cves: string[];
  /** Those on CISA's list, the most recent first. */
  attacked: { cve: string; added: string; ransomware: boolean; reach?: true }[];
  /** The fix is only in Ubuntu Pro or SUSE's long-term support. */
  subscription: boolean;
}

export interface PatchResult {
  holes: Hole[];
  /** A fixed kernel is installed and waits for a restart. */
  restart: { running: string; waiting: string; hole: Hole } | null;
  /** Under attack, and the distribution has no fix yet. */
  noFixYet: { source: string; installed: string; attacked: Hole["attacked"] }[];
  /** Flaws without a fix, counted over what is installed. */
  waiting: number;
  judged: number;
  /** Not from the distribution: name of the maker and how many. */
  foreign: { from: string; packages: string[] }[];
  /** Installed but no longer built by the distribution, and behind on a fix. */
  gone: string[];
  /** Why the kernel wasn't judged, when it wasn't. */
  kernelNote?: string;
}

const KERNEL_FLAVORS = "aws|azure|vmware|gcp|gke|gkeop|hwe|ibm|intel|kvm|lowlatency|nvidia|oem|oracle|raspi|realtime|riscv|bluefield|fips|xilinx|laptop|starfive|allwinner|iot";
const KERNEL_SOURCE = new RegExp(`^linux(?:-signed)?(?:-(?:${KERNEL_FLAVORS})(?:-[\\w.-]+)?|-(?:amd64|arm64|i386))?$`);
/** Headers and debugging files. The records leave them out, and nothing in them runs. */
const NOT_RUN = /-(?:dev|dbg|dbgsym|doc)$/;
/** Firmware that stays behind with every driver version, as old kernels do. Only the driver decides which is used. */
const LEFT_BEHIND = /^nvidia-firmware-\d/;
const kernelBase = (s: string) => s.replace(/-signed/, "").replace(/-(?:amd64|arm64|i386)$/, "");
const RPM_KERNEL = /^kernel(?:-rt|-64k|-default)?(?:-core)?$/;
const distTag = (v: string) => /\.el(\d+_\d+)/.exec(v)?.[1];
const streamOf = (v: string) => /\.module[+_]/.test(v);
const twoNumbers = (v: string) => /^(?:\d+:)?(\d+(?:\.\d+)?)/.exec(v)?.[1];

export type Family = "deb" | "rpm" | "apk";

export function matchPatches(family: Family, installed: Installed[], file: PatchFile, kev: KevFile, runningKernel: string | null): PatchResult {
  const cmp = family === "deb" ? compareDeb : family === "apk" ? compareApk : compareRpm;
  const byName = new Map<string, PatchRow[]>();
  for (const r of file.rows) for (const n of r[0]) {
    const l = byName.get(n);
    if (l) l.push(r);
    else byName.set(n, [r]);
  }
  const attacked = (cves: Iterable<string>) => [...cves].filter((c) => kev.cves[c]).map((c) => ({ cve: `CVE-${c}`, added: kev.cves[c][0], ransomware: kev.cves[c][1] === 1, ...(kev.cves[c][2] ? { reach: true as const } : {}) })).sort((a, b) => (a.added < b.added ? 1 : -1));
  const out: PatchResult = { holes: [], restart: null, noFixYet: [], waiting: 0, judged: 0, foreign: [], gone: [] };

  // ---- which packages count ----
  const foreign = new Map<string, Set<string>>();
  const kernels: Installed[] = [];
  const counted: Installed[] = [];
  for (const p of installed) {
    if (LEFT_BEHIND.test(p.name)) continue;
    if (p.foreign) {
      const s = foreign.get(p.foreign) ?? new Set<string>();
      s.add(p.name);
      foreign.set(p.foreign, s);
      continue;
    }
    // A kernel's package also gives headers, tools and older kernels. Only the one that runs can be attacked.
    const kernel = family === "deb" ? KERNEL_SOURCE.test(p.source) : family === "rpm" ? /^kernel(?:-rt|-default|-source)?$/.test(p.source) : /^linux-(?:lts|virt|stable)$/.test(p.source);
    if (!kernel) counted.push(p);
    else if (family === "deb" ? /^linux-image-(?:unsigned-)?\d/.test(p.name) : family === "rpm" ? RPM_KERNEL.test(p.name) : p.name === p.source) kernels.push(p);
  }
  out.foreign = [...foreign].map(([from, s]) => ({ from, packages: [...s].sort() })).sort((a, b) => b.packages.length - a.packages.length);

  const missing = (p: Installed): { rows: PatchRow[]; fixedIn: Map<string, string> } => {
    const name = family === "rpm" ? p.name : kernelBase(p.source);
    const have = family === "rpm" ? p.version : p.sourceVersion;
    const rows = (byName.get(name) ?? []).filter(([, fixed, , , x]) => {
      if (family !== "rpm") return true;
      const mod = streamOf(fixed);
      const modHere = Boolean(p.stream) || streamOf(have);
      if (mod !== modHere) return false;
      if (!mod) return true;
      return x?.stream && p.stream ? x.stream === p.stream : twoNumbers(fixed) === twoNumbers(have);
    });
    // Long-term branches of Red Hat get the same fix under a lower number. A package on that branch that has it is fixed.
    const tag = distTag(have);
    const done = new Set(rows.filter(([, fixed, , , x]) => x?.note === "eus" && tag && distTag(fixed) === tag && cmp(have, fixed) >= 0).flatMap((r) => r[3]));
    const open = new Set(rows.filter((r) => !r[4]?.note).flatMap((r) => r[3]));
    const fixedIn = new Map<string, string>();
    const behind = rows.filter(([, fixed, , cves, x]) => {
      if (x?.note === "eus" || cmp(have, fixed) >= 0) return false;
      if (x?.kin && rebuiltBefore(have, fixed)) return false;
      if (x?.note === "pro" && cves.every((c) => open.has(c))) return false;
      return cves.some((c) => !done.has(c));
    });
    for (const r of behind) for (const c of r[3]) if (!done.has(c)) fixedIn.set(c, r[1]);
    return { rows: behind, fixedIn };
  };

  const gone = new Set<string>();
  const hole = (source: string, list: Installed[]): Hole | null => {
    const packages: string[] = [];
    const cves = new Set<string>();
    let fixed = "";
    let sev: Sev = "n";
    let pro = true;
    for (const p of list) {
      const m = missing(p);
      if (!m.rows.length) continue;
      // Not built any more, so no update can replace it. It goes when the package that took its place comes in.
      const built = file.built?.[source];
      if (built && !built.includes(p.name) && !/^linux-image-/.test(p.name)) {
        if (!NOT_RUN.test(p.name)) gone.add(p.name);
        continue;
      }
      packages.push(p.name);
      for (const r of m.rows) {
        for (const c of r[3]) if (m.fixedIn.has(c)) cves.add(c);
        if (!fixed || cmp(r[1], fixed) > 0) fixed = r[1];
        if (SEV_RANK[r[2]] < SEV_RANK[sev]) sev = r[2];
        if (r[4]?.note !== "pro") pro = false;
      }
    }
    if (!packages.length) return null;
    const first = list.find((p) => p.name === packages[0])!;
    return { source, packages: [...new Set(packages)].sort(), together: [...new Set(list.map((p) => p.name))].filter((n) => !gone.has(n)).sort(), installed: family === "rpm" ? first.version : first.sourceVersion, fixed, sev, cves: [...cves].sort().map((c) => `CVE-${c}`), attacked: attacked(cves), subscription: pro };
  };

  const groups = new Map<string, Installed[]>();
  for (const p of counted) groups.set(p.source, [...(groups.get(p.source) ?? []), p]);
  for (const [source, list] of groups) {
    out.judged += list.length;
    const h = hole(source, list);
    if (h) out.holes.push(h);
  }

  // ---- the kernel that runs ----
  if (runningKernel && kernels.length) {
    const release = (p: Installed) => (family === "deb" ? p.name.replace(/^linux-image-(?:unsigned-)?/, "") : family === "rpm" ? `${p.version.replace(/^\d+:/, "")}.${p.arch}` : p.version);
    const same = (p: Installed) => (family === "apk" ? runningKernel.startsWith(p.version.replace(/-r(\d+)$/, "-$1")) : release(p) === runningKernel || runningKernel.startsWith(`${release(p)}+`));
    const running = kernels.find(same);
    if (running) {
      out.judged++;
      const h = hole(kernelBase(running.source), [running]);
      if (h) {
        const have = (p: Installed) => (family === "rpm" ? p.version : p.sourceVersion);
        const newer = kernels.filter((p) => p.name.replace(/\d[\d.]*-\d+/, "") === running.name.replace(/\d[\d.]*-\d+/, "") && cmp(have(p), h.fixed) >= 0).sort((a, b) => cmp(have(b), have(a)))[0];
        if (newer) out.restart = { running: runningKernel, waiting: release(newer), hole: h };
        else out.holes.push(h);
      }
    } else out.kernelNote = `the running kernel (${runningKernel}) didn't come from a package installed here`;
  } else out.kernelNote = runningKernel ? `the running kernel (${runningKernel}) didn't come from a package installed here` : "the running kernel couldn't be read";

  out.gone = [...gone].sort();

  // ---- flaws nobody has fixed yet ----
  const here = new Map<string, string>();
  for (const p of counted) here.set(family === "rpm" ? p.name : p.source, family === "rpm" ? p.version : p.sourceVersion);
  for (const [name, n, used] of file.open) {
    const v = here.get(name);
    if (!v) continue;
    out.waiting += n;
    if (used?.length) out.noFixYet.push({ source: name, installed: v, attacked: attacked(used) });
  }

  // Under attack first, newest first; then how serious; then how many.
  out.holes.sort((a, b) => b.attacked.length - a.attacked.length && (Number(b.attacked.length > 0) - Number(a.attacked.length > 0) || ((a.attacked[0]?.added ?? "") < (b.attacked[0]?.added ?? "") ? 1 : -1)) || SEV_RANK[a.sev] - SEV_RANK[b.sev] || b.cves.length - a.cves.length || (a.source < b.source ? -1 : 1));
  return out;
}
