// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Missing patches on Windows: the system's build against the builds that carry Microsoft's fixes, the updates
// Windows itself knows it is missing, and installed programs attackers go for. Pure comparisons; the questions to
// Windows are at the end and only read.

import { PATCH_FORMAT } from "./patches.ts";

/** One flaw under attack in a program: the versions that fix it, and where it starts or ends when that is known. */
export interface ProgramHole {
  cve: string; // without "CVE-"
  added: string; // the day it joined CISA's list
  ransomware?: 1;
  /** One fixed version for each line of releases the maker keeps. */
  fixed?: string[];
  /** Spans the maker names instead: from, and the last version that has the flaw. */
  span?: [from: string, last: string][];
  from?: string;
}

export interface WindowsFile {
  format: typeof PATCH_FORMAT;
  distro: "windows";
  release: "all";
  issuedAt: string;
  newest: string;
  source: string;
  terms: string;
  /** "server-20348" or "desktop-26100": [the revision that carries the fix, the flaw, the day it joined CISA's list, ransomware]. */
  builds: Record<string, [revision: number, cve: string, added: string, ransomware: 0 | 1][]>;
  programs: Record<string, ProgramHole[]>;
}

// ---------- versions ----------

const nums = (v: string) => /^\D{0,3}(\d+(?:[._]\d+)*)/.exec(v.trim())?.[1].split(/[._]/).map(Number) ?? null;
const order = (a: number[], b: number[], parts = Math.max(a.length, b.length)) => {
  for (let i = 0; i < parts; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return d;
  }
  return 0;
};

/** How many leading numbers tell the maker's lines of releases apart: 1 for 128.3 and 131.0, 2 for 2026.1 and 2026.2. */
function lineDepth(fixed: number[][]): number {
  for (let d = 1; d <= 4; d++) if (new Set(fixed.map((f) => f.slice(0, d).join("."))).size === fixed.length) return d;
  return 4;
}

/** Whether a version still has the flaw. Null when the version can't be read. */
export function stillOpen(version: string, h: ProgramHole): boolean | null {
  const v = nums(version);
  if (!v) return null;
  if (h.span) return h.span.some(([from, last]) => {
    const l = nums(last)!;
    return order(v, nums(from) ?? [0]) >= 0 && order(v, l, l.length) <= 0;
  });
  const fixed = (h.fixed ?? []).map((f) => nums(f)).filter((f): f is number[] => Boolean(f)).sort((a, b) => order(a, b));
  if (!fixed.length) return null;
  if (h.from && order(v, nums(h.from) ?? [0]) < 0) return false;
  if (order(v, fixed[fixed.length - 1]) >= 0) return false;
  const d = lineDepth(fixed);
  return !fixed.some((f) => order(v, f, d) === 0 && order(v, f) >= 0);
}

/** The version to move to: the fix on the same line of releases, or the newest. */
export function moveTo(version: string, h: ProgramHole): string | null {
  const v = nums(version);
  const fixed = (h.fixed ?? []).filter((f) => nums(f)).sort((a, b) => order(nums(a)!, nums(b)!));
  if (!v || !fixed.length) return null;
  const d = lineDepth(fixed.map((f) => nums(f)!));
  return fixed.find((f) => order(nums(f)!, v, d) === 0) ?? fixed[fixed.length - 1];
}

// ---------- programs attackers go for ----------

export interface Program {
  key: string;
  title: string;
  /** The name Windows shows in its list of installed programs. */
  name: RegExp;
  publisher?: RegExp;
  /** Only installs whose version looks like this (Adobe sells two lines under one name). */
  version?: RegExp;
}

export const PROGRAMS: Program[] = [
  { key: "chrome", title: "Google Chrome", name: /^Google Chrome$/, publisher: /^Google/ },
  { key: "edge", title: "Microsoft Edge", name: /^Microsoft Edge$/ },
  { key: "firefox", title: "Mozilla Firefox", name: /^Mozilla Firefox\b/, publisher: /^Mozilla/ },
  { key: "thunderbird", title: "Mozilla Thunderbird", name: /^Mozilla Thunderbird\b/, publisher: /^Mozilla/ },
  { key: "acrobat", title: "Adobe Acrobat", name: /^Adobe Acrobat\b/, publisher: /^Adobe/, version: /^\d+\.\d+\.[012]\d{4}$/ },
  { key: "acrobat-classic", title: "Adobe Acrobat (fixed release)", name: /^Adobe Acrobat\b/, publisher: /^Adobe/, version: /^\d+\.\d+\.3\d{4}$/ },
  { key: "7zip", title: "7-Zip", name: /^7-Zip\b/, publisher: /Pavlov/ },
  { key: "winrar", title: "WinRAR", name: /^WinRAR\b/, publisher: /win\.rar/ },
  { key: "notepadpp", title: "Notepad++", name: /^Notepad\+\+/ },
  { key: "vmware-tools", title: "VMware Tools", name: /^VMware Tools$/ },
  { key: "screenconnect", title: "ConnectWise ScreenConnect (server)", name: /^(?:ConnectWise )?(?:ScreenConnect|Control)$/, publisher: /ConnectWise|ScreenConnect/ },
  { key: "papercut", title: "PaperCut", name: /^PaperCut (?:NG|MF)\b/ },
  { key: "teamcity", title: "JetBrains TeamCity (server)", name: /^(?:JetBrains )?TeamCity(?: \d[\d.]*)?$/ },
  { key: "crushftp", title: "CrushFTP", name: /^CrushFTP\b/ },
  { key: "wingftp", title: "Wing FTP Server", name: /^Wing FTP Server\b/ },
  { key: "servu", title: "SolarWinds Serv-U", name: /^(?:SolarWinds )?Serv-U\b/ },
  { key: "centrestack", title: "Gladinet CentreStack", name: /CentreStack/ },
  { key: "triofox", title: "Gladinet Triofox", name: /Triofox/i },
  { key: "forticlient-ems", title: "FortiClient EMS", name: /^FortiClient (?:Endpoint Management Server|EMS)\b/ },
  { key: "veeam-backup", title: "Veeam Backup & Replication", name: /^Veeam Backup (?:&|and) Replication(?: Server)?$/ },
  { key: "ws-ftp", title: "Progress WS_FTP Server", name: /^(?:Progress |Ipswitch )?WS_FTP Server\b/ },
];

export interface InstalledProgram { name: string; version: string; publisher: string }

export function programOf(p: InstalledProgram): Program | null {
  return PROGRAMS.find((x) => x.name.test(p.name) && (!x.publisher || x.publisher.test(p.publisher)) && (!x.version || x.version.test(p.version))) ?? null;
}

export interface ProgramAnswer { program: Program; version: string; holes: ProgramHole[]; moveTo: string | null }

/** Installed programs with a flaw attackers use, and how many were judged at all. */
export function matchPrograms(installed: InstalledProgram[], file: WindowsFile): { open: ProgramAnswer[]; judged: string[]; others: number; /** On the list, with a version nobody can compare. */ unread: string[] } {
  const open: ProgramAnswer[] = [];
  const judged = new Set<string>();
  const unread = new Set<string>();
  let others = 0;
  const seen = new Set<string>();
  for (const p of installed) {
    const program = programOf(p);
    const rows = program && file.programs[program.key];
    if (!program || !rows) {
      if (program) unread.add(program.title);
      others++;
      continue;
    }
    const k = `${program.key} ${p.version}`;
    if (seen.has(k)) continue;
    seen.add(k);
    const answers = rows.map((h) => ({ h, open: stillOpen(p.version, h) }));
    if (answers.every((a) => a.open === null)) {
      unread.add(program.title);
      others++;
      continue;
    }
    judged.add(program.title);
    const holes = answers.filter((a) => a.open).map((a) => a.h).sort((a, b) => (a.added < b.added ? 1 : -1));
    if (!holes.length) continue;
    const targets = holes.map((h) => moveTo(p.version, h)).filter((t): t is string => Boolean(t)).sort((a, b) => order(nums(b)!, nums(a)!));
    open.push({ program, version: p.version, holes, moveTo: targets[0] ?? null });
  }
  return { open, judged: [...judged].sort(), others, unread: [...unread].sort() };
}

// ---------- the build ----------

/** Hotpatching installs a fix under a build number a little below the usual one, without a restart. */
export const HOTPATCH_GAP = 127;

/** Flaws under attack whose fix this build doesn't have. "unsure" are those a hotpatch may have closed. */
export function matchBuild(build: number, revision: number, server: boolean, edition: string, file: WindowsFile): { open: [string, string, 0 | 1][]; unsure: string[]; need: number } | null {
  const rows = file.builds[`${server ? "server" : "desktop"}-${build}`];
  if (!rows) return null;
  const hot = build >= 26100 || /Azure|Turbine/i.test(edition);
  const behind = rows.filter(([r]) => revision < r);
  const unsure = hot ? behind.filter(([r]) => r - revision <= HOTPATCH_GAP) : [];
  const open = behind.filter((r) => !unsure.includes(r));
  return { open: open.map(([, c, a, w]) => [`CVE-${c}`, a, w] as [string, string, 0 | 1]).sort((a, b) => (a[1] < b[1] ? 1 : -1)), unsure: unsure.map(([, c]) => `CVE-${c}`), need: Math.max(0, ...behind.map(([r]) => r)) };
}

// ---------- the questions to Windows ----------

/** Installed programs and the system's build. Reads the registry only. */
export const INSTALLED_PS = [
  "$ErrorActionPreference='SilentlyContinue'",
  "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
  "$cv=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
  "$k='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
  "$p=@(Get-ItemProperty $k|Where-Object{$_.DisplayName -and $_.DisplayVersion}|ForEach-Object{@{n=[string]$_.DisplayName;v=[string]$_.DisplayVersion;p=[string]$_.Publisher}})",
  "$e='C:\\Program Files\\Microsoft\\Exchange Server\\V15\\bin\\ExSetup.exe'",
  "$x=(Get-Item $e).VersionInfo;$xv=if($x){'{0}.{1}.{2}.{3}' -f $x.FileMajorPart,$x.FileMinorPart,$x.FileBuildPart,$x.FilePrivatePart}else{''}",
  "$r=(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')",
  "@{build=[string]$cv.CurrentBuildNumber;ubr=[int]$cv.UBR;type=[string]$cv.InstallationType;edition=[string]$cv.EditionID;programs=$p;exchange=$xv;restart=[bool]$r}|ConvertTo-Json -Compress -Depth 4",
].join(";");

/** What Windows Update already knows. Online=$false keeps it to this machine's own record, so nothing is contacted. */
export const UPDATES_PS = [
  "$ErrorActionPreference='Stop'",
  "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
  "try{$s=New-Object -ComObject Microsoft.Update.Session;$q=$s.CreateUpdateSearcher();$q.Online=$false",
  "$l='';try{$d=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate;if($d){$l=([datetime]$d).ToString('yyyy-MM-dd')}}catch{}",
  "$u=@($q.Search('IsInstalled=0 and IsHidden=0').Updates|ForEach-Object{$c=@($_.Categories|ForEach-Object{$_.Name});@{t=[string]$_.Title;s=[string]$_.MsrcSeverity;k=@($_.KBArticleIDs);c=$c;d=$_.LastDeploymentChangeTime.ToString('yyyy-MM-dd')}})",
  "@{last=$l;updates=$u}|ConvertTo-Json -Compress -Depth 4}catch{@{error=[string]$_.Exception.Message}|ConvertTo-Json -Compress}",
].join(";");

export interface WindowsState { build: number; revision: number; server: boolean; edition: string; programs: InstalledProgram[]; exchange: string; restartDue: boolean }
const list = (x: unknown): any[] => (Array.isArray(x) ? x : x === null || x === undefined || x === "" ? [] : [x]);

export function parseInstalled(json: string | null): WindowsState | null {
  let v: any;
  try {
    v = JSON.parse((json ?? "").trim());
  } catch {
    return null;
  }
  const build = Number(v?.build);
  if (!Number.isInteger(build) || build < 6000) return null;
  return {
    build, revision: Number(v.ubr) || 0, server: /server/i.test(String(v.type ?? "")), edition: String(v.edition ?? ""), exchange: String(v.exchange ?? ""), restartDue: v.restart === true,
    programs: list(v.programs).map((p) => ({ name: String(p?.n ?? "").trim(), version: String(p?.v ?? "").trim(), publisher: String(p?.p ?? "").trim() })).filter((p) => p.name),
  };
}

export interface MissingUpdate { title: string; severity: string; kb: string; since: string }
export interface UpdateRecord { last: string | null; missing: MissingUpdate[] }

/** Security updates only. Definition files for the antivirus and drivers come and go daily, so they aren't counted. */
export function parseUpdates(json: string | null): UpdateRecord | null {
  let v: any;
  try {
    v = JSON.parse((json ?? "").trim());
  } catch {
    return null;
  }
  if (!v || v.error || !("updates" in v)) return null;
  const missing = list(v.updates).filter((u) => {
    const c = list(u?.c).map(String).join("|");
    return !/Definition Updates|Drivers/i.test(c) && (/Security Updates|Critical Updates/i.test(c) || String(u?.s ?? "") || /Security|Cumulative Update for/i.test(String(u?.t ?? "")) && !/Preview/i.test(String(u?.t ?? "")));
  }).map((u) => ({ title: String(u.t ?? "").slice(0, 200), severity: String(u.s ?? ""), kb: list(u.k).length ? `KB${String(list(u.k)[0]).replace(/\D/g, "")}` : "", since: String(u.d ?? "") }));
  return { last: /^\d{4}-\d\d-\d\d$/.test(v.last) ? v.last : null, missing };
}
