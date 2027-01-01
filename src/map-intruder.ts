// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Signs of a break-in: what intruders leave running and what they set to start again. It reads process details, start-up
// entries and the package manager's own check of a few programs. A sign is only called certain when honest software
// doesn't do it. The rest is listed for a person to look at, in words that say so. A clean result is no proof: a good
// intruder can hide from everything that runs on the machine itself.

import type { ActivityLog } from "./map-activity.ts";
import type { HostIO } from "./map-host.ts";
import type { AreaResult, MapFinding } from "./map-types.ts";
import { readPasswd } from "./map-ways-in.ts";

export const SIGNS = "Sign of a break-in";
/** Keys changed this recently are worth a question. */
export const FRESH_DAYS = 17;
const CHECK = "Signs of a break-in";
const DAY = 86_400_000;

const base = { area: "host" as const, primitive: "setting" as const, risk: "exposed" as const, internetFacing: false, audit: true as const, algorithm: SIGNS };
const some = (l: string[], max = 4) => (l.length <= max ? l.join(", ") : `${l.slice(0, max).join(", ")} and ${l.length - max} more`);
const LOOK = "Before you change anything, write down what you see and when, and take the machine off the network if you can. Then find out how it got there, because removing it alone leaves the way in open.";

export interface Odd { /** True when honest software doesn't do this. */ sure: boolean; what: string }

// ---------- commands ----------

const SHELL = String.raw`(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k)?sh\b`;
/** What is odd about a command that starts by itself, or null. */
export function oddCommand(c: string): Odd | null {
  if (/\/dev\/(?:tcp|udp)\//.test(c) && /\b(?:ba|z)?sh\s+-i\b|0>&1|\bexec\s+\d+<>/.test(c)) return { sure: true, what: "hands a command line to another computer" };
  if (/\b(?:nc|ncat|netcat)\b[^|;&]*\s-\w*e\b/.test(c)) return { sure: true, what: "hands a command line to another computer" };
  if (new RegExp(String.raw`\bbase64\s+(?:-d|-D|--decode)\b[^;&]*\|\s*${SHELL}`).test(c)) return { sure: true, what: "runs a command that was written so nobody can read it" };
  if (/(?:^|[\s;&|"'(=])\/dev\/shm\/[^\s"']+/.test(c) && !/\b(?:rm|df|ls|mount|find|du|stat)\b/.test(c)) return { sure: true, what: "runs something from /dev/shm, which is memory and is empty after every restart" };
  if (new RegExp(String.raw`\b(?:curl|wget)\b[^;&]*\|\s*${SHELL}`).test(c) || /\b(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:\$\(|<\()\s*(?:curl|wget)\b/.test(c)) return { sure: false, what: "fetches a script from the internet and runs it unseen" };
  const first = /^(?:[@+:!-]*)(?:\/usr\/bin\/env\s+)?(?:(?:\/\S*\/)?(?:nohup|sudo|(?:ba|z|da)?sh|python3?|perl)\s+)?["']?(\/(?:var\/)?tmp\/[^\s"']+)/.exec(c.trim());
  return first ? { sure: false, what: "runs something from a folder for temporary files" } : null;
}

/** The commands in a cron file. System files name the account before the command. */
export function cronCommands(text: string, withAccount: boolean): string[] {
  return text.split(/\r?\n/).flatMap((l) => {
    if (/^\s*(?:#|$|\w+\s*=)/.test(l)) return [];
    const m = /^\s*(?:@\w+|(?:\S+\s+){4}\S+)\s+(.*)$/.exec(l);
    return m ? [withAccount ? m[1].replace(/^\S+\s+/, "") : m[1]] : [];
  });
}

const unitCommands = (text: string) => [...text.matchAll(/^\s*Exec(?:Start|StartPre|StartPost|Reload)\s*=\s*(.+)$/gm)].map((m) => m[1]);
const scriptLines = (text: string) => text.split(/\r?\n/).filter((l) => !/^\s*#/.test(l));

function startUps(io: HostIO, homes: { name: string; home: string }[]): { where: string; commands: string[] }[] {
  const out: { where: string; commands: string[] }[] = [];
  const add = (where: string, read: (t: string) => string[]) => { const t = io.read(where); if (t) out.push({ where, commands: read(t) }); };
  const each = (dir: string, re: RegExp, read: (t: string) => string[]) => { for (const n of (io.list(dir) ?? []).filter((x) => re.test(x)).sort().slice(0, 400)) add(`${dir}/${n}`, read); };
  add("/etc/crontab", (t) => cronCommands(t, true));
  each("/etc/cron.d", /^[^.]/, (t) => cronCommands(t, true));
  for (const d of ["/var/spool/cron/crontabs", "/var/spool/cron", "/etc/crontabs"]) each(d, /^[\w.-]+$/, (t) => cronCommands(t, false));
  for (const d of ["hourly", "daily", "weekly", "monthly"]) each(`/etc/cron.${d}`, /^[^.]/, scriptLines);
  for (const d of ["/etc/systemd/system", "/usr/local/lib/systemd/system", "/run/systemd/system"]) each(d, /\.service$/, unitCommands);
  add("/etc/rc.local", scriptLines);
  each("/etc/profile.d", /\.sh$/, scriptLines);
  for (const h of homes) {
    for (const f of [".bashrc", ".profile", ".bash_profile", ".zshrc"]) add(`${h.home}/${f}`, scriptLines);
    each(`${h.home}/.config/systemd/user`, /\.service$/, unitCommands);
  }
  return out;
}

// ---------- running programs ----------

// Names of the kernel's own threads. They never have a command line, so a program showing one has dressed up.
const KERNEL_NAME = /^\[(?:kworker|kthreadd|ksoftirqd|migration|rcu_|khugepaged|kswapd|jbd2|watchdog|kauditd|kblockd|netns|cpuhp|kcompactd|kdevtmpfs|oom_reaper|writeback|khungtaskd|scsi_|ext4-)[^\]]*\](?:\s|$)/;
const HONEST = /^\/memfd:(?:runc|crun|systemd|libcontainer)|^\/tmp\/\.mount_|^\/(?:var\/)?tmp\/go-build/;

export function oddProcesses(io: HostIO): { dressed: string[]; gone: string[]; temp: string[]; hidden: number } {
  const r = { dressed: [] as string[], gone: [] as string[], temp: [] as string[], hidden: 0 };
  for (const pid of (io.list("/proc") ?? []).filter((n) => /^\d+$/.test(n))) {
    const line = (io.read(`/proc/${pid}/cmdline`) ?? "").replace(/\0+$/, "").replace(/\0/g, " ");
    if (!line) continue; // a kernel thread, or already gone
    const exe = io.link?.(`/proc/${pid}/exe`) ?? null;
    const name = (io.read(`/proc/${pid}/comm`) ?? "").trim() || "?";
    if (KERNEL_NAME.test(line.trim())) r.dressed.push(`process ${pid}, shown as ${line.trim().slice(0, 40)}`);
    if (!exe) r.hidden++;
    else if (HONEST.test(exe)) continue;
    else if (/^\/memfd:/.test(exe) || (/^\/(?:var\/tmp|tmp|dev\/shm)\//.test(exe) && / \(deleted\)$/.test(exe))) r.gone.push(`${name} (process ${pid}, ${exe.replace(/ \(deleted\)$/, "").slice(0, 80)})`);
    else if (/^\/(?:var\/tmp|tmp|dev\/shm)\//.test(exe)) r.temp.push(`${name} (process ${pid}, ${exe.slice(0, 80)})`);
  }
  return r;
}

// ---------- programs that were swapped ----------

/** What intruders swap: the programs that take passwords, and the ones that would show them. */
const WATCHED = ["openssh-server", "openssh-clients", "openssh-client", "coreutils", "coreutils-single", "procps", "procps-ng", "libpam-modules", "pam", "login", "shadow-utils", "sudo", "bash", "systemd", "util-linux", "iproute2", "iproute", "net-tools", "cron", "cronie"];

/** Files whose contents differ from the package they came from. Settings files are meant to differ, so they don't count. */
export const changedFiles = (out: string): string[] => out.split(/\r?\n/).flatMap((l) => { const m = /^..5\S{5,7}\s+(?:([cdglr])\s+)?(\/.+)$/.exec(l); return m && !m[1] ? [m[2]] : []; });

const PRELOAD_KNOWN = /oneagent|dynatrace|datadog|appdynamics|instana|jemalloc|tcmalloc|libeatmydata|newrelic|snoopy/i;

export function checkIntruder(io: HostIO, log: ActivityLog, res: AreaResult, now = Date.now()): void {
  if (!io.stat) return; // a container image
  if (io.platform === "win32") return checkWindowsIntruder(io, log, res);
  if (io.platform !== "linux") return;
  const gaps: string[] = [];
  const blind: string[] = io.read("/etc/shadow") === null ? ["*"] : []; // most of this is only shown to root

  const p = oddProcesses(io);
  log.record("host", "/proc/*/exe", "looked for programs with no file, in temporary folders, or dressed up as part of the system");
  if (p.dressed.length) res.findings.push({ ...base, ruleId: "intruder-fake-kernel", severity: "critical", target: some(p.dressed), title: "A program pretends to be part of the Linux kernel", fix: `Real kernel threads have no command line, so this one was made to go unnoticed. ${LOOK}` });
  if (p.gone.length) res.findings.push({ ...base, ruleId: "intruder-no-file", severity: "high", target: some(p.gone), title: "A program runs with no file behind it", fix: `Intruders start a program from memory, or delete its file, so nobody finds it. A few honest tools do it too, such as some monitoring agents. Find out what it is: sudo ls -l /proc/NUMBER/exe and sudo cat /proc/NUMBER/cmdline, with the process number above. If nobody knows it, treat the machine as broken into. ${LOOK}` });
  if (p.temp.length) res.findings.push({ ...base, ruleId: "program-in-temp", severity: "medium", target: some(p.temp), title: "A program runs from a folder for temporary files", fix: "Installers and build tools do this for a while, and so do intruders. If it has run for days, or nobody knows it, find out where it came from." });
  if (p.hidden) gaps.push(`${p.hidden} ${p.hidden === 1 ? "program" : "programs"} can only be looked at as root`);

  const accounts = readPasswd(io.read("/etc/passwd") ?? "");
  const homes = accounts.filter((a) => a.home.startsWith("/") && a.home !== "/" && (a.uid === 0 || a.uid >= 1000) && !/nologin|false$/.test(a.shell));
  const starts = startUps(io, homes);
  log.record("host", "scheduled jobs, services and sign-in scripts", `read ${starts.length} files for commands that fetch, hide or run from temporary folders`);
  for (const s of starts) {
    const odd = s.commands.map(oddCommand).filter((x): x is Odd => x !== null).sort((a, b) => Number(b.sure) - Number(a.sure))[0];
    if (!odd) continue;
    res.findings.push({ ...base, ruleId: odd.sure ? "intruder-start-up" : "odd-start-up", severity: odd.sure ? "critical" : "high", target: s.where, title: `Something that starts by itself ${odd.what}`, fix: odd.sure ? `This is how intruders come back after a restart. ${LOOK}` : "Ask who set it up. If someone on your team did, keep a copy on this machine and run that, because whoever controls the other end, or the folder, controls this machine. If nobody did, treat the machine as broken into." });
  }
  if (accounts.length && io.list("/var/spool/cron/crontabs") === null && io.list("/var/spool/cron") !== null && io.read("/etc/shadow") === null) gaps.push("people's own scheduled jobs need root");

  const family = io.read("/var/lib/dpkg/status") !== null ? "deb" : io.list("/var/lib/rpm") !== null || io.list("/usr/lib/sysimage/rpm") !== null ? "rpm" : null;
  const owner = (f: string) => (family === "deb" ? /: \//.test(io.run("dpkg", ["-S", f]) ?? "") : family === "rpm" ? !/not owned|No such/i.test(io.run("rpm", ["-qf", f]) ?? "not owned") : null);
  const preload = (io.read("/etc/ld.so.preload") ?? "").split(/[\s:]+/).filter((x) => x && !x.startsWith("#"));
  const hide = preload.filter((f) => /^\/(?:tmp|var\/tmp|dev\/shm)\/|\/\.[^/]+/.test(f));
  const strange = preload.filter((f) => !hide.includes(f) && !PRELOAD_KNOWN.test(f) && owner(f) !== true);
  if (hide.length) res.findings.push({ ...base, ruleId: "intruder-preload", severity: "critical", target: `/etc/ld.so.preload: ${some(hide)}`, title: "A hidden library is loaded into every program on this machine", fix: `This is how rootkits hide files and programs from you, so what this machine shows can't be trusted. ${LOOK}` });
  if (strange.length) res.findings.push({ ...base, ruleId: "odd-preload", severity: "medium", target: `/etc/ld.so.preload: ${some(strange)}`, title: "A library that no package installed is loaded into every program", fix: "Some monitoring and hosting tools do this, and so do rootkits. Ask whoever runs this machine. If nobody knows it, treat the machine as broken into." });

  if (family) {
    const installed = family === "deb" ? [...(io.read("/var/lib/dpkg/status") ?? "").matchAll(/^Package: (\S+)\nStatus: \S+ \S+ installed/gm)].map((m) => m[1]).filter((n) => WATCHED.includes(n)) : WATCHED;
    const out = installed.length ? (family === "deb" ? io.run("dpkg", ["--verify", ...installed], 60_000) : io.run("rpm", ["-V", "--nodeps", "--noscripts", ...installed], 60_000)) : null;
    log.record("host", "sign-in and system tools", "asked the package manager whether they still are the files it installed");
    const changed = changedFiles(out ?? "").filter((f) => !/^\/(?:etc|usr\/share|var)\//.test(f));
    if (changed.length) res.findings.push({ ...base, ruleId: "program-swapped", severity: "critical", target: some(changed), title: `${changed.length === 1 ? "A system program isn't" : `${changed.length} system programs aren't`} the one your system installed`, fix: `Someone replaced ${changed.length === 1 ? "it" : "them"} after installation. Intruders swap sign-in programs to collect passwords. If nobody on your team did it on purpose, treat the machine as broken into and every password typed on it as known. ${LOOK}` });
    if (out === null && installed.length) blind.push("program-swapped");
    if (out === null && installed.length) gaps.push("the package manager didn't answer about swapped programs");
  } else gaps.push("this system's package manager can't tell whether programs were swapped");

  for (const h of homes) {
    const f = `${h.home}/.ssh/authorized_keys`;
    const at = io.stat(f)?.changed;
    if (at && now - at < FRESH_DAYS * DAY) res.skipped.push({ target: f, reason: `changed on ${new Date(at).toISOString().slice(0, 10)}. Whoever holds a key in it signs in as ${h.name}, so make sure your team made that change` });
  }
  res.checked.push("signs of a break-in");
  (res.coverage ??= []).push({ check: CHECK, state: gaps.length ? "part" : "done", why: [...gaps, "a clean result is no proof, because an intruder with root can hide from any program on the same machine"].join("; "), ...(blind.length ? { blind } : {}) });
}

// ---------- Windows ----------

export const INTRUDER_PS = [
  "$ErrorActionPreference='SilentlyContinue'",
  "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
  "$t=@(Get-ScheduledTask|Where-Object{$_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled'}|ForEach-Object{$k=$_;$_.Actions|Where-Object{$_.Execute}|ForEach-Object{@{w='Scheduled task '+$k.TaskPath+$k.TaskName;c=($_.Execute+' '+$_.Arguments)}}})",
  "$r=@(foreach($p in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'){$i=Get-Item $p;foreach($n in $i.Property){@{w='Start-up entry '+$n+' ('+$p.Substring(0,4)+')';c=[string]$i.GetValue($n)}}})",
  "$s=@(Get-CimInstance Win32_Service|Where-Object{$_.StartMode -eq 'Auto'}|ForEach-Object{@{w='Service '+$_.Name;c=[string]$_.PathName}})",
  "$w=@(Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer|ForEach-Object{@{w='WMI subscription '+$_.Name;c=[string]$_.CommandLineTemplate}})+@(Get-CimInstance -Namespace root\\subscription -ClassName ActiveScriptEventConsumer|ForEach-Object{@{w='WMI subscription '+$_.Name;c='script'}})",
  "$m=Get-MpPreference;$c=Get-MpComputerStatus",
  "$a=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
  "@{starts=@($t+$r+$s);wmi=$w;skip=@($m.ExclusionPath)+@($m.ExclusionProcess|ForEach-Object{'process '+$_});av=@{mode=[string]$c.AMRunningMode;live=$c.RealTimeProtectionEnabled;tamper=$c.IsTamperProtected};admin=$a}|ConvertTo-Json -Depth 5 -Compress",
].join(";");

export function oddWindowsCommand(c: string): Odd | null {
  if (/\bmshta(?:\.exe)?"?\s+["']?(?:https?:|javascript:|vbscript:)/i.test(c) || /\brundll32(?:\.exe)?"?\s+["']?javascript:/i.test(c) || /\bregsvr32\b.*\/i:https?:/i.test(c)) return { sure: true, what: "runs a script from the internet through one of Windows' own tools" };
  if (/\b(?:powershell|pwsh)\b/i.test(c) && /\b(?:iex|invoke-expression)\b/i.test(c) && /downloadstring|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|frombase64string/i.test(c)) return { sure: true, what: "fetches or unpacks a script and runs it unseen" };
  if (/\b(?:powershell|pwsh)\b.*\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{40,}/i.test(c)) return { sure: false, what: "runs a PowerShell command written so nobody can read it" };
  if (/\bcertutil\b.*-urlcache|\bbitsadmin\b.*\/transfer/i.test(c)) return { sure: false, what: "fetches files from the internet with a tool intruders favor" };
  if (/^["']?(?:[a-z]:\\users\\public\\|[a-z]:\\windows\\temp\\|[a-z]:\\perflogs\\|[a-z]:\\programdata\\[^\\"]+\.(?:exe|dll|ps1|bat|vbs|js)\b|[^"]*\\appdata\\local\\temp\\)/i.test(c.trim())) return { sure: false, what: "runs a program from a folder that programs don't belong in" };
  return null;
}

const arr = (x: any): any[] => (Array.isArray(x) ? x : x === null || x === undefined ? [] : [x]).filter((y) => y !== null && y !== undefined && y !== "");

export function windowsIntruder(json: string | null): { findings: MapFinding[]; admin: boolean } | null {
  let v: any;
  try {
    v = JSON.parse((json ?? "").trim());
  } catch {
    return null;
  }
  if (!v || typeof v !== "object" || !("starts" in v)) return null;
  const findings: MapFinding[] = [];
  for (const s of arr(v.starts)) {
    const odd = oddWindowsCommand(String(s?.c ?? ""));
    if (odd) findings.push({ ...base, ruleId: odd.sure ? "intruder-start-up" : "odd-start-up", severity: odd.sure ? "critical" : "high", target: String(s.w).slice(0, 160), title: `Something that starts by itself ${odd.what}`, fix: odd.sure ? `This is how intruders come back after a restart. ${LOOK}` : "Ask who set it up. If nobody on your team did, treat the machine as broken into. Autoruns, Microsoft's free tool, shows it with everything around it." });
  }
  // Windows ships one script subscription of its own, for SCM event logs.
  const wmi = arr(v.wmi).map((w) => String(w?.w ?? "")).filter((w) => w && !/SCM Event Log Consumer|BVTConsumer/i.test(w));
  if (wmi.length) findings.push({ ...base, ruleId: "odd-start-up", severity: "high", target: some(wmi), title: "A hidden kind of start-up entry (a WMI subscription) runs a command", fix: "A few management tools use these, and intruders like them because no list in Windows shows them. Ask whoever manages this machine. Autoruns, Microsoft's free tool, shows it on its WMI tab." });
  const wide = arr(v.skip).map(String).filter((p) => /^[a-z]:\\?\*?$|^[a-z]:\\(?:users|windows|programdata|temp|inetpub)(?:\\(?:temp|public|system32))?\\?\*?$|\\appdata\\local\\temp\\?$|^process .*\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/i.test(p));
  if (wide.length) findings.push({ ...base, ruleId: "antivirus-blind-spot", severity: "high", target: some(wide), title: "Windows' virus protection was told to look away from places intruders use", fix: "Ransomware crews add these exclusions before they start, and some software asks for them too. Remove them under Windows Security > Virus & threat protection > Manage settings > Exclusions, unless someone can say why each is there. If nobody can, treat the machine as broken into." });
  if (v.av?.live === false && /^normal$/i.test(String(v.av?.mode))) findings.push({ ...base, ruleId: "antivirus-off", severity: "high", target: "Microsoft Defender", title: "Windows' virus protection is switched off, and nothing has taken its place", fix: `Switch real-time protection on under Windows Security > Virus & threat protection.${v.av?.tamper === false ? " Then switch Tamper Protection on, so that a program can't switch it off again." : ""} If nobody on your team switched it off, find out who did.` });
  return { findings, admin: v.admin === true };
}

function checkWindowsIntruder(io: HostIO, log: ActivityLog, res: AreaResult): void {
  const r = windowsIntruder(io.run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", INTRUDER_PS], 90_000));
  log.record("host", "scheduled tasks, start-up entries, services and Defender's settings", "looked for what intruders leave to start again");
  if (!r) {
    (res.coverage ??= []).push({ check: CHECK, state: "no", why: "Windows didn't answer" });
    return;
  }
  res.findings.push(...r.findings);
  res.checked.push("signs of a break-in");
  (res.coverage ??= []).push({ check: CHECK, state: r.admin ? "done" : "part", why: `${r.admin ? "" : "run as administrator to see every task and setting; "}a clean result is no proof, because an intruder with administrator rights can hide from any program on the same machine`, ...(r.admin ? {} : { blind: ["*"] }) });
}
