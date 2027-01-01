// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Missing patches on this machine, as findings with the command that fixes them, and what couldn't be judged.
// Reads the package list, the running kernel and, on Windows, the registry and Windows Update's own record.
// Changes nothing and opens no connection: the lists it compares with were fetched before (patch-data.ts).

import type { ActivityLog } from "./map-activity.ts";
import type { HostIO } from "./map-host.ts";
import type { AreaResult, MapFinding } from "./map-types.ts";
import { AGE_LIMIT, AGE_SAY, type PatchData } from "./patch-data.ts";
import { INSTALLED_PS, matchBuild, matchPrograms, parseInstalled, parseUpdates, UPDATES_PS, type UpdateRecord, type WindowsState } from "./patch-windows.ts";
import { matchPatches, readApk, readDpkg, readRpm, RPM_ASK, RPM_ASK_OLD, SEV_WORD, type Family, type Hole, type Installed, type PatchResult } from "./patches.ts";
import { steady } from "./recheck.ts";
import { linuxSupport, windowsSupport, type SupportAnswer } from "./supported.ts";

export const MISSING = "Missing security update";
export const ATTACKED = "Flaw under attack, fix waiting";
export const UNSUPPORTED = "System without security fixes";

// ---------- which system this is ----------

export interface LinuxSystem { id: string; release: string; name: string; family: Family; list: string | null }

const RPM_LIKE = /\b(?:rhel|fedora|centos|suse|opensuse)\b/;

/** From /etc/os-release. "list" names the patch list, or is null where nobody publishes one Benthic can use. */
export function linuxSystem(osRelease: string | null): LinuxSystem | null {
  if (!osRelease) return null;
  const f = (k: string) => new RegExp(`^${k}=(?:"([^"]*)"|'([^']*)'|(.*))$`, "m").exec(osRelease)?.slice(1).find((x) => x !== undefined)?.trim() ?? "";
  const id = f("ID").toLowerCase();
  if (!id) return null;
  const version = f("VERSION_ID");
  const name = f("PRETTY_NAME") || `${f("NAME") || id} ${version}`.trim();
  const like = `${id} ${f("ID_LIKE").toLowerCase()}`;
  const family: Family = id === "alpine" ? "apk" : RPM_LIKE.test(like) ? "rpm" : "deb";
  const major = version.split(".")[0];
  const two = version.split(".").slice(0, 2).join(".");
  let release = version;
  if (["debian", "rhel", "almalinux", "rocky", "centos"].includes(id)) release = major;
  else if (id === "alpine") release = two;
  else if (id === "opensuse-tumbleweed") release = "rolling";
  const key = id === "centos" && /stream/i.test(f("NAME")) ? "centos-stream" : id;
  const known = ["debian", "ubuntu", "rhel", "almalinux", "rocky", "alpine", "opensuse-leap", "opensuse-tumbleweed", "sles"].includes(key);
  return { id: key, release, name, family, list: known && release ? `${key}-${release}` : null };
}

/** The patch list to fetch for this machine, or null when none applies. Asked before any connection is opened. */
export function patchListFor(io: HostIO): string | null {
  if (io.platform === "win32") return "windows-all";
  return io.platform === "linux" ? linuxSystem(io.read("/etc/os-release") ?? io.read("/usr/lib/os-release"))?.list ?? null : null;
}

// ---------- findings ----------

const base = { area: "host" as const, primitive: "setting" as const, risk: "exposed" as const, internetFacing: false, audit: true as const };
const many = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
const some = (l: string[], max = 3) => (l.length <= max ? l.join(", ") : `${l.slice(0, max).join(", ")} and ${l.length - max} more`);
export const NAMED_MAX = 41;

/** The command that installs these packages' fixes. Long lists become an update of everything. */
export function updateCommand(s: Pick<LinuxSystem, "id" | "family">, packages: string[], kernel = false): string {
  const all = kernel || packages.length > NAMED_MAX;
  const p = [...new Set(packages)].sort().join(" ");
  if (s.family === "deb") return all ? "sudo apt-get update && sudo apt-get --with-new-pkgs upgrade" : `sudo apt-get update && sudo apt-get install --only-upgrade ${p}`;
  if (s.family === "apk") return all ? "apk update && apk upgrade" : `apk update && apk upgrade ${p}`;
  if (s.id === "opensuse-tumbleweed") return "sudo zypper refresh && sudo zypper dup";
  if (/suse|sles/.test(s.id)) return all ? "sudo zypper refresh && sudo zypper patch" : `sudo zypper refresh && sudo zypper update ${p}`;
  return all ? "sudo dnf upgrade --refresh" : `sudo dnf upgrade --refresh ${p}`;
}

const isKernel = (h: Hole) => /^(?:linux|kernel)(?:-|$)/.test(h.source);
const spot = (h: Hole) => `${h.source} ${h.installed} (fixed in ${h.fixed})`;

export function patchFindings(s: LinuxSystem, r: PatchResult): MapFinding[] {
  const out: MapFinding[] = [];
  const own = r.holes.filter((h) => !h.subscription);
  for (const h of own.filter((x) => x.attacked.length)) {
    const a = h.attacked[0];
    const crews = h.attacked.some((x) => x.ransomware);
    out.push({
      ...base, attacked: true, ruleId: "patch-attacked", algorithm: ATTACKED, severity: "critical", target: spot(h),
      title: `${isKernel(h) ? "The Linux kernel" : h.source} is missing the fix for ${h.attacked.length === 1 ? "a flaw" : `${h.attacked.length} flaws`} attackers are using now`,
      fix: `Run: ${updateCommand(s, h.together, isKernel(h))}${isKernel(h) ? ", then restart the machine" : ", then restart the programs that use it"}. It closes ${some(h.attacked.map((x) => x.cve))}, which the US cybersecurity agency lists as used in real attacks (since ${a.added}${crews ? ", by ransomware crews too" : ""})${h.cves.length > h.attacked.length ? `, and ${many(h.cves.length - h.attacked.length, "other flaw")}` : ""}.`,
    });
  }
  const group = (holes: Hole[], ruleId: string, severity: MapFinding["severity"], title: string, tail: string) => {
    if (!holes.length) return;
    const kernel = holes.some(isKernel);
    const command = updateCommand(s, holes.flatMap((h) => h.together), kernel);
    for (const h of holes) out.push({ ...base, ruleId, algorithm: MISSING, severity, target: `${spot(h)}: ${many(h.cves.length, "flaw")}, worst rated ${SEV_WORD[h.sev]}`, title, fix: `Run: ${command}. ${tail}${kernel ? " Restart the machine afterwards, because the kernel is among them." : ""}` });
  };
  const rest = own.filter((h) => !h.attacked.length);
  group(rest.filter((h) => h.sev === "c" || h.sev === "h"), "patch-serious", "high", "Security updates for serious flaws are waiting", "Nobody is known to use these yet, and working attacks now often follow a fix within days.");
  group(rest.filter((h) => h.sev === "m"), "patch-medium", "medium", "Security updates for medium flaws are waiting", "They can go in with the next maintenance.");
  group(rest.filter((h) => h.sev === "l" || h.sev === "u"), "patch-minor", "low", "Minor security updates are waiting", "They can go in with the next maintenance.");
  const paid = r.holes.filter((h) => h.subscription);
  const pro = s.id === "ubuntu" ? "Ubuntu fixes these packages only for machines on Ubuntu Pro, which is free for personal use on up to five machines. Join with sudo pro attach, or remove the packages you don't use." : "The fix comes only with SUSE's long-term support. Add it, or move to a newer service pack.";
  for (const h of paid) out.push({ ...base, ...(h.attacked.length ? { attacked: true } : {}), ruleId: h.attacked.length ? "patch-paid-attacked" : "patch-paid", algorithm: h.attacked.length ? ATTACKED : MISSING, severity: h.attacked.length ? "critical" : h.sev === "c" || h.sev === "h" ? "medium" : "low", target: spot(h), title: h.attacked.length ? `${h.source} has a flaw attackers are using now, and its fix needs a subscription` : "Fixes that only come with a subscription", fix: `${h.attacked.length ? `It is open to ${some(h.attacked.map((x) => x.cve))}. ` : ""}${pro}` });
  if (r.restart) {
    const { running, waiting, hole } = r.restart;
    const hot = hole.attacked.length > 0;
    out.push({ ...base, ...(hot ? { attacked: true } : {}), ruleId: "patch-kernel-restart", algorithm: hot ? ATTACKED : MISSING, severity: hot ? "critical" : hole.sev === "c" || hole.sev === "h" ? "high" : "medium", target: `running ${running}, installed ${waiting}`, title: `The fixed Linux kernel is installed but not running${hot ? ", and attackers use a flaw in the old one" : ""}`, fix: `Restart the machine. Until then it runs the old kernel, with ${many(hole.cves.length, "flaw")} the new one closes${hot ? `, ${some(hole.attacked.map((x) => x.cve))} among them` : ""}. Live patching, if you use it, may already cover some of them; Benthic can't see that.` });
  }
  for (const n of r.noFixYet) out.push({ ...base, attacked: true, ruleId: "patch-none-yet", algorithm: ATTACKED, severity: "high", target: `${n.source} ${n.installed}`, title: `Attackers are using a flaw in ${n.source}, and ${s.name.replace(/ \(.*$/, "")} has no fix yet`, fix: `There is nothing to install yet for ${some(n.attacked.map((x) => x.cve))}. If you can do without ${n.source}, stop or remove it. Otherwise keep it away from the internet and look again daily.` });
  return out;
}

export function supportFinding(s: SupportAnswer | null): MapFinding | null {
  if (!s || s.state === "ok") return null;
  const move = `Plan the move to a supported version`;
  if (s.state === "soon") return { ...base, ruleId: "system-support-ending", algorithm: UNSUPPORTED, severity: "medium", target: s.name, title: `${s.name} stops getting free security fixes on ${s.ends}`, fix: `${move} now${s.longer ? `, or sign up for ${s.program}, which runs until ${s.longer}` : ""}. From that day, each new flaw stays open.` };
  if (s.state === "paid") return { ...base, ruleId: "system-support-paid", algorithm: UNSUPPORTED, severity: "high", target: s.name, title: `${s.name} gets no more free security fixes`, fix: `They ended on ${s.ends}. Unless this machine is on ${s.program} (until ${s.longer}), every flaw found since then is open. ${move}, or sign up.` };
  return { ...base, ruleId: "system-unsupported", algorithm: UNSUPPORTED, severity: "critical", target: s.name, title: `${s.name} no longer gets security fixes`, fix: `They ended on ${s.longer ?? s.ends}, so every flaw found since then is open and stays open. ${move}, and keep this machine off the internet until then.` };
}

/** Programs still running a library that an update has already replaced on disk. */
export function oldCopies(io: HostIO): { programs: string[]; files: string[]; seen: number; hidden: number } {
  const programs = new Set<string>();
  const files = new Set<string>();
  let seen = 0;
  let hidden = 0;
  for (const pid of (io.list("/proc") ?? []).filter((n) => /^\d+$/.test(n))) {
    const maps = io.read(`/proc/${pid}/maps`);
    if (maps === null) {
      hidden++;
      continue;
    }
    seen++;
    const old = [...maps.matchAll(/r-x[ps] [^/\n]*(\/\S*?(?:lib|lib64|libexec|s?bin)\/[^\n]*) \(deleted\)$/gm)].map((m) => m[1]).filter((f) => /^(?:\/usr(?:\/local)?)?\/(?:lib|lib64|libexec|s?bin)\//.test(f));
    if (!old.length) continue;
    for (const f of old) files.add(f);
    programs.add((io.read(`/proc/${pid}/comm`) ?? "").trim() || `process ${pid}`);
  }
  return { programs: [...programs].sort(), files: [...files].sort(), seen, hidden };
}

const CHECK = "Missing patches";
const days = (ms: number) => Math.floor(ms / 86_400_000);
type Given = { data: PatchData } | { none: true } | { error: string } | undefined;

/** Says how far the result can be trusted when the lists are old. False when they are too old for a clean result. */
function ageNote(data: PatchData, res: AreaResult): boolean {
  if (data.age > AGE_SAY) res.skipped.push({ target: "Patch lists", reason: `they are ${days(data.age)} days old${data.age > AGE_LIMIT ? ", too old to call this machine up to date" : ", so newer flaws aren't in them"}` });
  return data.age <= AGE_LIMIT;
}

function cover(res: AreaResult, check: string, state: "done" | "part" | "no", why?: string, against?: string, blind: string[] = []): void {
  (res.coverage ??= []).push({ check, state, ...(why ? { why } : {}), ...(against ? { against } : {}), ...(blind.length ? { blind } : {}) });
}

/** Still here, but nobody can say whether it is fixed. */
function unjudged(res: AreaResult, ruleId: string, target: string, why: string): void {
  ((res.clues ??= {}).unjudged ??= {})[steady({ ...base, ruleId, target } as MapFinding)] = why;
}

// ---------- Linux ----------

function installedOn(io: HostIO, s: LinuxSystem): Installed[] | null {
  if (s.family === "deb") {
    const t = io.read("/var/lib/dpkg/status");
    return t === null ? null : readDpkg(t);
  }
  if (s.family === "apk") {
    const t = io.read("/lib/apk/db/installed") ?? io.read("/usr/lib/apk/db/installed");
    return t === null ? null : readApk(t);
  }
  for (const ask of [RPM_ASK, RPM_ASK_OLD]) {
    const l = readRpm(io.run("rpm", ["-qa", "--queryformat", ask], 90_000) ?? "", s.id);
    if (l.length) return l;
  }
  return null;
}

function linuxPatches(io: HostIO, log: ActivityLog, res: AreaResult, given: Given, now: number): void {
  const s = linuxSystem(io.read("/etc/os-release") ?? io.read("/usr/lib/os-release"));
  if (!s) {
    cover(res, CHECK, "no", "couldn't tell which Linux this is");
    return;
  }
  const support = linuxSupport(s.id, s.release, s.name, now);
  const old = supportFinding(support);
  if (old) res.findings.push(old);
  if (support) cover(res, "Whether this system still gets security fixes", "done");
  if (!s.list || (given && "none" in given)) {
    cover(res, CHECK, "no", support?.state === "over" ? `${s.name} gets no more fixes, so there is no list to compare with` : `there is no patch list for ${s.name}. Ask its own updater instead`);
    return;
  }
  if (!given || "error" in given) {
    cover(res, CHECK, "no", given ? given.error : "no patch list was fetched");
    return;
  }
  const { linux, kev } = given.data as PatchData;
  const installed = installedOn(io, s);
  if (!installed?.length || !linux) {
    cover(res, CHECK, "no", "the list of installed packages couldn't be read");
    return;
  }
  const kernel = (io.read("/proc/sys/kernel/osrelease") ?? "").trim() || null;
  log.record("host", "installed packages", `compared ${installed.length} with ${s.name}'s security data from ${linux.newest}`);
  const r = matchPatches(s.family, installed, linux, kev, kernel);
  res.findings.push(...patchFindings(s, r));
  const reachable = [...r.holes.map((h) => ({ source: h.source, packages: h.together, cves: h.attacked.filter((a) => a.reach).map((a) => a.cve) })), ...r.noFixYet.map((n) => ({ source: n.source, packages: installed.filter((p) => p.source === n.source).map((p) => p.name), cves: n.attacked.filter((a) => a.reach).map((a) => a.cve) }))].filter((h) => h.cves.length);
  if (reachable.length) (res.clues ??= {}).reachable = { family: s.family, holes: reachable };
  res.checked.push(`${r.judged} packages against ${linux.source} (${linux.newest})`);
  const fresh = ageNote(given.data as PatchData, res);
  const notes: string[] = [];
  for (const f of r.foreign) notes.push(`${many(f.packages.length, "package")} from ${f.from} (${some(f.packages)}), because ${s.id === "debian" ? "Debian" : s.name}'s list doesn't cover them`);
  if (r.kernelNote) notes.push(`the kernel, because ${r.kernelNote}`);
  for (const n of notes) res.skipped.push({ target: "Not judged", reason: n });
  if (r.gone.length) res.skipped.push({ target: "Left over", reason: `${some(r.gone, 5)}: installed, but ${s.id === "ubuntu" ? "Ubuntu" : s.name} no longer builds ${r.gone.length === 1 ? "it" : "them"}, so no update will come. Remove what nothing needs` });
  // Only a source with nothing left that the list speaks for. One judged package says how the rest stands.
  const judgedToo = new Set(installed.filter((p) => !p.foreign && !r.gone.includes(p.name)).map((p) => p.source));
  for (const p of installed) if (!judgedToo.has(p.source)) unjudged(res, "patch-serious", `${p.source} ${p.sourceVersion}`, p.foreign ? `it now comes from ${p.foreign}, which the list doesn't cover` : "it is still installed, but no update for it will come");
  if (r.kernelNote) for (const k of ["linux", "kernel", ...installed.map((p) => p.source).filter((x) => /^(?:linux|kernel)(?:-|$)/.test(x))]) unjudged(res, "patch-serious", `${k} 0`, r.kernelNote);
  if (r.kernelNote) unjudged(res, "patch-kernel-restart", "", r.kernelNote);
  if (r.waiting) res.skipped.push({ target: "No fix yet", reason: `${many(r.waiting, "known flaw")} in installed packages ${r.waiting === 1 ? "has" : "have"} no fix from ${s.id === "debian" ? "Debian" : s.name}. There is nothing to install for ${r.waiting === 1 ? "it" : "them"}, so ${r.waiting === 1 ? "it isn't" : "they aren't"} counted above` });
  cover(res, CHECK, fresh && !notes.length ? "done" : "part", !fresh ? "the patch lists are more than 14 days old" : notes.length ? `not judged: ${notes.length === 1 ? notes[0] : `${notes.length} things, named under Skipped`}` : undefined, `${r.judged} packages with ${linux.source} (${linux.terms}) up to ${linux.newest}, and CISA's list up to ${kev.newest}`);

  const o = oldCopies(io);
  log.record("host", "/proc/*/maps", "looked for programs still running an old copy of an updated library");
  if (o.programs.length) res.findings.push({ ...base, ruleId: "patch-old-copy-running", algorithm: MISSING, severity: "medium", target: some(o.programs, 8), title: `${many(o.programs.length, "program")} still ${o.programs.length === 1 ? "runs" : "run"} the old copy of something that was updated`, fix: "Restart these programs, or the machine. An update replaces the file on disk, but a running program keeps the old one, flaws included, until it restarts." });
  // Which packages those files came from, so a recheck can tell an update that is in use from one that isn't.
  const names = new Map(installed.map((p) => [p.name, p.source]));
  const old_ = { sources: new Set<string>(), unclaimed: [] as string[] };
  for (const f of o.files.slice(0, 60)) {
    const t = s.family === "deb" ? io.run("dpkg", ["-S", f]) : s.family === "rpm" ? io.run("rpm", ["-qf", "--queryformat", "%{NAME}\n", f]) : null;
    const source = names.get((s.family === "deb" ? /^([a-z0-9][a-z0-9+.-]*)(?::\w+)?: \//m : /^([\w.+-]+)$/m).exec(t ?? "")?.[1] ?? "");
    if (source) old_.sources.add(source);
    else old_.unclaimed.push(f);
  }
  if (o.files.length) (res.clues ??= {}).oldCopies = { sources: [...old_.sources].sort(), unclaimed: old_.unclaimed };
  cover(res, "Programs still running old copies", o.hidden ? "part" : "done", o.hidden ? `${many(o.hidden, "program")} can only be looked at as root` : undefined, undefined, o.hidden && io.read("/etc/shadow") === null ? ["*"] : []);
  if (!r.restart && io.stat?.("/run/reboot-required")?.file) res.findings.push({ ...base, ruleId: "patch-restart-due", algorithm: MISSING, severity: "medium", target: "/run/reboot-required", title: "Installed updates are waiting for a restart", fix: `Restart the machine. ${some((io.read("/run/reboot-required.pkgs") ?? "").split(/\s+/).filter(Boolean), 5) || "An installed update"} asked for it.` });
}

// ---------- Windows ----------

const EXCHANGE: Record<string, string> = { "15.1": "Exchange Server 2016", "15.2": "Exchange Server 2019 or Subscription Edition", "15.0": "Exchange Server 2013" };

export function windowsFindings(w: WindowsState, u: UpdateRecord | null, data: PatchData | null, now: number): { findings: MapFinding[]; skipped: { target: string; reason: string }[]; judged: string[]; others: number; unread: { program: string; why: string }[]; build?: string } {
  const findings: MapFinding[] = [];
  const skipped: { target: string; reason: string }[] = [];
  let judged: string[] = [];
  let others = 0;
  let unread: { program: string; why: string }[] = [];
  let build: string | undefined;
  const at = `Windows build ${w.build}.${w.revision}`;
  const file = data?.windows;
  if (file) {
    const b = matchBuild(w.build, w.revision, w.server, w.edition, file);
    if (b?.open.length) {
      const crews = b.open.some((x) => x[2]);
      findings.push({ ...base, attacked: true, ruleId: "patch-windows-attacked", algorithm: ATTACKED, severity: "critical", target: at, title: `Windows is missing the fixes for ${b.open.length === 1 ? "a flaw" : `${b.open.length} flaws`} attackers are using now`, fix: `Install the latest cumulative update from Settings > Windows Update, or your update server, and restart. Build ${w.build}.${b.need} or later has them. It closes ${some(b.open.map((x) => x[0]))}, the newest listed as used in real attacks on ${b.open[0][1]}${crews ? ", some of them by ransomware crews" : ""}.` });
    }
    if (!b) build = "there is no list of fixed builds for this version of Windows";
    else if (b.unsure.length) build = "this build is just below the fixed one, which is how machines on hotpatching look too";
    if (b?.unsure.length) skipped.push({ target: at, reason: `couldn't tell whether ${some(b.unsure)} ${b.unsure.length === 1 ? "is" : "are"} closed: this build is just below the fixed one, which is how machines on hotpatching look. Compare it with Microsoft's hotpatch calendar` });
    if (!b) skipped.push({ target: at, reason: "no list of fixed builds for this version of Windows" });
    const p = matchPrograms(w.programs, file);
    judged = p.judged;
    others = p.others;
    unread = p.unread.map((program) => ({ program, why: "its version couldn't be compared with the list this time" }));
    for (const a of p.open) {
      const newest = a.holes[0];
      findings.push({ ...base, attacked: true, ruleId: "patch-program-attacked", algorithm: ATTACKED, severity: "critical", target: `${a.program.title} ${a.version}`, title: `${a.program.title} is missing the fix for ${a.holes.length === 1 ? "a flaw" : `${a.holes.length} flaws`} attackers are using`, fix: `Update it${a.moveTo && a.moveTo.includes(".") ? ` to ${a.moveTo} or later` : " to the newest version"}, or remove it if nobody needs it on this machine. It is open to ${some(a.holes.map((h) => `CVE-${h.cve}`))} (listed as used in real attacks since ${newest.added}${a.holes.some((h) => h.ransomware) ? ", by ransomware crews too" : ""}).${a.program.key === "chrome" ? " Chrome's extended channel gets the same fixes under older numbers; if you use it, check Help > About Google Chrome instead." : ""}` });
    }
  }
  if (u) {
    const listed = u.missing.filter((m) => !/Preview/i.test(m.title));
    for (const m of listed) findings.push({ ...base, ruleId: "patch-windows-update", algorithm: MISSING, severity: /critical|important/i.test(m.severity) ? "high" : "medium", target: m.title, title: "Windows knows of security updates it hasn't installed", fix: "Open Settings > Windows Update, or your update server, install them and restart." });
    const last = u.last ? Date.parse(u.last) : NaN;
    if (Number.isFinite(last) && now - last > 30 * 86_400_000) findings.push({ ...base, ruleId: "patch-windows-stale", algorithm: MISSING, severity: "high", target: `last looked ${u.last}`, title: `Windows hasn't looked for updates in ${days(now - last)} days`, fix: "Open Settings > Windows Update and choose Check for updates. If this machine gets its updates from a server of yours, find out why that server and this machine stopped talking." });
  }
  if (w.restartDue) findings.push({ ...base, ruleId: "patch-windows-restart", algorithm: MISSING, severity: "high", target: at, title: "Windows has updates that aren't working yet, because it hasn't restarted", fix: "Restart the machine. Until then it runs the old files." });
  if (w.exchange) {
    const e = w.exchange.split(".").slice(0, 2).join(".");
    skipped.push({ target: `${EXCHANGE[e] ?? "Exchange Server"} ${w.exchange}`, reason: "not judged yet. Compare the version with Microsoft's list of Exchange builds, or run Microsoft's Exchange Health Checker" });
  }
  return { findings, skipped, judged, others, unread, build };
}

/** What only the patch lists can show on Windows. Without them, a flaw under attack goes unseen. */
const LIST_ONLY = ["patch-windows-attacked", "patch-program-attacked"];

function windowsPatches(io: HostIO, log: ActivityLog, res: AreaResult, given: Given, now: number): void {
  const ps = (c: string, ms: number) => io.run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", c], ms);
  const w = parseInstalled(ps(INSTALLED_PS, 60_000));
  log.record("host", "Windows version and installed programs", "read them from the registry");
  if (!w) {
    cover(res, CHECK, "no", "Windows didn't answer with its version and programs");
    return;
  }
  const support = windowsSupport(w.build, w.server, now);
  const old = supportFinding(support);
  if (old) res.findings.push(old);
  cover(res, "Whether this system still gets security fixes", support ? "done" : "no", support ? undefined : `Windows build ${w.build} isn't on the list of versions Benthic knows`);
  const u = parseUpdates(ps(UPDATES_PS, 120_000));
  log.record("host", "Windows Update", "read its own record of missing updates, without contacting any server");
  const data = given && "data" in given ? given.data : null;
  const r = windowsFindings(w, u, data, now);
  res.findings.push(...r.findings);
  res.skipped.push(...r.skipped);
  for (const x of r.unread) unjudged(res, "patch-program-attacked", x.program, x.why);
  if (r.build) unjudged(res, "patch-windows-attacked", "", r.build);
  const fresh = data ? ageNote(data, res) : false;
  if (data) res.checked.push(`Windows build ${w.build}.${w.revision} against Microsoft's fixed builds`);
  if (u) res.checked.push(`Windows Update's own record${u.last ? ` (last looked ${u.last})` : ""}`);
  for (const t of r.judged) res.checked.push(t);
  if (data && r.others) res.skipped.push({ target: "Installed programs", reason: `${many(r.others, "installed entry", "installed entries")} ${r.others === 1 ? "isn't" : "aren't"} on the list of programs Benthic judges on Windows, so ${r.others === 1 ? "it wasn't" : "they weren't"} compared` });
  const why = [
    !data && (given && "error" in given ? given.error : "no patch list was fetched"),
    data && !fresh && "the patch lists are more than 14 days old",
    !u && "Windows Update didn't give its record",
    u && !u.last && "Windows Update doesn't say when it last looked",
  ].filter((x): x is string => Boolean(x));
  cover(res, CHECK, !data && !u ? "no" : why.length ? "part" : "done", why.join("; ") || undefined, data?.windows ? `the build and the programs with the ${data.windows.source}, up to ${data.windows.newest}. ${data.windows.terms}` : undefined, [
    ...(data?.windows ? [] : LIST_ONLY),
    ...(u ? [] : ["patch-windows-update"]),
    ...(u?.last ? [] : ["patch-windows-stale"]),
  ]);
}

export function checkPatches(io: HostIO, log: ActivityLog, res: AreaResult, given: Given, now = Date.now()): void {
  if (io.platform === "linux") linuxPatches(io, log, res, given, now);
  else if (io.platform === "win32") windowsPatches(io, log, res, given, now);
  else cover(res, CHECK, "no", "Benthic judges patches on Linux and Windows only so far");
}
