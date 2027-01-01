// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic recheck: after fixing, looks again only where the last run found something, and says what is fixed, what is
// still open, what is installed but not running yet, and what couldn't be looked at. "Gone" only counts as fixed when
// the check behind it ran again and ran as well as it did the first time, with the source that showed it.

import type { AreaResult, MapFinding } from "./map-types.ts";

export type Outcome = "fixed" | "waiting" | "open" | "unknown";
export interface Rechecked { finding: MapFinding; outcome: Outcome; note?: string }
export interface Recheck { results: Rechecked[]; /** Found now, and not in the last run. */ fresh: MapFinding[] }
type Coverage = NonNullable<AreaResult["coverage"]>;

/** Which check stands behind a finding on this machine. */
const BEHIND: [RegExp, string[]][] = [
  [/^patch-old-copy/, ["Programs still running old copies"]],
  [/^patch-/, ["Missing patches"]],
  [/^system-/, ["Whether this system still gets security fixes"]],
  [/^ssh-/, ["How people sign in over SSH"]],
  [/^rdp-|^no-lockout/, ["Remote Desktop"]],
  [/^(?:admin-|account-|guest-)/, ["Administrator accounts"]],
  [/^(?:service-|firewall-)/, ["Open ports and firewall"]],
  [/^backup-/, ["Backups within reach"]],
  [/^(?:smb|share-)/, ["Shared folders"]],
  [/^(?:intruder-|odd-|program-|antivirus-)/, ["Signs of a break-in"]],
  [/^leaked-key-opens/, ["How people sign in over SSH", "Administrator accounts"]],
];
const RANK = { done: 2, part: 1, no: 0 } as const;

/** What stays the same about a finding while versions, dates, line numbers and lists around it change. */
export function steady(f: MapFinding): string {
  if (/^patch-(?:attacked|serious|medium|minor|paid|paid-attacked|none-yet|program-attacked)$/.test(f.ruleId)) return `${f.area}|patch|${f.target.replace(/\s+\S*\d.*$/, "")}`;
  if (f.area === "code") return `code|${f.ruleId}|${f.target.replace(/:\d+$/, "")}`;
  if (/^(?:firewall-|patch-|service-|program-in-temp|intruder-no-file|intruder-fake|antivirus-)/.test(f.ruleId) && !/^service-/.test(f.ruleId)) return `${f.area}|${f.ruleId}`;
  if (/^service-/.test(f.ruleId)) return `${f.area}|service|${/port (\d+)/.exec(f.target)?.[1] ?? f.target}`;
  if (f.area === "host") return `host|${f.ruleId}|${f.target.split(": ")[0]}`;
  return `${f.area}|${f.ruleId}|${f.target.replace(/ \(.*$/, "")}`;
}

/** Why a finding that is gone can't be called fixed, or null when it can. */
function notLooked(f: MapFinding, before: Coverage, now: AreaResult[]): string | null {
  const area = now.find((r) => r.area === f.area);
  if (!area) return "this part wasn't looked at again";
  if (f.area === "host") {
    const unjudged = area.clues?.unjudged?.[steady(f)];
    if (unjudged) return unjudged;
    const entry = (c: Coverage, name: string) => c.find((x) => x.check === name);
    // Two runs "in part" can each miss something else, so what this one couldn't see counts too.
    const newlyBlind = (name: string) => (entry(area.coverage ?? [], name)?.blind ?? []).filter((x) => !entry(before, name)?.blind?.includes(x));
    for (const name of BEHIND.find(([re]) => re.test(f.ruleId))?.[1] ?? []) {
      const was = entry(before, name);
      if (!was) continue;
      const is = entry(area.coverage ?? [], name);
      if (RANK[is?.state ?? "no"] < RANK[was.state] || newlyBlind(name).some((x) => x === "*" || x === f.ruleId)) return is?.why ?? "the check behind it couldn't run this time";
    }
    return entry(before, "Signs of a break-in") && newlyBlind("Signs of a break-in").includes("*") ? "this run had fewer rights than the last one. Run it the way the last one ran" : null;
  }
  const place = f.target.replace(/ \(.*$/, "");
  const failed = area.errors.find((e) => f.target.startsWith(e.target) || e.target.startsWith(place));
  if (failed) return failed.message;
  if (f.area === "web" && !area.checked.some((c) => c === f.target || c.startsWith(`${f.target} `))) return "the address didn't answer";
  if (f.area === "network" && !area.checked.some((c) => c.split(/[ :]/)[0] === f.target.split(/[ :]/)[0])) return "the device didn't answer. It may be switched off";
  if (f.area === "cloud" && area.errors.length) return area.errors[0].message;
  return null;
}

export function compareRuns(before: { findings: MapFinding[]; coverage?: Coverage }, now: { findings: MapFinding[]; results: AreaResult[] }): Recheck {
  const left = new Map<string, MapFinding[]>();
  for (const f of now.findings) left.set(steady(f), [...(left.get(steady(f)) ?? []), f]);
  // An update that is in, while the old copy still runs.
  const running = (f: MapFinding): string | null => {
    if (f.area !== "host" || !/^patch-/.test(f.ruleId)) return null;
    const kernel = /^(?:linux|kernel)(?:-|\s)/.test(f.target);
    const restart = now.findings.find((x) => /^patch-(?:kernel-restart|windows-restart|restart-due)$/.test(x.ruleId));
    if (restart && (kernel || /^patch-windows/.test(f.ruleId)) && f.ruleId !== restart.ruleId) return "the update is in, but it only counts after a restart of the machine";
    const old = now.findings.find((x) => x.ruleId === "patch-old-copy-running");
    const copies = now.results.find((r) => r.area === "host")?.clues?.oldCopies;
    const mine = copies?.sources.includes(f.target.split(" ")[0]) || Boolean(copies?.unclaimed.length);
    return old && mine && !kernel && !/^patch-(?:old-copy|kernel|restart|windows|program)/.test(f.ruleId) ? `the update is in, but some programs still run old copies: ${old.target}. Restart them, or the machine` : null;
  };
  const results = before.findings.map((finding): Rechecked => {
    const same = left.get(steady(finding));
    const hit = same?.shift();
    if (hit) return { finding: hit, outcome: "open", ...(hit.target !== finding.target ? { note: `was ${finding.target}` } : {}) };
    const why = notLooked(finding, before.coverage ?? [], now.results);
    if (why) return { finding, outcome: "unknown", note: why };
    const half = running(finding);
    return half ? { finding, outcome: "waiting", note: half } : { finding, outcome: "fixed" };
  });
  const fresh = [...left.values()].flat().filter((f) => f.ruleId !== "patch-old-copy-running" || !results.some((r) => r.outcome === "waiting"));
  return { results, fresh };
}

const TITLES: Record<Outcome, string> = { fixed: "Fixed", waiting: "Almost: installed, not running yet", open: "Still open", unknown: "Couldn't look again" };
const COUNT: Record<Outcome, string> = { fixed: "fixed", waiting: "waiting for a restart", open: "still open", unknown: "not looked at again" };
const ORDER: Outcome[] = ["fixed", "waiting", "open", "unknown"];

export function recheckText(r: Recheck, o: { since: string; before?: string | null; after?: string | null; most?: number }): string {
  const most = o.most ?? 15;
  const n = (k: Outcome) => r.results.filter((x) => x.outcome === k).length;
  const out = [`Hard Keel Benthic · recheck of the run from ${o.since}`, "", ORDER.filter((k) => n(k)).map((k) => `${n(k)} ${COUNT[k]}`).join(", ") + (r.fresh.length ? `, ${r.fresh.length} new` : "") + "."];
  if (o.after) out.push(`Security of this machine: ${o.before && o.before !== o.after ? `${o.after}, was ${o.before}` : o.after}.`);
  for (const k of ORDER) {
    const list = r.results.filter((x) => x.outcome === k);
    if (!list.length) continue;
    out.push("", `${TITLES[k]} (${list.length})`);
    const groups = new Map<string, Rechecked[]>();
    for (const x of list) { const key = [x.finding.title, x.note ?? "", k === "open" ? x.finding.fix : ""].join("\0"); groups.set(key, [...(groups.get(key) ?? []), x]); }
    for (const g of [...groups.values()].slice(0, most)) {
      const { finding, note } = g[0];
      out.push(...(g.length === 1 ? [`   ${finding.target}  ${finding.title}`] : [`   ${finding.title} (${g.length} places)`, ...g.slice(0, 10).map((x) => `      ${x.finding.target}`), ...(g.length > 10 ? [`      ...and ${g.length - 10} more`] : [])]));
      if (note) out.push(`      ${note[0].toUpperCase()}${note.slice(1)}.`.replace(/\.\.$/, "."));
      if (k === "open") out.push(`      ${finding.fix}`);
    }
    if (groups.size > most) out.push(`   ...and ${groups.size - most} more kinds in recheck.json.`);
  }
  if (r.fresh.length) {
    out.push("", `New since then (${r.fresh.length})`);
    for (const f of r.fresh.slice(0, most)) out.push(`   ${f.target}  ${f.title}`, `      ${f.fix}`);
  }
  return out.join("\n");
}
