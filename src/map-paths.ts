// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Attack paths: joins single findings into the route an intruder would take, such as "this leaked key opens this
// server, which may delete the backups". Two things are joined only when something on both sides is the same: the same
// key, the same port, the same account, the same folder on the same address. Where one link depends on something
// Benthic can't see, the link says so, the whole path is worded as a maybe, and it never touches the grade.

import { betaCheckOf, betaTitle } from "./beta.ts";
import type { HostIO } from "./map-host.ts";
import type { ActivityLog } from "./map-activity.ts";
import type { AreaResult, Clues, MapFinding } from "./map-types.ts";
import { privateKeyId } from "./key-ids.ts";

export interface PathStep {
  what: string;
  /** How Benthic knows. For a link that isn't proven: what it depends on. */
  how: string;
  proven: boolean;
}
export interface AttackPath {
  /** One sentence: where it starts and what it ends in. */
  title: string;
  steps: PathStep[];
  /** The one change that breaks it. */
  cut: string;
  proven: boolean;
}

/** More than this would be a list again. */
export const PATHS_SHOWN = 3;
/** Flaws named in one step. */
const FLAWS_NAMED = 2;

// ---------- clues from code ----------

const KEY_START = /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/;

/** The private keys and AWS keys behind findings that were kept, by where they are. Values stay in memory. */
export function codeClues(files: { path: string; content: string }[], kept: { ruleId: string; file: string; line: number }[]): { keys: NonNullable<Clues["keys"]>; aws: { id: string; target: string }[] } {
  const keys: NonNullable<Clues["keys"]> = [];
  const aws: { id: string; target: string }[] = [];
  const by = new Map(files.map((f) => [f.path, f.content]));
  for (const k of kept) {
    if (k.ruleId !== "private-key" && k.ruleId !== "aws-access-key-id") continue;
    const text = by.get(k.file);
    if (text === undefined) continue;
    let at = 0;
    for (let i = 1; i < k.line && at >= 0; i++) at = text.indexOf("\n", at) + 1;
    const target = `${k.file}:${k.line}`; // as the finding itself names it
    if (k.ruleId === "private-key") {
      const from = text.slice(at, at + 20_000);
      const start = from.search(KEY_START);
      const id = start >= 0 ? privateKeyId(from.slice(start)) : null;
      if (id && !keys.some((x) => x.id === id.id)) keys.push({ ...id, target });
    } else {
      const end = text.indexOf("\n", at);
      // ASIA keys end within hours, so only lasting ones are asked about.
      for (const m of text.slice(at, end < 0 ? undefined : end).matchAll(/\bAKIA[0-9A-Z]{16}\b/g)) if (!aws.some((x) => x.id === m[0])) aws.push({ id: m[0], target });
    }
  }
  return { keys, aws };
}

// ---------- clues from this machine ----------

/** Asks the package manager which package each waiting program belongs to, and only when a flaw could be reached that way. */
export function matchServices(io: HostIO, log: ActivityLog, res: AreaResult): void {
  const { family = "", holes = [] } = res.clues?.reachable ?? {};
  const services = res.clues?.services ?? [];
  if (!holes.length || !services.length) return;
  for (const s of services) {
    const exe = s.pid ? io.link?.(`/proc/${s.pid}/exe`)?.replace(/ \(deleted\)$/, "") : undefined;
    if (!exe?.startsWith("/")) continue;
    const ask = (p: string) => (family === "deb" ? io.run("dpkg", ["-S", p]) : family === "apk" ? io.run("apk", ["info", "--who-owns", p]) : io.run("rpm", ["-qf", "--queryformat", "%{NAME}", p])) ?? "";
    const names = (t: string) => (family === "deb" ? /^([a-z0-9][a-z0-9+.-]*)(?::\w+)?: \//m.exec(t)?.[1] : family === "apk" ? /is owned by (\S+?)-\d/.exec(t)?.[1] : /^([\w.+-]+)$/.exec(t.trim())?.[1]);
    // Older Debian and Ubuntu packages list /bin/x for what is now /usr/bin/x.
    const owner = names(ask(exe)) ?? (exe.startsWith("/usr/") ? names(ask(exe.slice(4))) : undefined);
    const hole = owner ? holes.find((h) => h.packages.includes(owner)) : undefined;
    if (hole) Object.assign(s, { holes: hole.cves, source: hole.source });
  }
  log.record("host", "programs that wait for connections", "asked the package manager which package they belong to");
}

// ---------- joining ----------

const some = (l: string[], n = FLAWS_NAMED) => (l.length <= n ? l.join(" and ") : `${l.slice(0, n).join(", ")} and ${l.length - n} more`);

export interface Joined { paths: AttackPath[]; /** Leaked keys that were proven to open something: findings of their own. */ findings: MapFinding[] }

export function joinPaths(results: AreaResult[]): Joined {
  const c: Clues = {};
  for (const r of results) for (const [k, v] of Object.entries(r.clues ?? {})) (c as any)[k] = v;
  const paths: (AttackPath & { weight: number })[] = [];
  const findings: MapFinding[] = [];
  const base = { primitive: "setting" as const, risk: "exposed" as const, severity: "critical" as const, algorithm: LEAKED, audit: true as const };
  const add = (title: string, steps: PathStep[], cut: string, weight: number) => paths.push({ title, steps, cut, proven: steps.every((s) => s.proven), weight });

  /** What a program or person with this account on this machine reaches next. */
  const onwards = (account: string, already: boolean): { steps: PathStep[]; end: string } => {
    const steps: PathStep[] = [];
    const rights = already ? "root" : c.rights?.[account] ?? "own";
    const all = rights === "root";
    if (all && !already && account !== "root" && account !== "Administrators") steps.push({ what: `${account} can become root`, how: "its sudo rule or group asks for no password", proven: true });
    const reach = (c.backups ?? []).filter((b) => b.who === "everyone" || b.who === account || all);
    if (reach.length) steps.push({ what: `${all ? "Root" : account} may change or delete the backups in ${some(reach.map((b) => b.at))}`, how: "read from who owns the folder and how it is mounted", proven: true });
    if (rights === "asks") steps.push({ what: `${account} is an administrator`, how: `becoming root also takes ${account}'s password`, proven: false });
    return { steps, end: reach.length ? (all ? "takes over this machine and its backups" : "reaches the backups") : all ? "takes over this machine" : rights === "asks" ? "may take over this machine" : `gets ${account}'s files on this machine` };
  };

  // 1. A private key in the code that this machine lets in.
  for (const k of c.keys ?? []) {
    const doors = (c.doors ?? []).filter((d) => d.id === k.id);
    const rank = { root: 0, asks: 1, own: 2 };
    const d = doors.sort((a, b) => Number(a.command) - Number(b.command) || rank[c.rights?.[a.account] ?? "own"] - rank[c.rights?.[b.account] ?? "own"])[0];
    if (!d || c.ssh === "closed" || c.ssh === undefined) continue;
    const held = [k.locked && "the key has a passphrase, so it takes that too", d.from && "the key only works from certain addresses", d.command && "the key may only run what its entry allows", c.ssh === "unseen" && "the firewall's rules couldn't be read, so SSH may be blocked"].filter((x): x is string => Boolean(x));
    const next = d.command ? { steps: [], end: `signs in to this machine as ${d.account}, held to certain commands` } : onwards(d.account, false);
    const open: PathStep = { what: `The key signs in to this machine as ${d.account}`, how: held.length ? held.join("; ") : `the same key is in ${d.account}'s list of allowed keys${c.ssh === "limited" ? ", and the firewall lets some other machines reach SSH" : ", and other machines can reach SSH"}`, proven: !held.length };
    add(`Whoever can read your code ${next.end}`, [{ what: `A private key is in ${k.target}`, how: "found in the code", proven: true }, open, ...next.steps], `Take the key out of ${d.account}'s authorized_keys file and make a new one that never goes into the code. Deleting it from the code isn't enough, because old versions keep it.`, next.end.includes("backups") ? 0 : 1);
    if (!held.length) findings.push({ ...base, area: "host", target: `${d.account}, by the key in ${k.target}`, ruleId: "leaked-key-opens-machine", internetFacing: false, title: "A private key in your code signs in to this machine", fix: `Remove that key from ${d.account}'s authorized_keys file now, then make a new one and keep it out of the code. Then look at who has signed in as ${d.account} since the key went into the code: run last ${d.account}.` });
  }

  // 2. A flaw under attack in a program that other machines reach.
  for (const s of c.services ?? []) {
    if (!s.holes.length && !s.hands) continue;
    const reachable: PathStep = { what: `${s.program} answers other machines on port ${s.port}`, how: s.reach === "open" ? "it listens on every address, and this machine's firewall lets anyone in. A firewall further out can't be seen from here" : s.reach === "limited" ? "this machine's firewall lets some other machines in" : "the firewall's rules couldn't be read, so it may be blocked", proven: s.reach !== "unseen" };
    const account = s.account ?? "";
    if (s.hands) {
      add("Whoever reaches Docker's control port may take over this machine", [reachable, { what: "The port obeys whoever speaks to it", how: s.hands, proven: false }], "Turn port 2375 off and use Docker's local socket, or SSH to the machine.", 2);
      continue;
    }
    const next = account ? onwards(account, false) : { steps: [], end: "gets into this machine" };
    add(`Whoever reaches port ${s.port} ${next.end}`, [reachable, { what: `${s.source ?? s.program} has ${s.holes.length === 1 ? "a flaw" : "flaws"} attackers use, ${some(s.holes)}`, how: "its public record says it works over the network without signing in. Whether your settings allow it wasn't tried", proven: true }, ...(account ? [{ what: `The intruder is then ${account}`, how: `${s.program} runs as ${account}`, proven: true }] : []), ...next.steps], `Update ${s.source ?? s.program} and restart it. The command is with its finding below.`, next.end.includes("backups") ? 0 : 1);
  }

  // 3. A cloud key in the code that the account knows.
  for (const k of c.cloudKeys ?? []) add(k.admin ? "Whoever can read your code takes over the cloud account" : "Whoever can read your code gets into the cloud account", [{ what: `An AWS key is in ${k.target}`, how: "found in the code", proven: true }, { what: `It is a working key of ${k.owner}`, how: "AWS says whose it is, and that it is switched on", proven: true }, ...(k.admin ? [{ what: `${k.owner} may do everything in the account`, how: "it has AWS's AdministratorAccess policy", proven: true }] : [])], "Switch the key off in AWS (IAM > Users > Security credentials), see what breaks, then delete it. Give the program a role instead of a key.", k.admin ? 0 : 1);

  // 4. The key of a website's certificate, in the code.
  for (const k of c.keys ?? []) for (const s of (c.sites ?? []).filter((x) => x.id === k.id)) {
    add(`Whoever can read your code can pose as ${s.target}`, [{ what: `A private key is in ${k.target}`, how: "found in the code", proven: true }, { what: `It is the key of ${s.target}'s certificate`, how: k.locked ? "the same key, but it takes its passphrase too" : "the certificate the site shows today has the same key", proven: !k.locked }, { what: "With it, a fake copy of the site passes as the real one", how: "the intruder also has to sit between a visitor and the site, on the same Wi-Fi for instance", proven: false }], "Get a new certificate with a new key, then have the old one revoked where you got it.", 1);
    if (!k.locked) findings.push({ ...base, area: "web", target: s.target, ruleId: "leaked-key-of-site", internetFacing: true, title: "The private key of this website's certificate is in your code", fix: `It is in ${k.target}. Get a new certificate with a new key, have the old one revoked, and keep the new key out of the code.` });
  }

  // 5. Printers and storage boxes.
  for (const b of c.boxes ?? []) {
    const name = `${b.ip}${b.label ? ` (${b.label})` : ""}`;
    for (const o of b.open) {
      const f = b.fromInternet.find((x) => x.inside === o.port);
      const held = (c.backups ?? []).find((x) => x.from === b.ip && (!o.paths || (x.path && o.paths.some((p) => x.path === p || x.path!.startsWith(`${p.replace(/\/$/, "")}/`)))));
      if (!f && !held) continue;
      const files = Boolean(o.paths) || /every file/.test(o.what);
      const backups: PathStep[] = held ? [{ what: `This machine's backups are kept there (${held.at})`, how: files ? "the same address and folder are mounted here" : "the same address is mounted here. Whether those pages lead to the backups can't be seen", proven: files }] : [];
      add(betaTitle(betaCheckOf(b.kind), `${f ? "Anyone on the internet" : "Anyone on the network"} ${held && files ? "reaches this machine's backups" : `gets into ${name}`}`), [...(f ? [{ what: `The router sends internet port ${f.outside} to ${name}`, how: "from the router's own list of forwards", proven: true }] : []), { what: `On ${f ? "it" : name}, ${o.what}`, how: "seen from this computer, without signing in", proven: true }, ...backups], f ? `Remove the forward for port ${f.outside} on the router first. Then close the opening on the device itself.` : "Name the computers that may open that folder in the box's export settings, or replace the box if it is one that gets no more fixes.", held ? 0 : f ? 1 : 2);
    }
  }

  paths.sort((a, b) => Number(b.proven) - Number(a.proven) || a.weight - b.weight || (a.title < b.title ? -1 : 1));
  return { paths: paths.map(({ weight, ...p }) => p), findings };
}

/** Says what the joining could work with. A clean answer here only speaks for the areas that ran. */
export function pathsCoverage(results: AreaResult[]): NonNullable<AreaResult["coverage"]> {
  if (!results.some((r) => r.area === "host" && r.coverage)) return [];
  const ran = new Set(results.map((r) => r.area));
  const left = ([["code", "code"], ["web", "websites"], ["network", "network"], ["cloud", "cloud accounts"]] as const).filter(([a]) => !ran.has(a)).map(([, n]) => n);
  return [{ check: "Attack paths", state: "done", why: left.length ? `joined only what this run looked at. Add ${left.length > 1 ? `${left.slice(0, -1).join(", ")} and ${left.at(-1)}` : left[0]} to join more` : "joined across everything this run looked at" }];
}

export const LEAKED = "Leaked key that works";
