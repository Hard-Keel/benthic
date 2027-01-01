// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic map: asks before each area, runs only what was approved, and writes the encryption map.
// Unattended runs use a scope file, which records what was approved. Nothing outside it is touched.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { applyIgnore, applyIgnoreTargets, ignoreFileIn, parseIgnore } from "./ignore.ts";
import { buildCbom } from "./cbom.ts";
import { buildMapSarif } from "./map-sarif.ts";
import { ActivityLog } from "./map-activity.ts";
import { CARDS, cardText } from "./map-areas.ts";
import { realIO, runHost, type HostIO } from "./map-host.ts";
import { patchListFor } from "./map-patches.ts";
import { codeClues, joinPaths } from "./map-paths.ts";
import { loadPatchData, type PatchDataOptions } from "./patch-data.ts";
import { fromCodeFinding, rank, toFinding } from "./map-rank.ts";
import { buildMapReport, mapHtml, mapText, type MapReport } from "./map-report.ts";
import { emptyResult, type AreaResult, type MapFinding } from "./map-types.ts";
import { cloudKeyAdvice, type CloudKeyAdvice } from "./map-cloud-keys.ts";
import { parseCloudScope, PROVIDER_NAMES, PROVIDERS, runCloud, type CloudOptions, type CloudScope } from "./map-cloud.ts";
import { isPrivateRange, machineRanges, parseRange, realNetIO, runNetwork, suggestedRanges, type NetIO, type NetworkOptions, type NetworkScope } from "./map-network.ts";
import { compareRuns, steady, type Recheck } from "./recheck.ts";
import { securityGrade } from "./audit-grade.ts";
import { askPeople, parseAnswers, QUESTIONS, scorePeople, type Answer } from "./map-people.ts";
import { parseTarget, proofRecord, runWeb, type WebOptions } from "./map-web.ts";
import type { InventoryItem } from "./inventory.ts";
import { scanFiles } from "./scan.ts";
import type { AreaName, ErrorKind, RunFacts } from "./share.ts";
import { INDUSTRIES, SIZES, type Industry, type Settings, type Size } from "./share-config.ts";
import { walkFolder } from "./walk.ts";

export const SCOPE_FILE = "benthic.scope.json";
/** The saved answers' name before the scanner was called Benthic. Still read by prove. */
export const OLD_SCOPE_FILE = "quantum-scan.scope.json";

export interface Scope {
  version: 1;
  created: string;
  ownershipToken?: string; // lets a team or a pipeline share one DNS record
  areas: {
    code?: { folders: string[] };
    web?: { targets: string[] };
    host?: Record<string, never>;
    network?: NetworkScope;
    cloud?: CloudScope;
  };
  /** Optional answers to the people and process checklist. Usually kept in the map folder instead. */
  people?: { answers: Record<string, Answer> };
}

export function parseScope(text: string): Scope | { error: string } {
  let v: any;
  try {
    v = JSON.parse(text);
  } catch {
    return { error: "the scope file isn't valid JSON" };
  }
  if (!v || v.version !== 1 || typeof v.areas !== "object") return { error: "the scope file needs version 1 and an areas object" };
  const s: Scope = { version: 1, created: String(v.created ?? ""), areas: {} };
  if (typeof v.ownershipToken === "string" && /^[a-f0-9]{24}$/.test(v.ownershipToken)) s.ownershipToken = v.ownershipToken;
  const strings = (x: unknown) => (Array.isArray(x) ? x.filter((y): y is string => typeof y === "string" && y.length > 0 && y.length < 300) : []);
  if (v.areas.code) s.areas.code = { folders: strings(v.areas.code.folders) };
  if (v.areas.web) s.areas.web = { targets: strings(v.areas.web.targets) };
  if (v.areas.host) s.areas.host = {};
  if (v.areas.network) {
    const n = v.areas.network;
    s.areas.network = { ranges: strings(n.ranges).slice(0, 16), routed: strings(n.routed).slice(0, 16), exclude: strings(n.exclude).slice(0, 256) };
  }
  if (v.areas.cloud !== undefined) {
    const c = parseCloudScope(v.areas.cloud);
    if ("error" in c) return { error: c.error };
    s.areas.cloud = c;
  }
  if (v.people?.answers) s.people = { answers: parseAnswers(v.people.answers) };
  const known = new Set(["code", "web", "host", "network", "cloud"]);
  const unknown = Object.keys(v.areas).filter((k) => !known.has(k));
  if (unknown.length) return { error: `this version can't check: ${unknown.join(", ")}` };
  return s;
}

export interface Prompter {
  ask(q: string): Promise<string>;
  close(): void;
}

export function terminalPrompter(): Prompter {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  return { ask: (q) => rl.question(q), close: () => rl.close() };
}

/** Opens a file with the system's default app. Best effort: a failure leaves the path printed above. */
export function openFile(path: string): void {
  const [cmd, args] = process.platform === "win32" ? ["explorer.exe", [path]] : process.platform === "darwin" ? ["open", [path]] : ["xdg-open", [path]];
  try {
    const child = spawn(cmd, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {});
    child.unref();
  } catch {
    // Nothing to do: the path is already on screen.
  }
}

const yes = (a: string) => /^\s*y(es)?\s*$/i.test(a);

/** Walks through each area with its card. The answer is no unless the person types yes. */
export async function askScope(p: Prompter, cwd: string, write: (t: string) => void, netIO: NetIO = realNetIO): Promise<Scope> {
  const scope: Scope = { version: 1, created: new Date().toISOString().slice(0, 10), areas: {} };
  write("\nI'll go through each area, say what it does, and ask first. Press Enter to skip any of them.\n\n");

  write(cardText(CARDS.code, [cwd]) + "\n");
  if (yes(await p.ask("Scan the code and config in this folder? (y/N) "))) scope.areas.code = { folders: ["."] };

  write("\n");
  const raw = await p.ask("Websites and public services: list addresses to check, separated by spaces (e.g. example.com api.example.com:8443 ssh://git.example.com), or press Enter to skip:\n> ");
  const targets = raw.split(/[\s,]+/).filter(Boolean);
  if (targets.length) {
    write("\n" + cardText(CARDS.web, targets) + "\n");
    if (yes(await p.ask("Check these addresses? (y/N) "))) scope.areas.web = { targets };
  }

  write("\n");
  const sugg = suggestedRanges(netIO);
  const rawNet = await p.ask(`Network and connected equipment: list your private address ranges${sugg.length ? ` (this computer is on ${sugg.join(", ")})` : " (e.g. 192.168.1.0/24)"}, or press Enter to skip:\n> `);
  const asked = rawNet.split(/[\s,]+/).filter(Boolean);
  if (asked.length) {
    const mine = machineRanges(netIO);
    const ranges: string[] = [];
    const routed: string[] = [];
    for (const raw of asked) {
      const r = parseRange(raw);
      if ("error" in r || !isPrivateRange(r)) {
        write(`  Skipping ${raw}: ${"error" in r ? r.error : "only private address ranges can be checked"}.\n`);
        continue;
      }
      if (mine.some((m) => r.start >= m.start && r.end <= m.end)) ranges.push(raw);
      else if (yes(await p.ask(`  This computer isn't on ${raw}. Is it another part of your own network, reached through your router? (y/N) `))) routed.push(raw);
    }
    const all = [...ranges, ...routed];
    if (all.length) {
      write("\n" + cardText(CARDS.network, all) + "\n");
      if (yes(await p.ask("Check these networks? (y/N) "))) scope.areas.network = { ranges, routed, exclude: [] };
    }
  }

  write("\n" + cardText(CARDS.host, []) + "\n");
  if (yes(await p.ask("Check this machine? (y/N) "))) scope.areas.host = {};

  write("\n");
  const rawCloud = await p.ask("Cloud accounts: which to check (aws, azure, gcp, oci), separated by spaces, using the sign-in already on this machine, or press Enter to skip:\n> ");
  const providers = [...new Set(rawCloud.toLowerCase().split(/[\s,]+/).filter((x) => (PROVIDERS as readonly string[]).includes(x)))];
  if (providers.length) {
    const names = providers.map((x) => PROVIDER_NAMES[x as "aws"]);
    write("\n" + cardText(CARDS.cloud, names) + "\n");
    if (yes(await p.ask("Check these cloud accounts? (y/N) "))) scope.areas.cloud = Object.fromEntries(providers.map((x) => [x, {}]));
  }
  return scope;
}

/** Optional, asked once: lets the anonymized counts be grouped by industry and size. */
export async function askProfile(p: Prompter, s: Settings, write: (t: string) => void): Promise<void> {
  write(`\nOptional: your industry and company size help us group the stats. Press Enter to skip.\n  Industries: ${INDUSTRIES.join(", ")}\n`);
  const ind = (await p.ask("Industry: ")).trim().toLowerCase();
  if (INDUSTRIES.includes(ind as Industry)) s.industry = ind as Industry;
  const size = (await p.ask(`Company size (${SIZES.join(", ")}): `)).trim();
  if (SIZES.includes(size as Size)) s.size = size as Size;
  s.profileAsked = true;
}

export interface MapOptions {
  scopePath?: string;
  outDir: string;
  cwd: string;
  version: string;
  settings: Settings;
  sharingOn: boolean;
  interactive: boolean;
  prompter?: () => Prompter;
  write?: (t: string) => void;
  web?: Omit<WebOptions, "token">;
  hostIO?: HostIO;
  /** Where the patch lists come from. A test that brings its own machine opens no connection unless it says so. */
  patches?: PatchDataOptions;
  network?: NetworkOptions;
  cloud?: CloudOptions;
  /** Ask whether to open the report at the end. Defaults to on in a terminal, off in CI. */
  offerOpen?: boolean;
  opener?: (path: string) => void;
}

export const PEOPLE_FILE = "people.json";
/** What the last run was allowed to look at. */
export const LAST_RUN_FILE = "last-run.json";

function loadPeople(outDir: string): { answeredAt: string; answers: Record<string, Answer> } | null {
  try {
    const v = JSON.parse(readFileSync(join(outDir, PEOPLE_FILE), "utf8"));
    const answers = parseAnswers(v?.answers);
    return Object.keys(answers).length ? { answeredAt: String(v.answeredAt ?? "").slice(0, 10), answers } : null;
  } catch {
    return null;
  }
}

export interface MapOutcome {
  code: number;
  report?: MapReport;
  facts?: RunFacts;
  stateKey?: string;
  state?: { rules: Record<string, number>; pqc: Record<string, number> };
}

/** Runs the approved areas and joins what they found. */
async function lookAt(scope: Scope, log: ActivityLog, o: MapOptions, write: (t: string) => void) {
  const results: AreaResult[] = [];
  const ignored: Record<string, number> = {};
  const pqcCounts: Record<string, number> = {};
  const inventory: InventoryItem[] = [];
  const cloudKeys: CloudKeyAdvice[] = [];
  const leakedAws: { id: string; target: string }[] = [];

  if (scope.areas.code) {
    const res = emptyResult("code");
    for (const folder of scope.areas.code.folders.length ? scope.areas.code.folders : ["."]) {
      const dir = resolve(o.cwd, folder);
      log.record("code", dir, "read source and config files");
      try {
        const walked = walkFolder(dir);
        for (const u of walked.unreadable) res.errors.push({ area: "code", target: `${folder}/${u.path}`.replace(/^\.\//, ""), kind: u.reason === "permission denied" ? "permission" : "read", message: `couldn't read (${u.reason})` });
        const { findings, pqc, filesScanned, inventory: inv } = scanFiles(walked.files);
        inventory.push(...inv);
        for (const f of walked.files) for (const a of cloudKeyAdvice(f.path, f.content)) cloudKeys.push({ ...a, target: `${folder}/${a.target}`.replace(/^\.\//, "") });
        const ign = ignoreFileIn(dir, existsSync);
        const { kept, ignored: ig } = applyIgnore(findings, existsSync(ign) ? parseIgnore(readFileSync(ign, "utf8")) : []);
        for (const [k, n] of Object.entries(ig)) ignored[k] = (ignored[k] ?? 0) + n;
        res.findings.push(...kept.map((f) => fromCodeFinding(f, pqc)));
        const clues = codeClues(walked.files, kept);
        ((res.clues ??= {}).keys ??= []).push(...clues.keys);
        leakedAws.push(...clues.aws);
        for (const s of pqc) pqcCounts[s.algorithm] = (pqcCounts[s.algorithm] ?? 0) + 1;
        res.checked.push(`${folder} (${filesScanned} files)`);
      } catch (e) {
        res.errors.push({ area: "code", target: folder, kind: "read", message: e instanceof Error ? e.message : String(e) });
      }
    }
    results.push(res);
  }

  if (scope.areas.web) {
    const token = scope.ownershipToken ?? o.settings.ownershipToken;
    const res = await runWeb(scope.areas.web.targets, log, { version: o.version, ...o.web, token });
    results.push(res);
    if (res.unproved.length) {
      write("\nSome addresses were skipped because their domain isn't proved yet. To prove one, add this DNS record, then run again:\n");
      for (const d of res.unproved) {
        const r = proofRecord(d, token);
        write(`  ${r.name}  TXT  "${r.value}"\n`);
      }
      write("One record covers the domain and everything under it.\n");
    }
    if (res.dnsFailed.length) {
      write(`\nCouldn't look up the ownership record for ${res.dnsFailed.join(", ")} because DNS didn't answer, so ${res.dnsFailed.length === 1 ? "it was" : "they were"} skipped. Check this machine's DNS settings, then run again.\n`);
    }
  }

  if (scope.areas.network) results.push(await runNetwork(scope.areas.network, log, o.network));

  if (scope.areas.host) {
    const io = o.hostIO ?? realIO;
    const list = patchListFor(io);
    const from = o.patches ?? (o.hostIO ? { offline: true } : {});
    const patches = list ? await loadPatchData(list, from) : undefined;
    if (list && patches && "data" in patches) log.record("host", list, patches.data.from === "download" ? "downloaded Hard Keel's patch list for this system and CISA's list; nothing about this machine was sent" : `used the patch lists from ${patches.data.issuedAt.slice(0, 10)}`);
    results.push(runHost(log, io, patches));
  }

  if (scope.areas.cloud) {
    write("\nReading cloud account settings, read-only. This can take a few minutes.\n");
    const c = await runCloud(scope.areas.cloud, log, { ...o.cloud, leakedKeys: leakedAws });
    for (const n of c.notes) write(`  Checked ${n}\n`);
    results.push(c.result);
    inventory.push(...c.inventory);
  }

  const joined = joinPaths(results);
  for (const f of joined.findings) results.find((r) => r.area === f.area)?.findings.push(f);

  // Known leftovers the person accepted in .benthic-ignore (websites and this machine; code was handled per folder).
  const ignorePath = ignoreFileIn(o.cwd, existsSync);
  const entries = existsSync(ignorePath) ? parseIgnore(readFileSync(ignorePath, "utf8")) : [];
  const accepted: MapFinding[] = [];
  for (const r of results) {
    if (r.area === "code" || !entries.length) continue;
    const a = applyIgnoreTargets(r.findings, entries);
    r.findings = a.kept;
    accepted.push(...a.accepted);
    for (const f of a.accepted) ignored[f.ruleId] = (ignored[f.ruleId] ?? 0) + 1;
  }
  return { results, joined, accepted, ignored, pqcCounts, inventory, cloudKeys };
}

/** The approved areas, cut down to the places where the last run found something. */
export function narrowScope(scope: Scope, findings: MapFinding[]): Scope {
  const open = new Set(findings.map((f) => f.area));
  // A key in the code that opens something is only shown again when both sides are looked at.
  if (findings.some((f) => /leaked-key/.test(f.ruleId))) open.add("code");
  const areas: Scope["areas"] = {};
  if (scope.areas.code && open.has("code")) areas.code = scope.areas.code;
  if (scope.areas.host && open.has("host")) areas.host = {};
  if (scope.areas.web && open.has("web")) {
    const places = findings.filter((f) => f.area === "web").map((f) => f.target);
    const targets = scope.areas.web.targets.filter((t) => { const p = parseTarget(t); return !("error" in p) && places.some((x) => x.startsWith(p.label) || x.includes(p.host)); });
    areas.web = { targets: targets.length ? targets : scope.areas.web.targets };
  }
  if (scope.areas.network && open.has("network")) {
    const mine = findings.filter((f) => f.area === "network");
    const ips = [...new Set(mine.map((f) => /^\d+\.\d+\.\d+\.\d+/.exec(f.target)?.[0]).filter((x): x is string => Boolean(x)))];
    // What the router forwards is the router's to say, so then the whole range is asked again.
    const whole = mine.some((f) => /forward|internet/.test(f.ruleId)) || ips.length > 16 || !ips.length;
    const within = (r: string) => { const x = parseRange(r); return "error" in x ? [] : ips.filter((ip) => { const i = parseRange(ip); return !("error" in i) && i.start >= x.start && i.end <= x.end; }); };
    const n = scope.areas.network;
    areas.network = whole ? n : { ...n, ranges: (n.ranges ?? []).flatMap(within), routed: (n.routed ?? []).flatMap(within) };
  }
  if (scope.areas.cloud && open.has("cloud")) areas.cloud = scope.areas.cloud;
  return { ...scope, areas };
}

/** benthic recheck. Returns null when there is no earlier run to compare with. */
export async function runRecheck(o: Omit<MapOptions, "interactive" | "sharingOn">): Promise<{ recheck: Recheck; since: string; before: string | null; after: string | null } | null> {
  const write = o.write ?? ((t: string) => process.stderr.write(t));
  let last: MapReport;
  let scope: Scope | { error: string };
  try {
    last = JSON.parse(readFileSync(join(o.outDir, "map.json"), "utf8"));
    scope = parseScope(readFileSync(join(o.outDir, LAST_RUN_FILE), "utf8"));
  } catch {
    return null;
  }
  if (!Array.isArray(last.findings) || "error" in scope) return null;
  const narrow = narrowScope(scope, last.findings);
  const log = new ActivityLog(join(o.outDir, "recheck.log"));
  const { results, accepted } = await lookAt(narrow, log, { ...o, interactive: false, sharingOn: false }, write);
  const findings = rank(results.flatMap((r) => r.findings));
  // Accepted since then: no longer counted, so neither open nor fixed.
  const settled = new Set(accepted.map(steady));
  const recheck = compareRuns({ findings: last.findings.filter((f) => !settled.has(steady(f))), coverage: last.coverage }, { findings, results });
  const since = String(last.createdAt ?? "").slice(0, 10);
  const out = { recheck, since, before: last.security?.grade ?? null, after: securityGrade(results, findings)?.grade ?? null };
  writeFileSync(join(o.outDir, "recheck.json"), JSON.stringify({ tool: "hard-keel-benthic", version: o.version, createdAt: new Date().toISOString(), since, security: { before: out.before, after: out.after }, ...recheck }, null, 2) + "\n");
  return out;
}

export async function runMap(o: MapOptions): Promise<MapOutcome> {
  const write = o.write ?? ((t: string) => process.stderr.write(t));
  let scope: Scope;
  if (o.scopePath) {
    if (!existsSync(o.scopePath)) {
      write(`No scope file at ${o.scopePath}.\n`);
      return { code: 2 };
    }
    const parsed = parseScope(readFileSync(o.scopePath, "utf8"));
    if ("error" in parsed) {
      write(`Can't use ${o.scopePath}: ${parsed.error}.\n`);
      return { code: 2 };
    }
    scope = parsed;
  } else if (o.interactive) {
    const p = (o.prompter ?? terminalPrompter)();
    try {
      scope = await askScope(p, o.cwd, write, o.network?.io);
      const before = loadPeople(o.outDir);
      write(`\nPeople and process: ${QUESTIONS.length} short yes/no questions about what no scan can see, like phishing training, backups and who to call in a breach. About 3 minutes. Answers stay on this machine and are never shared.\n`);
      if (yes(await p.ask(`Answer them now?${before ? ` Enter keeps your answers from ${before.answeredAt}.` : ""} (y/N) `))) {
        const answers = await askPeople((q) => p.ask(q), write);
        if (Object.keys(answers).length) scope.people = { answers };
      }
      if (o.sharingOn && !o.settings.profileAsked) await askProfile(p, o.settings, write);
      if (Object.keys(scope.areas).length && yes(await p.ask(`\nSave these answers to ${SCOPE_FILE} so the next run (or a pipeline) can reuse them? (y/N) `))) {
        scope.ownershipToken = o.settings.ownershipToken;
        // People and process answers stay out of the scope file, which often ends up in a repository.
        writeFileSync(join(o.cwd, SCOPE_FILE), JSON.stringify({ ...scope, people: undefined }, null, 2) + "\n");
        write(`Saved ${SCOPE_FILE}.\n`);
      }
    } finally {
      p.close();
    }
  } else {
    write(`benthic map asks before each area. Run it in a terminal, or pass --scope ${SCOPE_FILE} for unattended runs.\n`);
    return { code: 2 };
  }

  const areas = Object.keys(scope.areas) as AreaName[];
  if (!areas.length && !scope.people) {
    write("Nothing approved, so nothing was checked.\n");
    return { code: 0 };
  }

  mkdirSync(o.outDir, { recursive: true });
  const people = scope.people?.answers && Object.keys(scope.people.answers).length ? { answeredAt: new Date().toISOString().slice(0, 10), answers: scope.people.answers } : loadPeople(o.outDir);
  if (scope.people?.answers && Object.keys(scope.people.answers).length) writeFileSync(join(o.outDir, PEOPLE_FILE), JSON.stringify(people, null, 2) + "\n");
  const logPath = join(o.outDir, "activity.log");
  writeFileSync(logPath, "");
  const log = new ActivityLog(logPath);
  const { results, joined, accepted, ignored, pqcCounts, inventory, cloudKeys } = await lookAt(scope, log, o, write);
  // What was approved, so that a recheck asks for nothing new. It stays beside the report.
  writeFileSync(join(o.outDir, LAST_RUN_FILE), JSON.stringify({ ...scope, people: undefined }, null, 2) + "\n");
  const ranked = rank(results.flatMap((r) => r.findings));
  const report = buildMapReport(results, ranked, o.version, new Date(), accepted, { cloudKeys, people: people ? { answeredAt: people.answeredAt, ...scorePeople(people.answers)! } : null, paths: joined.paths });
  writeFileSync(join(o.outDir, "map.json"), JSON.stringify(report, null, 2) + "\n");
  writeFileSync(join(o.outDir, "map.html"), mapHtml(report, log.entries));
  writeFileSync(join(o.outDir, "map.cbom.json"), JSON.stringify(buildCbom(ranked.map(toFinding), { repo: "encryption map", toolVersion: o.version }, inventory), null, 2) + "\n");
  writeFileSync(join(o.outDir, "map.sarif.json"), JSON.stringify(buildMapSarif(ranked, o.version), null, 2) + "\n");
  const reportPath = resolve(o.outDir, "map.html");
  process.stdout.write(mapText(report) + `\n\nYour report: ${reportPath}\nOpen it in a browser. For a PDF, choose Print, then Save as PDF.\nAlso wrote map.json, map.cbom.json (CycloneDX inventory), map.sarif.json (SARIF findings) and activity.log. They stay on this machine.\n`);
  if (o.offerOpen ?? (o.interactive && Boolean(process.stdout.isTTY) && !process.env.CI)) {
    const p = (o.prompter ?? terminalPrompter)();
    try {
      if (yes(await p.ask("\nOpen the report now? (y/N) "))) (o.opener ?? openFile)(reportPath);
    } finally {
      p.close();
    }
  }

  // Counts for the anonymized summary. Targets never leave this function.
  const rules: Record<string, number> = {};
  const algorithms: RunFacts["algorithms"] = {};
  for (const f of ranked) {
    rules[f.ruleId] = (rules[f.ruleId] ?? 0) + 1;
    const a = (algorithms[f.algorithm] ??= { count: 0, quantumVulnerable: 0 });
    a.count++;
    if (f.risk === "quantum-vulnerable") a.quantumVulnerable++;
  }
  for (const s of report.strengths) pqcCounts[s.algorithm] = (pqcCounts[s.algorithm] ?? 0) + 1;
  // Cloud key custody counts by rule only. People and process answers are never part of the summary.
  for (const a of cloudKeys) rules[a.ruleId] = (rules[a.ruleId] ?? 0) + 1;
  const errors = [...new Set(results.flatMap((r) => r.errors.map((e) => e.kind)))] as ErrorKind[];
  const facts: RunFacts = { command: "map", areas, rules, algorithms, quantumSafe: pqcCounts, fixed: {}, ignored, replacements: {}, errors };
  return { code: 0, report, facts, stateKey: `map:${resolve(o.cwd)}`, state: { rules, pqc: pqcCounts } };
}
