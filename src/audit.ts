// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic audit: runs every job in a config file (folders, live hosts, container images, a compliance
// evidence pack), keeps each run in a dated, signed folder and says what changed since the last one.
// A timer, cron or CI runs it on a schedule; benthic watch runs the same jobs when something changes.

import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { parseYaml } from "./yaml.ts";
import { inSkipped, walkFolder } from "./walk.ts";
import { scanFiles } from "./scan.ts";
import { buildCbom } from "./cbom.ts";
import { checkSshQuick, checkTlsQuick, tlsTargets } from "./tls-check.ts";
import { signRun, type AuditKeys } from "./audit-sign.ts";
import type { HandshakeFn, SshFn } from "./map-web.ts";
import type { ImageScanInput } from "./image.ts";
import type { InventoryItem } from "./inventory.ts";
import type { PqcSignal } from "./pqc.ts";
import type { RunFacts } from "./share.ts";
import type { Finding, Risk } from "./types.ts";

export const CONFIG_FILES = ["benthic.watch.yml", "benthic.watch.yaml", "benthic.watch.json"];
/** Runs kept before the oldest are removed. */
export const RUNS_KEEP = 53;
/** How long watch waits after the last change before it scans, so an upgrade that rewrites many files is one scan. */
export const QUIET_MS = 41_300;
export const FAIL_ON_RISKS: Risk[] = ["secret", "weak-now", "exposed", "quantum-vulnerable"];

export class ConfigError extends Error {}

export type Job =
  | { name: string; kind: "folder"; folder: string }
  | { name: string; kind: "hosts"; hosts: string[] }
  | { name: string; kind: "image"; image: string }
  | { name: string; kind: "evidence"; folder: string; scope?: string; cloud?: string };

export interface Schedule {
  every: "hourly" | "daily" | "weekly";
  day?: string; // weekly: mon..sun
  hour: number;
  minute: number;
}

export interface WatchConfig {
  name: string;
  file: string; // absolute path of the config file
  out: string; // absolute folder for runs and state
  jobs: Job[];
  failOn: Risk[];
  keep: number;
  schedule: Schedule;
  watch: { files: boolean; packages: boolean; images: boolean; deploys: string[]; quietMs: number };
  /** webhook with format json (the default) gets every run with something new; slack, teams and
   *  pagerduty get urgent items only, at most once an hour per server. */
  notify: { webhook?: string; format?: "json" | "slack" | "teams"; pagerduty?: string };
}

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

export function parseSchedule(v: unknown): Schedule {
  if (v === undefined) return { every: "daily", hour: 3, minute: 41 };
  const s = typeof v === "string" ? v.trim().toLowerCase() : "";
  let m = /^hourly(?:\s+:?(\d{1,2}))?$/.exec(s);
  if (m) {
    const minute = m[1] === undefined ? 41 : Number(m[1]);
    if (minute < 60) return { every: "hourly", hour: 0, minute };
  }
  m = /^daily(?:\s+(\d{1,2}):(\d{2}))?$/.exec(s);
  if (m) {
    const [hour, minute] = m[1] === undefined ? [3, 41] : [Number(m[1]), Number(m[2])];
    if (hour < 24 && minute < 60) return { every: "daily", hour, minute };
  }
  m = /^weekly(?:\s+([a-z]{3}))?(?:\s+(\d{1,2}):(\d{2}))?$/.exec(s);
  if (m) {
    const day = m[1] ?? "mon";
    const [hour, minute] = m[2] === undefined ? [3, 41] : [Number(m[2]), Number(m[3])];
    if (DAYS.includes(day) && hour < 24 && minute < 60) return { every: "weekly", day, hour, minute };
  }
  throw new ConfigError(`schedule "${String(v)}" isn't one this reads. Use daily 03:41, weekly mon 03:41 or hourly :41.`);
}

function parseQuiet(v: unknown): number {
  if (v === undefined) return QUIET_MS;
  const m = /^(\d+)\s*(s|m)?$/.exec(String(v).trim());
  if (!m) throw new ConfigError(`watch quiet "${String(v)}" isn't a time. Use seconds or minutes, like 60s or 2m.`);
  const ms = Number(m[1]) * (m[2] === "m" ? 60_000 : 1000);
  if (ms < 5000 || ms > 3_600_000) throw new ConfigError("watch quiet must be between 5 seconds and 60 minutes.");
  return ms;
}

function bool(v: unknown, what: string, dflt: boolean): boolean {
  if (v === undefined) return dflt;
  if (typeof v !== "boolean") throw new ConfigError(`${what} must be true or false.`);
  return v;
}

function strList(v: unknown, what: string): string[] {
  if (v === undefined) return [];
  const list = Array.isArray(v) ? v : [v];
  if (list.some((x) => typeof x !== "string" || !x.trim())) throw new ConfigError(`${what} must be a list of text entries.`);
  return list.map((x) => (x as string).trim());
}

/** Reads benthic.watch.yml (or JSON). Relative paths count from the config file's folder. */
export function parseWatchConfig(text: string, file: string): WatchConfig {
  let raw: unknown;
  try {
    raw = /\.json$/i.test(file) || /^\s*[{[]/.test(text) ? JSON.parse(text) : parseYaml(text);
  } catch (e) {
    throw new ConfigError(`Can't read ${file}: ${e instanceof Error ? e.message : String(e)}`);
  }
  const o = (raw ?? {}) as Record<string, unknown>;
  const base = dirname(resolve(file));
  const abs = (p: string) => (isAbsolute(p) ? p : resolve(base, p));
  if (!Array.isArray(o.jobs) || !o.jobs.length) throw new ConfigError(`${file} needs a "jobs" list. Each job has a name and one of folder, hosts, image or evidence.`);
  const seen = new Set<string>();
  const jobs = o.jobs.map((j, i): Job => {
    const r = (j ?? {}) as Record<string, unknown>;
    const name = typeof r.name === "string" && r.name.trim() ? r.name.trim() : null;
    if (!name) throw new ConfigError(`Job ${i + 1} in ${file} has no name.`);
    if (seen.has(name.toLowerCase())) throw new ConfigError(`Two jobs in ${file} are named "${name}".`);
    seen.add(name.toLowerCase());
    const kinds = ["folder", "hosts", "image", "evidence"].filter((k) => r[k] !== undefined);
    if (kinds.length !== 1) throw new ConfigError(`Job "${name}" needs exactly one of folder, hosts, image or evidence.`);
    if (r.folder !== undefined) {
      if (typeof r.folder !== "string" || !r.folder.trim()) throw new ConfigError(`Job "${name}": folder must be a path.`);
      return { name, kind: "folder", folder: abs(r.folder.trim()) };
    }
    if (r.hosts !== undefined) {
      const hosts = strList(r.hosts, `Job "${name}": hosts`);
      const t = tlsTargets(hosts);
      if (!hosts.length || t.errors.length) throw new ConfigError(`Job "${name}": ${t.errors[0] ?? "hosts is empty"}`);
      return { name, kind: "hosts", hosts };
    }
    if (r.image !== undefined) {
      if (typeof r.image !== "string" || !r.image.trim()) throw new ConfigError(`Job "${name}": image must be an image name or a saved image file.`);
      return { name, kind: "image", image: r.image.trim() };
    }
    if (typeof r.evidence !== "string" || !r.evidence.trim()) throw new ConfigError(`Job "${name}": evidence must be the folder to inventory.`);
    return {
      name,
      kind: "evidence",
      folder: abs(r.evidence.trim()),
      ...(typeof r.scope === "string" ? { scope: abs(r.scope) } : {}),
      ...(typeof r.cloud === "string" ? { cloud: abs(r.cloud) } : {}),
    };
  });
  const failRaw = o["fail-on"] ?? o.failOn;
  let failOn: Risk[] = ["secret", "weak-now", "exposed"];
  if (failRaw !== undefined) {
    const list = String(failRaw).split(",").map((x) => x.trim()).filter(Boolean);
    const bad = list.filter((x) => x !== "none" && !(FAIL_ON_RISKS as string[]).includes(x));
    if (bad.length) throw new ConfigError(`fail-on "${bad.join(", ")}" isn't known. Use ${FAIL_ON_RISKS.join(", ")} or none.`);
    failOn = list.filter((x) => x !== "none") as Risk[];
  }
  const keep = o.keep === undefined ? RUNS_KEEP : Number(o.keep);
  if (!Number.isInteger(keep) || keep < 1 || keep > 10_000) throw new ConfigError("keep must be a whole number of runs, 1 or more.");
  const w = (o.watch ?? {}) as Record<string, unknown>;
  const n = (o.notify ?? {}) as Record<string, unknown>;
  let webhook: string | undefined;
  if (n.webhook !== undefined) {
    let u: URL | null = null;
    try {
      u = new URL(String(n.webhook));
    } catch {
      u = null;
    }
    if (!u || u.protocol !== "https:" || u.username || u.password) throw new ConfigError("notify webhook must be an https:// address with no user name or password in it.");
    webhook = u.toString();
  }
  let format: "json" | "slack" | "teams" | undefined;
  if (n.format !== undefined) {
    const f = String(n.format).trim().toLowerCase();
    if (f !== "json" && f !== "slack" && f !== "teams") throw new ConfigError(`notify format "${String(n.format)}" isn't one this knows. Use slack, teams or json; for PagerDuty, set notify pagerduty to the routing key.`);
    if (!webhook) throw new ConfigError("notify format needs a notify webhook to send to.");
    format = f;
  }
  let pagerduty: string | undefined;
  if (n.pagerduty !== undefined) {
    const k = String(n.pagerduty).trim();
    if (!/^[A-Za-z0-9]{32}$/.test(k)) throw new ConfigError("notify pagerduty must be the 32-character routing key of a PagerDuty Events API v2 integration.");
    pagerduty = k;
  }
  return {
    name: typeof o.name === "string" && o.name.trim() ? o.name.trim() : "Benthic audit",
    file: resolve(file),
    out: abs(typeof o.out === "string" && o.out.trim() ? o.out.trim() : "benthic-audit"),
    jobs,
    failOn,
    keep,
    schedule: parseSchedule(o.schedule),
    watch: {
      files: bool(w.files, "watch files", true),
      packages: bool(w.packages, "watch packages", true),
      images: bool(w.images, "watch images", true),
      deploys: strList(w.deploys, "watch deploys").map(abs),
      quietMs: parseQuiet(w.quiet),
    },
    notify: { ...(webhook ? { webhook } : {}), ...(format ? { format } : {}), ...(pagerduty ? { pagerduty } : {}) },
  };
}

/** The config file to use: --config, or benthic.watch.yml (or .yaml, .json) in this folder. */
export function findConfig(given: string | undefined, cwd = process.cwd()): string | undefined {
  if (given) return given;
  return CONFIG_FILES.map((f) => join(cwd, f)).find((p) => existsSync(p));
}

export interface JobResult {
  name: string;
  kind: Job["kind"];
  error?: string;
  /** Paths in a folder job that couldn't be read and were skipped. */
  skipped?: { path: string; reason: string }[];
  filesScanned: number;
  findings: Finding[];
  inventory: InventoryItem[];
  pqc: PqcSignal[];
  cbom?: unknown;
  evidenceDir?: string;
}

export interface AuditDeps {
  handshake?: HandshakeFn;
  ssh?: SshFn;
  /** Loads a container image by name or from a saved file. */
  image?: (ref: string) => Promise<ImageScanInput>;
  /** Runs benthic evidence with these arguments. */
  evidence?: (argv: string[]) => Promise<number>;
  version: string;
  now?: () => Date;
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "job";

export async function runJob(job: Job, runDir: string, lastDir: string, deps: AuditDeps): Promise<JobResult> {
  const base: JobResult = { name: job.name, kind: job.kind, filesScanned: 0, findings: [], inventory: [], pqc: [] };
  try {
    if (job.kind === "folder" || job.kind === "image") {
      let files: { path: string; content: string }[];
      let extra: Finding[] = [];
      let skipped: { path: string; reason: string }[] = [];
      if (job.kind === "folder") ({ files, unreadable: skipped } = walkFolder(job.folder));
      else {
        if (!deps.image) throw new Error("image jobs need the image loader");
        const img = await deps.image(job.image);
        files = img.files;
        extra = img.findings;
      }
      const s = scanFiles(files);
      const findings = [...s.findings, ...extra];
      return { ...base, ...(skipped.length ? { skipped } : {}), filesScanned: s.filesScanned, findings, inventory: s.inventory, pqc: s.pqc, cbom: buildCbom(findings, { repo: job.name, toolVersion: deps.version, pqc: s.pqc, protocols: s.protocols }, s.inventory, s.libraries) };
    }
    if (job.kind === "hosts") {
      const { targets } = tlsTargets(job.hosts);
      const findings: Finding[] = [];
      const errors: string[] = [];
      for (const t of targets) {
        const r = t.kind === "ssh" ? await checkSshQuick(t, deps.ssh) : await checkTlsQuick(t, deps.handshake);
        if (!r.ok) errors.push(`${r.target}: ${r.error ?? "couldn't connect"}`);
        findings.push(...r.findings);
      }
      return { ...base, findings, ...(errors.length ? { error: errors.join("; ") } : {}) };
    }
    // evidence: the compliance pack, compared with the last one this job wrote.
    if (!deps.evidence) throw new Error("evidence jobs need the evidence command");
    const out = join(runDir, slug(job.name));
    const last = join(lastDir, `${slug(job.name)}.crypto-inventory.json`);
    const argv = [job.folder, "--out", out, "--name", job.name];
    if (job.scope) argv.push("--scope", job.scope);
    if (job.cloud) argv.push("--cloud", job.cloud);
    if (existsSync(last)) argv.push("--baseline", last);
    const code = await deps.evidence(argv);
    if (code === 2) return { ...base, error: "the evidence pack couldn't be written; the message above says why" };
    const json = join(out, "crypto-inventory.json");
    if (existsSync(json)) {
      mkdirSync(lastDir, { recursive: true });
      copyFileSync(json, last);
    }
    return { ...base, evidenceDir: out };
  } catch (e) {
    return { ...base, error: e instanceof Error ? e.message : String(e) };
  }
}

/** One counted thing, for comparing runs. Line numbers are left out so an edit above a finding doesn't count as a change. */
export function itemKey(f: Finding): string {
  return [f.ruleId, f.file, f.algorithm, f.keySize ?? "", f.curve ?? ""].join("|");
}

/** The file part of an itemKey. */
const fileOfKey = (k: string): string => k.split("|")[1] ?? "";

export interface Change {
  job: string;
  key: string;
  risk: Risk;
  severity: string;
  title: string;
  algorithm: string;
  file: string;
  line: number;
}

export interface Changes {
  added: Change[];
  gone: { job: string; key: string }[];
}

interface JobState {
  at: string;
  items: Record<string, number>;
}
export interface AuditState {
  jobs: Record<string, JobState>;
}

export function readState(out: string): AuditState {
  try {
    const s = JSON.parse(readFileSync(join(out, "state.json"), "utf8")) as AuditState;
    return s && typeof s.jobs === "object" ? s : { jobs: {} };
  } catch {
    return { jobs: {} };
  }
}

/** What's new and what's gone in each job since its last good run. A job seen for the first time has nothing new: it's the starting point. */
export function compareJobs(results: JobResult[], prev: AuditState): Changes {
  const added: Change[] = [];
  const gone: Changes["gone"] = [];
  for (const r of results) {
    if (r.error && !r.findings.length) continue;
    const before = prev.jobs[r.name]?.items;
    if (!before) continue;
    const now = new Map<string, Finding[]>();
    for (const f of r.findings) {
      const k = itemKey(f);
      const list = now.get(k) ?? [];
      list.push(f);
      now.set(k, list);
    }
    for (const [k, list] of now) {
      for (const f of list.slice(before[k] ?? 0)) added.push({ job: r.name, key: k, risk: f.risk, severity: f.severity, title: f.title, algorithm: f.algorithm, file: f.file, line: f.line });
    }
    for (const [k, n] of Object.entries(before)) {
      // A file that couldn't be read this run wasn't looked at, so what it held isn't gone.
      if (r.skipped && inSkipped(fileOfKey(k), r.skipped)) continue;
      const have = now.get(k)?.length ?? 0;
      for (let i = have; i < n; i++) gone.push({ job: r.name, key: k });
    }
  }
  return { added, gone };
}

function nextState(results: JobResult[], prev: AuditState, at: string): AuditState {
  const jobs = { ...prev.jobs };
  for (const r of results) {
    if (r.error && !r.findings.length) continue;
    if (r.kind === "evidence") continue;
    const items: Record<string, number> = {};
    for (const f of r.findings) items[itemKey(f)] = (items[itemKey(f)] ?? 0) + 1;
    // Keep what a skipped file held last time, so it doesn't come back as "new" once it's readable again.
    for (const [k, n] of Object.entries(prev.jobs[r.name]?.items ?? {})) if (r.skipped && inSkipped(fileOfKey(k), r.skipped) && !(k in items)) items[k] = n;
    jobs[r.name] = { at, items };
  }
  return { jobs };
}

export function runName(d: Date, mode: string): string {
  return `${d.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z").replace("T", "-")}-${mode}`;
}
const RUN_DIR = /^\d{8}-\d{6}Z-(audit|watch)(-\d+)?$/;

/** Removes the oldest run folders past `keep`. Only folders named like a run are ever touched. */
export function pruneRuns(runsDir: string, keep: number): string[] {
  if (!existsSync(runsDir)) return [];
  const runs = readdirSync(runsDir).filter((n) => RUN_DIR.test(n)).sort();
  const old = runs.slice(0, Math.max(0, runs.length - keep));
  for (const n of old) rmSync(join(runsDir, n), { recursive: true, force: true });
  return old;
}

const RISK_WORDS: Record<Risk, string> = { secret: "leaked key or password", "weak-now": "weak now", exposed: "exposed setting", "quantum-vulnerable": "breakable by quantum computers" };

export function summaryMarkdown(cfg: WatchConfig, mode: string, trigger: string, at: Date, results: JobResult[], changes: Changes, version: string): string {
  const L: string[] = [];
  L.push(`# ${cfg.name}`, "", `Benthic ${version} ${mode} run, ${at.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC")}. ${trigger}.`, "");
  const fails = changes.added.filter((c) => cfg.failOn.includes(c.risk));
  L.push(changes.added.length ? `**${changes.added.length} new since the last run**, ${fails.length} of them ${fails.length === 1 ? "is" : "are"} on the fail list. ${changes.gone.length} gone.` : `Nothing new since the last run. ${changes.gone.length} gone.`, "");
  L.push("| Job | Kind | Findings | New | Gone | Note |", "| --- | --- | --- | --- | --- | --- |");
  for (const r of results) {
    const added = changes.added.filter((c) => c.job === r.name).length;
    const gone = changes.gone.filter((c) => c.job === r.name).length;
    const skippedNote = r.skipped?.length ? `Skipped ${r.skipped.length} path${r.skipped.length === 1 ? "" : "s"} that couldn't be read` : "";
    const note = r.error ? `Couldn't finish: ${r.error.replace(/\|/g, "/")}` : r.kind === "evidence" ? `Evidence pack in ${slug(r.name)}/` : skippedNote;
    L.push(`| ${r.name.replace(/\|/g, "/")} | ${r.kind} | ${r.kind === "evidence" ? "see pack" : r.findings.length} | ${added} | ${gone} | ${note} |`);
  }
  if (changes.added.length) {
    L.push("", "## New since the last run", "");
    for (const c of changes.added.slice(0, 200)) L.push(`- **${c.job}:** ${c.title} (${RISK_WORDS[c.risk]}), ${c.file}${c.line ? `:${c.line}` : ""}`);
    if (changes.added.length > 200) L.push(`- and ${changes.added.length - 200} more in changes.json`);
  }
  const skippedJobs = results.filter((r) => r.skipped?.length);
  if (skippedJobs.length) {
    L.push("", "## Couldn't be read", "", "These paths were skipped, so anything in them isn't in this run. What they held last time isn't counted as gone.", "");
    for (const r of skippedJobs) for (const u of r.skipped!.slice(0, 20)) L.push(`- **${r.name.replace(/\|/g, "/")}:** ${u.path.replace(/[\u0000-\u001f]/g, "?")} (${u.reason})`);
    if (skippedJobs.some((r) => r.skipped!.length > 20)) L.push("- and more in results.json");
  }
  L.push("", "results.json has every finding, each job's .cbom.json its encryption inventory and changes.json what changed. manifest.sha256 and signature.json show whether any file was changed after the run; check with benthic audit verify. Signed by this machine's own key. Not a certification.");
  return L.join("\n") + "\n";
}

export interface AuditRun {
  dir: string;
  results: JobResult[];
  changes: Changes;
  failing: Change[];
  code: number;
  facts?: RunFacts;
}

/** Counts for the anonymized summary, built the same way a folder scan builds them. Nothing named in the config goes in. */
export function auditFacts(results: JobResult[]): RunFacts {
  const rules: Record<string, number> = {};
  const algorithms: RunFacts["algorithms"] = {};
  const quantumSafe: Record<string, number> = {};
  const areas = new Set<RunFacts["areas"][number]>();
  const errors = new Set<RunFacts["errors"][number]>();
  for (const r of results) {
    areas.add(r.kind === "hosts" ? "web" : "code");
    if (r.error) errors.add("other");
    if (r.skipped?.length) errors.add(r.skipped.some((u) => u.reason === "permission denied") ? "permission" : "read");
    for (const f of r.findings) {
      rules[f.ruleId] = (rules[f.ruleId] ?? 0) + 1;
      if (f.kind === "secret") continue;
      const a = (algorithms[f.algorithm] ??= { count: 0, quantumVulnerable: 0 });
      a.count++;
      if (f.risk === "quantum-vulnerable") a.quantumVulnerable++;
    }
    for (const p of r.pqc) quantumSafe[p.algorithm] = (quantumSafe[p.algorithm] ?? 0) + 1;
  }
  return { command: "scan", areas: [...areas], rules, algorithms, quantumSafe, fixed: {}, ignored: {}, replacements: {}, errors: [...errors] };
}

/**
 * Runs the named jobs (all of them when `only` is empty), writes and signs the run folder, records
 * the new state and prunes old runs. Exit code: 1 when something new is on the fail list, 2 when no
 * job could run, else 0.
 */
export async function runAudit(cfg: WatchConfig, opts: { mode: "audit" | "watch"; trigger: string; only?: string[]; keys: AuditKeys; deps: AuditDeps }): Promise<AuditRun> {
  const now = (opts.deps.now ?? (() => new Date()))();
  const jobs = cfg.jobs.filter((j) => !opts.only?.length || opts.only.includes(j.name)).filter((j) => opts.mode === "audit" || j.kind !== "hosts");
  const runsDir = join(cfg.out, "runs");
  mkdirSync(runsDir, { recursive: true });
  let dir = join(runsDir, runName(now, opts.mode));
  for (let i = 2; existsSync(dir); i++) dir = join(runsDir, `${runName(now, opts.mode)}-${i}`);
  mkdirSync(dir);
  const lastDir = join(cfg.out, "last");
  const results: JobResult[] = [];
  for (const j of jobs) results.push(await runJob(j, dir, lastDir, opts.deps));
  const prev = readState(cfg.out);
  const changes = compareJobs(results, prev);
  const failing = changes.added.filter((c) => cfg.failOn.includes(c.risk));
  for (const r of results) if (r.cbom) writeFileSync(join(dir, `${slug(r.name)}.cbom.json`), JSON.stringify(r.cbom, null, 2) + "\n");
  writeFileSync(
    join(dir, "results.json"),
    JSON.stringify({ tool: "hard-keel-benthic", version: opts.deps.version, name: cfg.name, mode: opts.mode, trigger: opts.trigger, at: now.toISOString(), jobs: results.map((r) => ({ name: r.name, kind: r.kind, ...(r.error ? { error: r.error } : {}), ...(r.skipped ? { skipped: r.skipped } : {}), filesScanned: r.filesScanned, findings: r.findings, inventory: r.inventory })) }, null, 2) + "\n",
  );
  writeFileSync(join(dir, "changes.json"), JSON.stringify(changes, null, 2) + "\n");
  writeFileSync(join(dir, "summary.md"), summaryMarkdown(cfg, opts.mode, opts.trigger, now, results, changes, opts.deps.version));
  signRun(dir, opts.keys, now);
  writeFileSync(join(cfg.out, "state.json"), JSON.stringify(nextState(results, prev, now.toISOString()), null, 2) + "\n");
  pruneRuns(runsDir, cfg.keep);
  const allFailed = results.length > 0 && results.every((r) => r.error && !r.findings.length && !r.evidenceDir);
  const code = !results.length || allFailed ? 2 : failing.length ? 1 : 0;
  return { dir, results, changes, failing, code, ...(opts.mode === "audit" ? { facts: auditFacts(results) } : {}) };
}

/** What a webhook receives. The owner's own endpoint, so paths and titles are included. */
export function webhookBody(cfg: WatchConfig, run: AuditRun, mode: string, trigger: string, version: string): string {
  return JSON.stringify({
    tool: "hard-keel-benthic",
    version,
    name: cfg.name,
    mode,
    trigger,
    at: new Date().toISOString(),
    new: run.changes.added.length,
    failing: run.failing.length,
    gone: run.changes.gone.length,
    items: run.changes.added.slice(0, 50).map((c) => ({ job: c.job, risk: c.risk, severity: c.severity, title: c.title, algorithm: c.algorithm, file: c.file, line: c.line })),
  });
}

export async function notify(cfg: WatchConfig, run: AuditRun, mode: string, trigger: string, version: string, fetchFn: typeof fetch = fetch): Promise<string | undefined> {
  if (!cfg.notify.webhook || (cfg.notify.format && cfg.notify.format !== "json") || !run.changes.added.length) return undefined;
  try {
    const r = await fetchFn(cfg.notify.webhook, { method: "POST", headers: { "content-type": "application/json", "user-agent": `hard-keel-benthic/${version}` }, body: webhookBody(cfg, run, mode, trigger, version), signal: AbortSignal.timeout(10_000), redirect: "error" });
    return r.ok ? undefined : `The webhook answered ${r.status}.`;
  } catch (e) {
    return `Couldn't reach the webhook: ${e instanceof Error ? e.message : String(e)}`;
  }
}

/** A systemd service and timer, or a crontab line, for the owner to install. Benthic installs nothing itself. */
export function scheduleText(cfg: WatchConfig, kind: "systemd" | "cron"): string {
  const s = cfg.schedule;
  const hh = String(s.hour).padStart(2, "0");
  const mm = String(s.minute).padStart(2, "0");
  const q = (p: string) => (/^[A-Za-z0-9_./:@-]+$/.test(p) ? p : `"${p.replace(/(["\\$`])/g, "\\$1")}"`);
  if (kind === "cron") {
    const dow = s.every === "weekly" ? String((DAYS.indexOf(s.day ?? "mon") + 1) % 7) : "*";
    const line = `${s.minute} ${s.every === "hourly" ? "*" : s.hour} * * ${dow} benthic audit --config ${q(cfg.file)} --quiet >> ${q(join(cfg.out, "cron.log"))} 2>&1`;
    return `# Add with crontab -e. cron needs benthic on its PATH, or use the full path from: command -v benthic\n${line}\n`;
  }
  const cal = s.every === "hourly" ? `*-*-* *:${mm}:00` : s.every === "weekly" ? `${(s.day ?? "mon")[0].toUpperCase()}${(s.day ?? "mon").slice(1)} *-*-* ${hh}:${mm}:00` : `*-*-* ${hh}:${mm}:00`;
  return [
    "# /etc/systemd/system/benthic-audit.service",
    "[Unit]",
    `Description=Hard Keel Benthic audit: ${cfg.name}`,
    "After=network-online.target",
    "",
    "[Service]",
    "Type=oneshot",
    `ExecStart=/usr/bin/env benthic audit --config ${q(cfg.file)} --quiet`,
    "Nice=10",
    "IOSchedulingClass=idle",
    "",
    "# /etc/systemd/system/benthic-audit.timer",
    "[Unit]",
    `Description=Run the Benthic audit ${s.every}`,
    "",
    "[Timer]",
    `OnCalendar=${cal}`,
    "Persistent=true",
    "",
    "[Install]",
    "WantedBy=timers.target",
    "",
    "# Optional, for event watch: /etc/systemd/system/benthic-watch.service",
    "[Unit]",
    `Description=Hard Keel Benthic watch: ${cfg.name}`,
    "After=network-online.target",
    "",
    "[Service]",
    `ExecStart=/usr/bin/env benthic watch --config ${q(cfg.file)}`,
    "Restart=on-failure",
    "Nice=10",
    "IOSchedulingClass=idle",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
    "# Then: systemctl daemon-reload && systemctl enable --now benthic-audit.timer",
    "#       (and benthic-watch.service if you want the event watch)",
    "",
  ].join("\n");
}
