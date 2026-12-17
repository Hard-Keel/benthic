// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic audit and benthic watch on the command line.

import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { checkFile } from "./statements.ts";
import { ConfigError, findConfig, notify, parseWatchConfig, runAudit, scheduleText, CONFIG_FILES, type AuditDeps, type AuditRun, type WatchConfig } from "./audit.ts";
import { keyId, loadOrCreateKeys, publicKeysText, verifyRun, keyDir, type AuditKeys } from "./audit-sign.ts";
import { Batcher, startWatch, targetsText, watchTargets } from "./watch.ts";
import { folderKey, type FolderState } from "./share-config.ts";
import type { RunFacts } from "./share.ts";
import { afterRun, savedKey, seatCheck, serviceCommand, verifyAttestation } from "./audit-service.ts";
import { checkFeed, keepInventory, markReported } from "./feed.ts";
import type { FeedKey } from "./feed-keys.ts";
import { dropWithdrawn, pushUrgent, reportMatches, urgentFromFeed, urgentFromRun } from "./alerts.ts";

export const AUDIT_HELP = `Usage:
  benthic audit [--config <file>] [--job <names>]
                       Run every job in the config once: folders, live hosts, container
                       images and compliance evidence packs. Writes a dated run folder with
                       the findings, each job's encryption inventory, what changed since the
                       last run, and a signed manifest. Exit 1 when something new is on the
                       config's fail-on list
  benthic audit verify <run folder | statement or evidence .json> [--key <key id>]
                       Check that no file in a run was changed, added or removed since it
                       was signed (default key: this machine's own). Given a saved statement or
                       evidence file, check Hard Keel's signature on it
  benthic audit key    Print this machine's audit signing key (made on first use)
  benthic audit schedule [--systemd|--cron]
                       Print a systemd timer and service, or a crontab line, to run the audit
                       on the config's schedule. Benthic installs nothing itself
  benthic watch [--config <file>] [--check]
                       Stay idle and re-run only the affected jobs when keys, certificates,
                       config, installed packages or container images change, or a deploy
                       lands. --check prints what would be watched and exits

The config is ${CONFIG_FILES[0]} in this folder unless --config names another:

  name: Payments servers
  jobs:
    - name: Web server config
      folder: /etc/nginx
    - name: Certificates and keys
      folder: /etc/ssl
    - name: Public sites
      hosts: [shop.example.com, ssh://bastion.example.com]
    - name: API image
      image: ghcr.io/example/api:latest
    - name: PCI evidence
      evidence: /srv/app
      scope: pci-scope.yml
  fail-on: secret,weak-now,exposed     # or quantum-vulnerable, or none
  schedule: daily 03:41                # or weekly mon 03:41, hourly :41
  out: /var/lib/benthic                # runs and state (default: benthic-audit next to the config)
  keep: 53                             # runs kept
  watch:
    files: true                        # changes under the jobs' folders
    packages: true                     # dpkg, rpm and apk package databases
    images: true                       # docker or podman image pulls
    deploys: [/srv/app/current]        # paths whose change means a deploy
    quiet: 41s                         # wait this long after the last change
  notify:
    webhook: https://hooks.slack.com/services/...  # your own endpoint
    format: slack                      # json (every run with something new), or slack or
                                       # teams (urgent items only, at most once an hour)
    pagerduty: <32-character routing key>          # PagerDuty Events v2, urgent items only

  benthic audit history           Seats in use, and the runs Hard Keel keeps for every server on this key
  benthic audit retire [<name>|--ref=<ref>]
                       Free a server's seat at once (this server, or one named in history), for
                       moving to a new server. A server also frees its seat after 30 days without a run
  benthic audit forget [<name>|--ref=<ref>|--all]
                       Delete history at Hard Keel: this config on this server, one server, or all
  benthic audit report [YYYY-MM] [--out <dir>]
                       Hard Keel's signed monthly statement (latest, or the month named): grade over the
                       month, problems found and fixed, days to fix, urgent items open and advisory
                       matches, per server. Saved as a page and the signed JSON. A watch saves each
                       new month's statement into its reports folder by itself
  benthic audit evidence --from <date> [--to <date>] [--ref <ref>] [--out <dir>]
                       An evidence pack for auditors and insurers: Hard Keel's signed list of every run
                       kept in the period, the run folders on this server it names, and how it maps to
                       PCI DSS, ISO 27001, SOC 2, NIST IR 8547 and CNSA 2.0
  benthic alerts       The Benthic inbox: what changed, new advisories that match this key's
                       servers, and monthly statements. benthic alerts --help

Audits and watch run free on this machine, each run signed by this machine's own key. The paid
plan is what Hard Keel adds with a license key saved (benthic license --help): each run is also
signed by Hard Keel and kept in your history, and you get the Benthic inbox, advisory alerts and
monthly statements. A key covers one server per seat: a server holds its seat while it runs at
least once every 30 days. Hard Keel receives the manifest's hash, counts by risk, a one-way hash
of the server and of each finding, and the config's name encrypted with your key, never paths,
code, keys or readable names.

Sharing: a scheduled audit sends the same anonymized summary as a folder scan, once per run,
unless sharing is off. Watch runs send nothing to Hard Keel. The webhook goes only to the
address you set; its slack, teams and pagerduty posts carry counts and advisory ids, never paths.

Advisories: with a license key, each run also checks Hard Keel's advisory feed against what this
server runs, here on the server. Hard Keel learns only which advisories matched and how many items,
never which libraries, files or hosts. Signed by this machine's own key; not a certification.
`;

export interface CliDeps extends Omit<AuditDeps, "version"> {
  keys?: AuditKeys;
  fetch?: typeof fetch;
  /** Resolves when watch should stop. Default: SIGINT or SIGTERM. */
  until?: Promise<void>;
  watchIo?: Parameters<typeof startWatch>[3];
  /** Offline mode from Benthic's settings: nothing goes to Hard Keel's audit service. */
  offline?: boolean;
  env?: NodeJS.ProcessEnv;
  /** The feed's signing keys, for tests. Default: the ones built into this Benthic. */
  feedKeys?: FeedKey[];
  /** How often watch re-checks the advisory feed between runs (default FEED_EVERY). */
  feedEveryMs?: number;
}

/** Watch re-checks the advisory feed this often between runs: 183 minutes. */
export const FEED_EVERY = 10_980_000;

/**
 * After a run (or on watch's timer, with no run): keep this server's inventory for matching, check
 * the advisory feed against it, tell Hard Keel which advisories matched, and push anything urgent to
 * the customer's own tool. Returns lines to log. The feed needs a license key with a seat (paid); offline
 * skips everything that leaves the server. Pushes to the customer's own tool don't need a key.
 */
export async function afterFeed(cfg: WatchConfig, run: AuditRun | null, version: string, deps: CliDeps, offline: boolean, paid = true): Promise<string[]> {
  const out: string[] = [];
  if (run) {
    try { keepInventory(cfg, run); } catch {}
  }
  const urgent = run ? urgentFromRun(cfg, run) : [];
  if (!offline && paid && savedKey(deps.env)) {
    const fc = await checkFeed(cfg, { env: deps.env, fetch: deps.fetch, keys: deps.feedKeys });
    out.push(...fc.lines);
    if (fc.fresh.length && fc.feed) {
      const r = await reportMatches(fc.fresh, fc.feed.version, { env: deps.env, fetch: deps.fetch });
      if (r.ok) markReported(cfg, fc.fresh.map((m) => m.id));
      else if (r.why) out.push(`${r.why} The advisory match is reported again with the next run.`);
      if (r.withdrawn.length) dropWithdrawn(cfg, r.withdrawn);
    }
    if (fc.withdrawn.length) dropWithdrawn(cfg, fc.withdrawn);
    urgent.push(...urgentFromFeed(fc.fresh));
  }
  if (!offline) {
    const p = await pushUrgent(cfg, urgent, { fetch: deps.fetch, version });
    if (p) out.push(p);
  }
  return out;
}

/** Whether Hard Keel's side of the paid plan is on for this server: a saved license key with a seat
 *  (one per server, held while it runs at least once every 30 days). Never stops a run: without a
 *  key, or without a seat, audit and watch run on this machine alone. An outage counts as on, and the
 *  service says so at each call. */
async function paidSeat(deps: CliDeps, offline: boolean, say: (line: string) => void = (l) => console.error(l)): Promise<boolean> {
  if (offline || !savedKey(deps.env)) return false;
  const s = await seatCheck({ offline, env: deps.env, fetch: deps.fetch });
  if (s.ok) return true;
  say(`${s.why} This run stays on this machine: not signed or kept by Hard Keel, and no advisory check.`);
  return false;
}

function parse(argv: string[], flags: string[], values: string[]): { opts: Record<string, string | true>; rest: string[]; error?: string } {
  const opts: Record<string, string | true> = {};
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) {
      rest.push(a);
      continue;
    }
    const eq = a.indexOf("=");
    const k = eq < 0 ? a.slice(2) : a.slice(2, eq);
    if (flags.includes(k)) opts[k] = true;
    else if (!values.includes(k)) return { opts, rest, error: `Unknown option --${k}. Run benthic audit --help for the list.` };
    else if (eq >= 0) opts[k] = a.slice(eq + 1);
    else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) opts[k] = argv[++i];
    else return { opts, rest, error: `--${k} needs a value.` };
  }
  return { opts, rest };
}

function loadConfig(given: string | undefined): WatchConfig | string {
  const file = findConfig(given);
  if (!file) return `No ${CONFIG_FILES[0]} here. Name one with --config, or run benthic audit --help for an example.`;
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return `Can't read ${file}.`;
  }
  try {
    return parseWatchConfig(text, file);
  } catch (e) {
    return e instanceof ConfigError ? e.message : String(e);
  }
}

function runLine(run: AuditRun): string {
  const errs = run.results.filter((r) => r.error);
  return [
    `${run.results.length} job${run.results.length === 1 ? "" : "s"} run. ${run.changes.added.length} new since the last run (${run.failing.length} on the fail list), ${run.changes.gone.length} gone.`,
    ...errs.map((r) => `  ${r.name}: ${r.error}`),
    ...run.changes.added.slice(0, 10).map((c) => `  new  ${c.job}: ${c.title}, ${c.file}${c.line ? `:${c.line}` : ""}`),
    ...(run.changes.added.length > 10 ? [`  and ${run.changes.added.length - 10} more`] : []),
    `Wrote and signed ${run.dir}`,
  ].join("\n");
}

export function factsState(f: RunFacts): FolderState {
  return { rules: { ...f.rules }, pqc: { ...f.quantumSafe } };
}

export async function auditCommand(argv: string[], version: string, deps: CliDeps = {}): Promise<{ code: number; facts?: RunFacts; stateKey?: string; state?: FolderState }> {
  const [sub] = argv;
  if (sub === "verify") {
    const { opts, rest, error } = parse(argv.slice(1), ["help"], ["key"]);
    if (error || rest.length !== 1) {
      console.error(error ?? "Name one run folder: benthic audit verify <run folder>");
      return { code: 2 };
    }
    if (rest[0].toLowerCase().endsWith(".json") && statSync(rest[0], { throwIfNoEntry: false })?.isFile()) {
      // A saved monthly statement or evidence file: check Hard Keel's signature.
      const c = checkFile(rest[0]);
      console.log(c.text);
      return { code: c.ok ? 0 : 1 };
    }
    let expect: string[] = [];
    if (typeof opts.key === "string") expect = opts.key.split(",").map((x) => x.trim()).filter(Boolean);
    else if (existsSync(keyDir())) expect = (deps.keys ?? loadOrCreateKeys()).keys.map((k) => keyId(k.pub));
    const v = verifyRun(rest[0], expect);
    const hk = verifyAttestation(rest[0]);
    if (v.ok) console.log(`Good. No file in ${rest[0]} changed since it was signed by key ${v.keyIds.join(" and ")}.`);
    if (v.ok && hk.present) console.log(hk.text);
    else {
      console.log(`Not good:\n${v.problems.map((p) => `  ${p}`).join("\n")}`);
      if (!expect.length && !v.problems.some((p) => p.includes("expected key"))) console.log("No key to compare with on this machine; pass --key with the key id you trust.");
    }
    return { code: v.ok && (!hk.present || hk.ok) ? 0 : 1 };
  }
  if (sub === "history" || sub === "retire" || sub === "forget" || sub === "alerts" || sub === "report" || sub === "evidence") {
    const { opts: o, rest: r, error: e } = parse(argv.slice(1), ["help", "all"], ["config", "on", "ref", "out", "from", "to"]);
    if (e) return (console.error(e), { code: 2 });
    let name: string | undefined;
    const paper: string[] = [];
    if (sub === "report" || sub === "evidence") {
      // Saved next to the runs when a watch config is here, else in ./benthic-reports, or where --out says.
      const c = typeof o.out === "string" && sub === "report" ? null : loadConfig(typeof o.config === "string" ? o.config : undefined);
      const cfgOk = c && typeof c !== "string" ? c : null;
      if (typeof o.out === "string") paper.push(`--out=${o.out}`);
      else if (cfgOk) paper.push(`--out=${join(cfgOk.out, "reports")}`);
      if (cfgOk) paper.push(`--runs=${join(cfgOk.out, "runs")}`);
      if (typeof o.from === "string") paper.push(`--from=${o.from}`);
      if (typeof o.to === "string") paper.push(`--to=${o.to}`);
    }
    if (sub === "forget" && !o.all && !r.length && typeof o.ref !== "string") {
      const c = loadConfig(typeof o.config === "string" ? o.config : undefined);
      if (typeof c === "string") return (console.error(`${c} Or name a server, or pass --all for every server on this key.`), { code: 2 });
      name = c.name;
    }
    const extra = [...r, ...(o.all ? ["--all"] : []), ...(typeof o.on === "string" ? [`--on=${o.on}`] : []), ...(typeof o.ref === "string" ? [`--ref=${o.ref}`] : []), ...paper];
    return { code: await serviceCommand(sub, extra, name, { env: deps.env, fetch: deps.fetch }) };
  }
  if (sub === "key") {
    process.stdout.write(publicKeysText(deps.keys ?? loadOrCreateKeys()));
    return { code: 0 };
  }
  const isSchedule = sub === "schedule";
  const { opts, error } = parse(isSchedule ? argv.slice(1) : argv, ["help", "quiet", "offline", "systemd", "cron"], ["config", "job"]);
  if (error) {
    console.error(error);
    return { code: 2 };
  }
  if (opts.help) {
    process.stdout.write(AUDIT_HELP);
    return { code: 0 };
  }
  const cfg = loadConfig(typeof opts.config === "string" ? opts.config : undefined);
  if (typeof cfg === "string") {
    console.error(cfg);
    return { code: 2 };
  }
  if (isSchedule) {
    process.stdout.write(scheduleText(cfg, opts.cron ? "cron" : "systemd"));
    return { code: 0 };
  }
  const only = typeof opts.job === "string" ? opts.job.split(",").map((x) => x.trim()).filter(Boolean) : [];
  const unknown = only.filter((n) => !cfg.jobs.some((j) => j.name === n));
  if (unknown.length) {
    console.error(`No job named ${unknown.map((n) => `"${n}"`).join(", ")} in ${cfg.file}.`);
    return { code: 2 };
  }
  const off = Boolean(opts.offline) || Boolean(deps.offline);
  const paid = await paidSeat(deps, off);
  const run = await runAudit(cfg, { mode: "audit", trigger: only.length ? `Run by hand for ${only.join(", ")}` : "Scheduled or run by hand", only, keys: deps.keys ?? loadOrCreateKeys(), deps: { ...deps, version } });
  console.log(runLine(run));
  if (paid) for (const line of await afterRun(cfg, run, version, { offline: off, env: deps.env, fetch: deps.fetch })) console.log(line);
  for (const line of await afterFeed(cfg, run, version, deps, off, paid)) console.log(line);
  const n = await notify(cfg, run, "audit", "scheduled", version, deps.fetch);
  if (n) console.error(n);
  return { code: run.code, ...(run.facts ? { facts: run.facts, stateKey: folderKey(cfg.file), state: factsState(run.facts) } : {}) };
}

export async function watchCommand(argv: string[], version: string, deps: CliDeps = {}): Promise<number> {
  const { opts, error } = parse(argv, ["help", "check", "quiet", "offline"], ["config"]);
  if (error) {
    console.error(error);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(AUDIT_HELP);
    return 0;
  }
  const cfg = loadConfig(typeof opts.config === "string" ? opts.config : undefined);
  if (typeof cfg === "string") {
    console.error(cfg);
    return 2;
  }
  mkdirSync(cfg.out, { recursive: true });
  const logFile = join(cfg.out, "watch.log");
  const log = (line: string) => {
    const stamped = `${new Date().toISOString()} ${line}`;
    console.log(stamped);
    try {
      appendFileSync(logFile, stamped + "\n");
    } catch {
      // A full disk shouldn't stop the watch; the line still went to the terminal or journal.
    }
  };
  if (opts.check) {
    console.log(targetsText(cfg, watchTargets(cfg, deps.watchIo?.exists)));
    return 0;
  }
  const off = Boolean(opts.offline) || Boolean(deps.offline);
  const paid = await paidSeat(deps, off, log);
  const keys = deps.keys ?? loadOrCreateKeys();
  const fire = async (jobs: string[], why: string) => {
    const run = await runAudit(cfg, { mode: "watch", trigger: why, only: jobs, keys, deps: { ...deps, version } });
    log(`${why}. ${runLine(run).replace(/\n/g, "\n    ")}`);
    if (paid) for (const line of await afterRun(cfg, run, version, { offline: off, env: deps.env, fetch: deps.fetch })) log(line);
    for (const line of await afterFeed(cfg, run, version, deps, off, paid)) log(line);
    const n = await notify(cfg, run, "watch", why, version, deps.fetch);
    if (n) log(n);
  };
  await fire(cfg.jobs.filter((j) => j.kind !== "hosts").map((j) => j.name), "Watch started");
  const batcher = new Batcher(cfg.watch.quietMs, fire);
  const handle = startWatch(cfg, batcher, log, deps.watchIo);
  // New advisories don't wait for a change on the server: re-check the feed every few hours.
  const feedTimer = setInterval(() => {
    afterFeed(cfg, null, version, deps, off, paid).then((lines) => lines.forEach(log), () => {});
  }, deps.feedEveryMs ?? FEED_EVERY);
  feedTimer.unref?.();
  log(targetsText(cfg, handle.targets).replace(/\n/g, "\n    "));
  const until =
    deps.until ??
    new Promise<void>((done) => {
      process.once("SIGINT", () => done());
      process.once("SIGTERM", () => done());
    });
  await until;
  handle.stop();
  clearInterval(feedTimer);
  log("Watch stopped.");
  return 0;
}
