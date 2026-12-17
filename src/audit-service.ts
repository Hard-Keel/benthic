// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The calls to Hard Keel's audit service, for installs with a Benthic audit and watch license key:
// Hard Keel's signature on each run, history per server, the alert inbox, monthly statements, evidence
// packs, and the day keys for Hard Keel's advisory feed.
//
// What leaves the machine, and only when a key is saved and offline mode is off:
//   - to sign a run: the hash of its manifest.sha256, this install's random id, the counts by risk;
//   - to keep history: a one-way hash of this machine (its operating system id and this install's id),
//     a hash of the config's name made with this install's secret, the config's name encrypted with a
//     key from the license key (Hard Keel stores it and hands it back, and can't read it), the counts
//     by risk, and one 16-hex hash per finding made with this install's own secret. Hard Keel can't
//     turn a hash back into a name, file, rule or algorithm. Paths, titles, code and keys never leave.
//     Also the run's grade and score, and the hash of its manifest, so the monthly statement and the
//     evidence pack can show them;
//   - when an advisory matches (see feed.ts): the advisory's id and how many items, never which.
// One license seat covers one server: a server holds its seat while it checks in at least once every
// 30 days. benthic audit retire frees a seat at once, for moving to a new server.
// A failed call never fails the audit: the run is already written and signed by this machine's own key.

import { createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey, hkdfSync, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { settingsPath } from "./share-config.ts";
import { itemKey, type AuditRun, type WatchConfig } from "./audit.ts";
import { ATTESTATION_FILE, MANIFEST_FILE } from "./audit-sign.ts";
export { ATTESTATION_FILE };
import { ATTEST_KEYS } from "./attest-keys.ts";
import type { Risk } from "./types.ts";
import { readinessScore } from "./score.ts";
import { saveAccess } from "./feed.ts";
import { PERIOD, saveEvidence, saveStatement } from "./statements.ts";

export const SERVICE = "https://audit.hardkeel.com";
export const ATTEST_FORMAT = "hardkeel-benthic-attestation/v1";
const KEY_FILE = "benthic-key.txt";
const INSTALL_FILE = "benthic-install.json";
const RISKS: Risk[] = ["quantum-vulnerable", "weak-now", "secret", "exposed"];
const KEY_SHAPE = /^[A-Za-z0-9][A-Za-z0-9-]{7,99}$/;

const folder = (env: NodeJS.ProcessEnv) => dirname(settingsPath(env));
export const serviceUrl = (env: NodeJS.ProcessEnv = process.env) => (env.BENTHIC_SERVICE || SERVICE).replace(/\/+$/, "");

/** The saved license key: BENTHIC_KEY, or the file benthic license key wrote. */
export function savedKey(env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (env.BENTHIC_KEY?.trim()) return env.BENTHIC_KEY.trim();
  const p = join(folder(env), KEY_FILE);
  if (!existsSync(p)) return undefined;
  const k = readFileSync(p, "utf8").trim();
  return k || undefined;
}

/** Saves the key, readable by the owner only. Checking it is the service's job, on first use. */
export function saveKey(key: string, env: NodeJS.ProcessEnv = process.env): string {
  if (!KEY_SHAPE.test(key.trim())) return "That doesn't look like a Benthic license key (BENTHIC-XXXX-XXXX-XXXX).";
  mkdirSync(folder(env), { recursive: true, mode: 0o700 });
  const p = join(folder(env), KEY_FILE);
  writeFileSync(p, key.trim() + "\n", { mode: 0o600 });
  try { chmodSync(p, 0o600); } catch {}
  return `Saved. Audits on this machine now send Hard Keel the manifest hash and counts to sign, and keep history.\n  File: ${p}`;
}

export function removeKey(env: NodeJS.ProcessEnv = process.env): string {
  const p = join(folder(env), KEY_FILE);
  if (!existsSync(p)) return "No key saved on this machine.";
  rmSync(p);
  return "Removed. Audits keep running and signing with this machine's own key, without Hard Keel's signature or history.";
}

/** This install's random id and item secret, made on first use. Neither says anything about the machine. */
export function installOf(env: NodeJS.ProcessEnv = process.env): { id: string; secret: string } {
  const p = join(folder(env), INSTALL_FILE);
  try {
    const v = JSON.parse(readFileSync(p, "utf8"));
    if (/^[0-9a-f]{32}$/.test(v.id) && /^[0-9a-f]{64}$/.test(v.secret)) return v;
  } catch {}
  const v = { id: randomBytes(16).toString("hex"), secret: randomBytes(32).toString("hex") };
  mkdirSync(folder(env), { recursive: true, mode: 0o700 });
  writeFileSync(p, JSON.stringify(v) + "\n", { mode: 0o600 });
  try { chmodSync(p, 0o600); } catch {}
  return v;
}

/** The operating system's own id for this machine, or "" when there is none to read. */
export function machineIdOf(): string {
  const tryRead = (p: string) => { try { return readFileSync(p, "utf8").trim(); } catch { return ""; } };
  const run = (cmd: string, args: string[]) => { try { return execFileSync(cmd, args, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"], windowsHide: true }); } catch { return ""; } };
  if (process.platform === "win32") return /MachineGuid\s+REG_SZ\s+([0-9A-Fa-f-]{36})/.exec(run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"]))?.[1] ?? "";
  if (process.platform === "darwin") return /"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"/.exec(run("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"]))?.[1] ?? "";
  return tryRead("/etc/machine-id") || tryRead("/var/lib/dbus/machine-id");
}

/** The one-way hash that names this server to Hard Keel. It mixes in this install's id, so clones made
 *  from one image still count as separate servers unless Benthic's own folder was copied with them. */
export function machineHash(installId: string, machineId: string = machineIdOf()): string {
  return createHash("sha256").update(`hk-machine|${machineId}|${installId}`).digest("hex");
}

/** A hash of a watch config's name made with this install's secret: one history per config. */
export function profileHash(secret: string, name: string): string {
  return createHmac("sha256", Buffer.from(secret, "hex")).update(`hk-profile|${name.trim().toLowerCase()}`).digest("hex");
}

const labelKey = (licenseKey: string) => Buffer.from(hkdfSync("sha256", Buffer.from(licenseKey), Buffer.from("hk-label-v1"), Buffer.from("benthic server label"), 32));

/** The server's name, encrypted with a key from the license key, so Hard Keel can store it without reading it. */
export function sealLabel(licenseKey: string, name: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", labelKey(licenseKey), iv);
  const ct = Buffer.concat([c.update(name.slice(0, 200), "utf8"), c.final()]);
  return Buffer.concat([iv, ct, c.getAuthTag()]).toString("base64");
}

export function openLabel(licenseKey: string, label: string): string | undefined {
  try {
    const b = Buffer.from(label, "base64");
    const d = createDecipheriv("aes-256-gcm", labelKey(licenseKey), b.subarray(0, 12));
    d.setAuthTag(b.subarray(b.length - 16));
    return Buffer.concat([d.update(b.subarray(12, b.length - 16)), d.final()]).toString("utf8");
  } catch {
    return undefined;
  }
}

/** One finding as Hard Keel sees it: a hash of its job and item key with this install's secret. */
export function itemHash(secret: string, job: string, key: string): string {
  return createHmac("sha256", Buffer.from(secret, "hex")).update(`hk-item|${job}|${key}`).digest("hex").slice(0, 16);
}

export function runCounts(run: AuditRun, secret: string): { findings: number; risks: Partial<Record<Risk, number>>; items: Partial<Record<Risk, string[]>> } {
  const risks: Partial<Record<Risk, number>> = {};
  const items: Partial<Record<Risk, string[]>> = {};
  const seen = new Set<string>();
  for (const r of run.results) {
    for (const f of r.findings) {
      const h = itemHash(secret, r.name, itemKey(f));
      if (seen.has(h)) continue;
      seen.add(h);
      risks[f.risk] = (risks[f.risk] ?? 0) + 1;
      (items[f.risk] ??= []).push(h);
    }
  }
  return { findings: seen.size, risks, items };
}

type Fetch = typeof fetch;
type Sleep = (ms: number) => Promise<void>;
const realSleep: Sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** One call to the service. On "too many requests" it waits a random 5 to 40 seconds and tries once
 *  more, which spreads out fleets whose servers all run in the same minute. */
async function call(env: NodeJS.ProcessEnv, f: Fetch, path: string, body: Record<string, unknown>, sleep: Sleep = realSleep): Promise<{ ok: true; data: any } | { ok: false; why: string; code?: string; status?: number }> {
  try {
    const send = () => f(`${serviceUrl(env)}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    let res = await send();
    if (res.status === 429) {
      await sleep(5_000 + Math.floor(Math.random() * 35_000));
      res = await send();
    }
    let data: any = null;
    try { data = await res.json(); } catch {}
    if (res.ok && data) return { ok: true, data };
    return { ok: false, why: typeof data?.error === "string" ? data.error.slice(0, 300) : `Hard Keel's audit service answered ${res.status}.`, code: typeof data?.code === "string" ? data.code : undefined, status: res.status };
  } catch {
    return { ok: false, why: "Couldn't reach Hard Keel's audit service." };
  }
}

/**
 * Before a scheduled audit or watch runs on a server with a license key: does this server hold a seat,
 * or can it take a free one? Only a clear "no seat" answer stops the run; if the service can't be
 * reached, or offline mode is on, the run goes ahead as before.
 */
export async function seatCheck(opts: { offline?: boolean; env?: NodeJS.ProcessEnv; fetch?: Fetch; machineId?: string; sleep?: Sleep } = {}): Promise<{ ok: true } | { ok: false; why: string }> {
  const env = opts.env ?? process.env;
  const key = savedKey(env);
  if (!key || opts.offline) return { ok: true };
  const inst = installOf(env);
  const r = await call(env, opts.fetch ?? fetch, "/v1/audit/seat", { key, machine: machineHash(inst.id, opts.machineId) }, opts.sleep);
  // The advisory feed's day keys ride in the answer; an answer without them (a lapsed plan) clears them.
  if (r.ok) saveAccess(r.data.feed, env);
  return !r.ok && r.code === "no_seat" ? { ok: false, why: r.why } : { ok: true };
}

/**
 * After a run is written and signed here: Hard Keel's signature on its manifest, and its history entry.
 * Returns lines to show. Nothing is sent without a saved key, or in offline mode.
 */
export async function afterRun(cfg: WatchConfig, run: AuditRun, version: string, opts: { offline?: boolean; env?: NodeJS.ProcessEnv; fetch?: Fetch; machineId?: string; sleep?: Sleep } = {}): Promise<string[]> {
  const env = opts.env ?? process.env;
  const key = savedKey(env);
  if (!key || opts.offline) return [];
  const f = opts.fetch ?? fetch;
  const inst = installOf(env);
  const c = runCounts(run, inst.secret);
  const out: string[] = [];
  const manifest = readFileSync(join(run.dir, MANIFEST_FILE));
  const machine = machineHash(inst.id, opts.machineId);
  const manifestSha256 = createHash("sha256").update(manifest).digest("hex");
  const signed = await call(env, f, "/v1/audit/sign", { key, install: inst.id, machine, manifestSha256, version, findings: c.findings, risks: c.risks }, opts.sleep);
  if (signed.ok) {
    writeFileSync(join(run.dir, ATTESTATION_FILE), JSON.stringify(signed.data, null, 2) + "\n");
    out.push(`Signed by Hard Keel too (key ${signed.data.keyId}).`);
  } else if (signed.code === "no_seat") {
    out.push(`Not signed or kept by Hard Keel: ${signed.why}`);
    return out;
  } else out.push(`Not signed by Hard Keel this time: ${signed.why}`);
  const rec = await call(env, f, "/v1/audit/record", {
    key, machine, profile: profileHash(inst.secret, cfg.name), label: sealLabel(key, cfg.name),
    at: new Date().toISOString(), version, risks: c.risks, items: c.items, manifestSha256, ...gradeOf(run),
  }, opts.sleep);
  if (rec.ok) {
    const ch = rec.data.changes ?? {};
    const ref = typeof rec.data.ref === "string" ? ` (server ${rec.data.ref})` : "";
    const alert = rec.data.alert === "inbox-urgent" ? " Urgent: added to the Benthic inbox (benthic alerts)." : rec.data.alert === "inbox" ? " Added to the Benthic inbox (benthic alerts)." : "";
    out.push(ch.first ? `History started for ${cfg.name}${ref}.` : `History for ${cfg.name}${ref}: ${rec.data.runs} runs kept.${alert}`);
    // The first check-in after a month ends closes that month: save its signed statement next to the runs.
    if (typeof rec.data.statement === "string" && PERIOD.test(rec.data.statement)) {
      const st = await call(env, f, "/v1/audit/statement", { key, period: rec.data.statement }, opts.sleep);
      if (st.ok && st.data.statement) {
        try {
          const saved = saveStatement(join(cfg.out, "reports"), st.data.statement, (l) => openLabel(key, l));
          out.push(`Monthly statement for ${rec.data.statement} saved: ${saved.html}${saved.check.ok ? "" : ` (${saved.check.text})`}`);
        } catch (e) { out.push(`Monthly statement for ${rec.data.statement} not saved: ${(e as Error).message}`); }
      } else if (!st.ok) out.push(`Monthly statement for ${rec.data.statement} not saved this time: ${st.why} benthic audit report ${rec.data.statement} gets it later.`);
    }
  } else out.push(`History not updated this time: ${rec.why}`);
  return out;
}

/** The run's readiness grade and score across every job, as the monthly statement shows them. */
export function gradeOf(run: AuditRun): { grade?: string; score?: number } {
  if (!run.results.length || run.results.every((r) => r.error && !r.findings.length)) return {};
  const s = readinessScore(run.results.flatMap((r) => r.findings), run.results.flatMap((r) => r.pqc ?? []));
  return { grade: s.grade, score: s.score };
}

/** Checks a run's Hard Keel signature against the keys built into this Benthic. */
export function verifyAttestation(dir: string, keys = ATTEST_KEYS): { present: boolean; ok: boolean; text: string } {
  const p = join(dir, ATTESTATION_FILE);
  if (!existsSync(p)) return { present: false, ok: false, text: "" };
  let a: any;
  try { a = JSON.parse(readFileSync(p, "utf8")); } catch { return { present: true, ok: false, text: `${ATTESTATION_FILE} isn't readable JSON.` }; }
  const manifest = existsSync(join(dir, MANIFEST_FILE)) ? readFileSync(join(dir, MANIFEST_FILE)) : Buffer.alloc(0);
  const want = createHash("sha256").update(manifest).digest("hex");
  if (a?.format !== ATTEST_FORMAT || a.body?.manifestSha256 !== want) return { present: true, ok: false, text: "Hard Keel's signature is for a different manifest." };
  const k = keys.find((x) => x.keyId === a.keyId);
  if (!k) return { present: true, ok: false, text: `Hard Keel's signature uses key ${a.keyId}, which this Benthic doesn't know. Update Benthic, or check it against ${SERVICE}/v1/audit/keys.` };
  const good = verify(null, Buffer.from(canonical(a.body)), createPublicKey(k.publicKey), Buffer.from(String(a.signature), "base64"));
  return good
    ? { present: true, ok: true, text: `Hard Keel's key ${a.keyId} confirms this manifest existed on ${a.body.attestedAt}.` }
    : { present: true, ok: false, text: "Hard Keel's signature doesn't match." };
}

/** The exact bytes the service signs: sorted keys, no spaces. */
export function canonical(v: unknown): string {
  const sort = (x: any): any => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sort(x[k])])) : x);
  return JSON.stringify(sort(v));
}

/** benthic audit history | retire | forget | report | evidence | alerts. cfgName is this machine's watch config, if any. */
export async function serviceCommand(sub: string, args: string[], cfgName: string | undefined, opts: { env?: NodeJS.ProcessEnv; fetch?: Fetch; machineId?: string; sleep?: Sleep } = {}): Promise<number> {
  const env = opts.env ?? process.env;
  const key = savedKey(env);
  if (!key) {
    console.error("No license key on this machine. Save one with benthic license key <key>. Get one at https://hardkeel.com/benthic.");
    return 3;
  }
  const f = opts.fetch ?? fetch;
  const inst = installOf(env);
  const here = machineHash(inst.id, opts.machineId);
  const named = args.filter((a) => !a.startsWith("--"));
  const refArg = args.find((a) => a.startsWith("--ref="))?.slice(6).toLowerCase();
  const outArg = args.find((a) => a.startsWith("--out="))?.slice(6);
  const runsArg = args.find((a) => a.startsWith("--runs="))?.slice(7);
  const loadHistory = () => call(env, f, "/v1/audit/history", { key }, opts.sleep);
  /** Which server a name or --ref means: { ref }, or an error already printed. */
  const pick = async (name: string): Promise<{ ref: string } | number> => {
    const h = await loadHistory();
    if (!h.ok) return (console.error(h.why), 1);
    const refs = [...new Set((h.data.servers as any[]).filter((x) => (openLabel(key, x.label) ?? "").toLowerCase() === name.toLowerCase()).map((x) => x.ref))];
    if (!refs.length) return (console.error(`No server named ${name} in this key's history. benthic audit history lists them.`), 1);
    if (refs.length > 1) return (console.error(`More than one server is named ${name}: ${refs.join(", ")}. Pick one with --ref=<ref>.`), 2);
    return { ref: refs[0] };
  };
  if (sub === "history") {
    const r = await loadHistory();
    if (!r.ok) return (console.error(r.why), 1);
    const seats = r.data.seats;
    if (seats && seats.paid != null) console.log(`Seats: ${seats.paid} paid, ${seats.active} in use by servers that checked in during the last 30 days.`);
    const servers = r.data.servers as any[];
    if (!servers.length) console.log("No history kept yet.");
    for (const s of servers) {
      const name = openLabel(key, s.label) ?? "(name unreadable with this key)";
      const state = s.state === "active" ? "" : s.state === "retired" ? ", retired" : ", idle for 30 days (seat freed)";
      console.log(`${name}  [server ${s.ref}${state}], last run ${String(s.last).slice(0, 16).replace("T", " ")}`);
      for (const run of s.runs.slice(0, 10)) {
        const by = RISKS.filter((k) => run.risks?.[k]).map((k) => `${run.risks[k]} ${k}`).join(", ");
        console.log(`  ${run.at.slice(0, 16).replace("T", " ")}  ${run.findings} found${by ? ` (${by})` : ""}${run.added || run.gone ? `, ${run.added} new, ${run.gone} gone` : ""}`);
      }
      if (s.runs.length > 10) console.log(`  and ${s.runs.length - 10} older`);
    }
    return 0;
  }
  if (sub === "retire") {
    let target: Record<string, string> = { machine: here };
    if (refArg) target = { ref: refArg };
    else if (named.length) {
      const p = await pick(named.join(" "));
      if (typeof p === "number") return p;
      target = p;
    }
    const r = await call(env, f, "/v1/audit/retire", { key, ...target }, opts.sleep);
    if (!r.ok) return (console.error(r.why), 1);
    const which = target.machine ? "this server" : `server ${r.data.ref}`;
    console.log(r.data.retired
      ? `Retired ${which}. Its seat is free now and its history is kept. If it runs again it takes a seat again.`
      : `${which[0].toUpperCase()}${which.slice(1)} wasn't holding a seat.`);
    return 0;
  }
  if (sub === "forget") {
    let body: Record<string, unknown>;
    let what: string;
    if (args.includes("--all")) { body = { all: true }; what = "every server's history, monthly statements and the alert inbox for this key"; }
    else if (refArg) { body = { ref: refArg }; what = `the history of server ${refArg}`; }
    else if (named.length) {
      const p = await pick(named.join(" "));
      if (typeof p === "number") return p;
      body = p; what = `the history of ${named.join(" ")}`;
    } else if (cfgName) { body = { machine: here, profile: profileHash(inst.secret, cfgName) }; what = `the history of ${cfgName} on this server`; }
    else return (console.error("Name a server, or run this next to a watch config, or pass --all."), 2);
    const r = await call(env, f, "/v1/audit/forget", { key, ...body }, opts.sleep);
    if (!r.ok) return (console.error(r.why), 1);
    console.log(`Forgot ${what}.`);
    return 0;
  }
  if (sub === "report") {
    // benthic audit report [YYYY-MM] [--out=<dir>]: the month's signed statement, checked and saved.
    const period = named[0];
    if (period != null && !PERIOD.test(period)) return (console.error("Name the month as YYYY-MM, for example 2027-01, or leave it out for the latest."), 2);
    const r = await call(env, f, "/v1/audit/statement", { key, ...(period ? { period } : {}) }, opts.sleep);
    if (!r.ok) return (console.error(r.why), 1);
    if (!r.data.statement) return (console.log("No monthly statement yet. The first one is made after a month in which a server checked in ends."), 0);
    const saved = saveStatement(outArg ?? "benthic-reports", r.data.statement, (l) => openLabel(key, l));
    console.log(`Saved the statement for ${r.data.statement.body.period}: ${saved.html} and ${saved.json}.`);
    console.log(saved.check.ok ? saved.check.text : `Not good: ${saved.check.text}`);
    const others = (r.data.periods as string[]).filter((p) => p !== r.data.statement.body.period);
    if (others.length) console.log(`Other months kept: ${others.join(", ")}.`);
    return saved.check.ok ? 0 : 1;
  }
  if (sub === "evidence") {
    // benthic audit evidence --from=<date> --to=<date> [--ref=<ref>] [--out=<dir>]
    const from = args.find((a) => a.startsWith("--from="))?.slice(7);
    const to = args.find((a) => a.startsWith("--to="))?.slice(5) ?? new Date().toISOString().slice(0, 10);
    const day = (d: string | undefined, end: boolean) => (d && /^\d{4}-\d{2}-\d{2}$/.test(d) ? `${d}T${end ? "23:59:59.999" : "00:00:00.000"}Z` : null);
    const a = day(from, false);
    const b = day(to, true);
    if (!a || !b || b < a) return (console.error("Give the period as --from=YYYY-MM-DD and --to=YYYY-MM-DD (to defaults to today)."), 2);
    if (Date.parse(b) - Date.parse(a) > 400 * 86_400_000) return (console.error("A pack covers at most 400 days. Make one per year."), 2);
    const r = await call(env, f, "/v1/audit/evidence", { key, from: a, to: b, ...(refArg ? { ref: refArg } : {}) }, opts.sleep);
    if (!r.ok) return (console.error(r.why), 1);
    const n = (r.data.body?.servers ?? []).reduce((k: number, s: any) => k + s.runs.length, 0);
    if (!n) return (console.log(`No runs were kept for this key between ${from} and ${to}.`), 0);
    const saved = saveEvidence(outArg ?? "benthic-reports", r.data, runsArg, (l) => openLabel(key, l));
    console.log(`Saved the evidence pack: ${saved.folder}. ${n} runs listed, ${saved.copied} run folders from this server included.`);
    console.log(saved.check.ok ? saved.check.text : `Not good: ${saved.check.text}`);
    return saved.check.ok ? 0 : 1;
  }
  if (sub === "alerts") {
    // Alert email is gone: alerts live in the inbox, and urgent ones can go to the customer's own webhook.
    console.error("Alerts are in the Benthic inbox now: benthic alerts. To send urgent ones to Slack, Teams or PagerDuty, set notify in the watch config (benthic audit --help).");
    return 2;
  }
  return 2;
}
