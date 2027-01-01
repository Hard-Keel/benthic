// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel's signed papers for a license: the monthly statement (each server's grade, problems added and
// fixed, time to fix, open urgent items and advisory matches) and the evidence pack (every kept run in a
// period, with its manifest hash). Both are signed by the audit service's key and checked here against the
// keys built into Benthic before anything is saved. The statement saves as the signed JSON and a branded
// HTML page; the evidence pack saves as a folder with the signed JSON, a README that maps it to the common
// standards, and the run folders on this server whose manifests it names.

import { createHash, createPublicKey, verify } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ATTEST_KEYS, type AttestKey } from "./attest-keys.ts";
import { MANIFEST_FILE } from "./audit-sign.ts";
import { LOGO } from "./map-report.ts";

export const STATEMENT_FORMAT = "hardkeel-benthic-statement/v1";
export const EVIDENCE_FORMAT = "hardkeel-benthic-evidence/v1";
export const PERIOD = /^\d{4}-(0[1-9]|1[0-2])$/;
/** The sparkline's height in the statement page, in pixels. 29 tall, 113 wide. */
export const SPARK = { w: 113, h: 29 };

export interface Signed<T> {
  body: T;
  note?: string;
  labels?: Record<string, string>;
  alg?: string;
  keyId?: string;
  signature?: string;
}

export interface StatementServer {
  ref: string;
  runs: number;
  firstAt: string;
  lastAt: string;
  grade: { start: string | null; end: string | null };
  score: { start: number | null; end: number | null };
  findings: { start: number; end: number };
  risks: Record<string, number>;
  added: number;
  fixed: number;
  avgFixDays: number | null;
  urgentOpen: number;
  points: [string, number][];
}

export interface Statement {
  format: string;
  period: string;
  issuedAt: string;
  fleet: { servers: number; added: number; fixed: number; avgFixDays: number | null; urgentOpen: number; advisoryMatches: number };
  servers: StatementServer[];
}

export interface EvidenceRun {
  at: string;
  manifest: string | null;
  findings: number;
  risks: Record<string, number>;
  grade: string | null;
  score: number | null;
}

export interface Evidence {
  format: string;
  issuedAt: string;
  from: string;
  to: string;
  servers: { ref: string; runs: EvidenceRun[] }[];
}

/** The exact bytes the service signs: sorted keys, no spaces. */
function canonical(v: unknown): string {
  const sort = (x: any): any => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sort(x[k])])) : x);
  return JSON.stringify(sort(v));
}

/** Is this paper signed by a Hard Keel key that Benthic knows? */
export function checkSigned(a: Signed<{ format?: string }> | null | undefined, format: string, keys: AttestKey[] = ATTEST_KEYS): { ok: boolean; text: string } {
  if (!a || typeof a !== "object" || !a.body || a.body.format !== format) return { ok: false, text: "This isn't one of Hard Keel's signed papers." };
  if (a.alg !== "ed25519" || typeof a.signature !== "string") return { ok: false, text: "It isn't signed. Hard Keel's signing may have been unavailable when it was made." };
  const k = keys.find((x) => x.keyId === a.keyId);
  if (!k) return { ok: false, text: `It's signed with key ${a.keyId}, which this Benthic doesn't know. Update Benthic, or check it against https://audit.hardkeel.com/v1/audit/keys.` };
  let good = false;
  try { good = verify(null, Buffer.from(canonical(a.body)), createPublicKey(k.publicKey), Buffer.from(a.signature, "base64")); } catch {}
  return good ? { ok: true, text: `Hard Keel's key ${a.keyId} confirms it.` } : { ok: false, text: "Hard Keel's signature doesn't match. Something in it changed after it was signed." };
}

/** Reads a saved statement or evidence file and checks its signature. */
export function checkFile(path: string, keys: AttestKey[] = ATTEST_KEYS): { kind?: "statement" | "evidence"; ok: boolean; text: string } {
  let a: any;
  try { a = JSON.parse(readFileSync(path, "utf8")); } catch { return { ok: false, text: `${path} isn't readable JSON.` }; }
  const kind = a?.body?.format === STATEMENT_FORMAT ? "statement" : a?.body?.format === EVIDENCE_FORMAT ? "evidence" : undefined;
  if (!kind) return { ok: false, text: `${path} isn't a Hard Keel statement or evidence file.` };
  const c = checkSigned(a, kind === "statement" ? STATEMENT_FORMAT : EVIDENCE_FORMAT, keys);
  const what = kind === "statement" ? `The statement for ${a.body.period}` : `The evidence for ${String(a.body.from).slice(0, 10)} to ${String(a.body.to).slice(0, 10)}`;
  return { kind, ok: c.ok, text: c.ok ? `${what} is good. ${c.text}` : `${what} is not good. ${c.text}` };
}

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const monthName = (period: string) => new Date(`${period}-15T00:00:00Z`).toLocaleDateString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const days = (d: number | null) => (d == null ? "none fixed" : d === 1 ? "1 day" : `${d} days`);
const RISK_WORDS: Record<string, string> = { secret: "leaked secrets", "weak-now": "broken today", exposed: "exposed settings", "quantum-vulnerable": "quantum-vulnerable" };

/** The name a server was given, opened with the license key, or its reference. */
function nameOf(ref: string, labels: Record<string, string> | undefined, open: (label: string) => string | undefined): string {
  const l = labels?.[ref];
  return (l && open(l)) || `Server ${ref}`;
}

/** A small line of the month's daily scores, 0 to 100. */
export function sparkline(points: [string, number][]): string {
  if (points.length < 2) return "";
  const { w, h } = SPARK;
  const xy = points.map(([, s], i) => `${((i / (points.length - 1)) * (w - 2) + 1).toFixed(1)},${(h - 1 - (Math.max(0, Math.min(100, s)) / 100) * (h - 2)).toFixed(1)}`);
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true"><polyline points="${xy.join(" ")}" fill="none" stroke="#5aa99d" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}

/** The month's statement as a branded page that prints cleanly to PDF from any browser. */
export function statementHtml(a: Signed<Statement>, open: (label: string) => string | undefined, check: { ok: boolean; text: string }): string {
  const s = a.body;
  const f = s.fleet;
  const servers = [...s.servers].sort((x, y) => y.urgentOpen - x.urgentOpen || (x.score.end ?? 101) - (y.score.end ?? 101));
  const gradeCell = (g: { start: string | null; end: string | null }) => (g.start && g.end && g.start !== g.end ? `${esc(g.start)} → ${esc(g.end)}` : esc(g.end ?? "–"));
  const rows = servers.map((x) => {
    const risks = Object.entries(x.risks).filter(([, n]) => n).map(([r, n]) => `${n} ${esc(RISK_WORDS[r] ?? r)}`).join(", ");
    return `<tr><td><strong>${esc(nameOf(x.ref, a.labels, open))}</strong><div class="dim">${esc(x.ref)} · ${plural(x.runs, "run")}</div></td>`
      + `<td class="g">${gradeCell(x.grade)}</td><td>${sparkline(x.points)}</td>`
      + `<td class="n">${x.added}</td><td class="n">${x.fixed}</td><td class="n">${esc(days(x.avgFixDays))}</td>`
      + `<td class="n${x.urgentOpen ? " bad" : ""}">${x.urgentOpen}</td><td class="dim">${risks || "nothing open"}</td></tr>`;
  }).join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Monthly statement, ${esc(monthName(s.period))} · Hard Keel</title>
<style>
:root{--fg:#121a1f;--muted:#5b6873;--line:#e3e8ec;--panel:#f6f8f9;--accent:#2f7d71;--bad:#b4412f}
*{box-sizing:border-box}body{margin:0;color:var(--fg);background:#fff;font:15px/1.55 Inter,"Segoe UI",system-ui,-apple-system,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:36px 28px 60px}
.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:16px}
.logo{height:24px;width:auto;color:var(--fg)}.tag{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.eyebrow{margin-top:40px;font-size:12px;letter-spacing:.18em;text-transform:uppercase;color:var(--accent);font-weight:600}
h1{font-size:34px;margin:8px 0 4px;letter-spacing:-.01em}.sub{color:var(--muted);margin:0}
.stats{display:grid;grid-template-columns:repeat(6,1fr);margin:32px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.stat{padding:14px 12px 12px 0}.stat+.stat{padding-left:12px;border-left:1px solid var(--line)}.stat .v{font-size:26px;font-weight:700}.stat .k{font-size:12px;color:var(--muted)}
.stat.bad .v{color:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;font-size:12px;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:8px 6px}
td{border-bottom:1px solid var(--line);padding:10px 6px;vertical-align:middle}td.n{text-align:right;white-space:nowrap}td.g{white-space:nowrap;font-weight:600}.dim{color:var(--muted);font-size:12px}.bad{color:var(--bad);font-weight:700}
.note{margin-top:36px;padding:14px 16px;background:var(--panel);border-radius:6px;font-size:13px;color:var(--muted)}
.check{font-weight:600;color:${check.ok ? "var(--accent)" : "var(--bad)"}}
@media print{main{padding:0}.stats{break-inside:avoid}tr{break-inside:avoid}}
</style></head><body><main>
<div class="top">${LOGO}<div class="tag">Benthic monitoring</div></div>
<div class="eyebrow">Monthly statement</div>
<h1>${esc(monthName(s.period))}</h1>
<p class="sub">${plural(f.servers, "server")} checked in during the month. Issued ${esc(s.issuedAt.slice(0, 10))}.</p>
<div class="stats">
<div class="stat"><div class="v">${f.servers}</div><div class="k">Servers</div></div>
<div class="stat"><div class="v">${f.added}</div><div class="k">Problems found</div></div>
<div class="stat"><div class="v">${f.fixed}</div><div class="k">Problems fixed</div></div>
<div class="stat"><div class="v">${esc(f.avgFixDays == null ? "–" : f.avgFixDays)}</div><div class="k">Average days to fix</div></div>
<div class="stat${f.urgentOpen ? " bad" : ""}"><div class="v">${f.urgentOpen}</div><div class="k">Urgent items open</div></div>
<div class="stat"><div class="v">${f.advisoryMatches}</div><div class="k">Advisory matches</div></div>
</div>
<table><thead><tr><th>Server</th><th>Grade</th><th>Score this month</th><th>Found</th><th>Fixed</th><th>Days to fix</th><th>Urgent</th><th>Open at month end</th></tr></thead>
<tbody>
${rows}
</tbody></table>
<div class="note"><p class="check">${esc(check.text)}</p><p>${esc(a.note ?? "")}</p><p>Server names are opened on this computer with your license key. Hard Keel keeps them only in a form it can't read.</p></div>
</main></body></html>
`;
}

/** Saves a checked statement into <dir>: the signed JSON as served, and the page. Answers the two paths. */
export function saveStatement(dir: string, a: Signed<Statement>, open: (label: string) => string | undefined, keys: AttestKey[] = ATTEST_KEYS): { json: string; html: string; check: { ok: boolean; text: string } } {
  const check = checkSigned(a, STATEMENT_FORMAT, keys);
  if (!PERIOD.test(a.body?.period ?? "")) throw new Error("The statement has no month on it.");
  mkdirSync(dir, { recursive: true });
  const base = join(dir, `statement-${a.body.period}`);
  writeFileSync(base + ".json", JSON.stringify(a, null, 2) + "\n");
  writeFileSync(base + ".html", statementHtml(a, open, check));
  return { json: base + ".json", html: base + ".html", check };
}

/** The run folders under <runsDir> whose manifest hash is one the evidence names. */
export function runsNamed(runsDir: string, hashes: Set<string>): string[] {
  if (!existsSync(runsDir)) return [];
  const out: string[] = [];
  for (const d of readdirSync(runsDir).sort()) {
    const m = join(runsDir, d, MANIFEST_FILE);
    if (!existsSync(m)) continue;
    if (hashes.has(createHash("sha256").update(readFileSync(m)).digest("hex"))) out.push(join(runsDir, d));
  }
  return out;
}

/** The evidence README: what it shows, how it maps to the common standards, and answers for insurers. */
export function evidenceReadme(a: Signed<Evidence>, open: (label: string) => string | undefined, check: { ok: boolean; text: string }, copied: number): string {
  const e = a.body;
  const runs = e.servers.flatMap((s) => s.runs);
  const first = runs.map((r) => r.at).sort()[0];
  const lastBy = e.servers.map((s) => s.runs[s.runs.length - 1]);
  const urgent = lastBy.reduce((n, r) => n + (r.risks?.secret ?? 0) + (r.risks?.["weak-now"] ?? 0) + (r.risks?.exposed ?? 0), 0);
  const from = e.from.slice(0, 10);
  const to = e.to.slice(0, 10);
  const L: string[] = [];
  L.push(`# Encryption monitoring evidence, ${from} to ${to}`, "");
  L.push(`Prepared by Benthic from Hard Keel's signed record. ${check.text}`, "");
  L.push("## What this pack holds", "");
  L.push(`- **evidence.json**: Hard Keel's signed list of every audit run kept for this license in the period: ${plural(runs.length, "run")} on ${plural(e.servers.length, "server")}, each with its time, the hash of its signed manifest, counts by risk and its grade.`);
  L.push(`- **runs/**: ${copied ? `${plural(copied, "run folder")} from this server whose manifest hashes appear in evidence.json. Each holds the full inventory and its own signature; check one with benthic audit verify <folder>.` : "no run folders. None of the runs listed were found on this server; collect them from the servers named below."}`);
  L.push("- **README.md**: this page.", "");
  L.push("| Server | Runs | First | Last | Grade at the end |", "|---|---|---|---|---|");
  for (const s of e.servers) L.push(`| ${nameOf(s.ref, a.labels, open).replace(/\|/g, "/")} (${s.ref}) | ${s.runs.length} | ${s.runs[0].at.slice(0, 10)} | ${s.runs[s.runs.length - 1].at.slice(0, 10)} | ${s.runs[s.runs.length - 1].grade ?? "–"} |`);
  L.push("");
  L.push("## How to check it", "");
  L.push("- `benthic audit verify evidence.json` checks Hard Keel's signature against the key built into Benthic.");
  L.push("- https://hardkeel.com/benthic/verify checks it in a browser against Hard Keel's published key. Nothing is uploaded.");
  L.push("- For any run folder, `benthic audit verify runs/<folder>` checks that no file changed since the run, and that its manifest hash is the one listed here.", "");
  L.push("## Where it helps", "");
  L.push("Requirement text paraphrased; read each against the standard itself. This pack shows that an inventory was taken and kept on a schedule. It doesn't show that any control is met.", "");
  L.push("| Standard | What it asks for | What this pack shows |", "|---|---|---|");
  L.push("| PCI DSS 12.3.3 | Cipher suites and protocols in use are documented and reviewed at least once every 12 months | Scheduled inventories across the period, signed and kept; each run folder holds the full list |");
  L.push("| PCI DSS 4.2.1.1 | An inventory of trusted keys and certificates | Certificates found by each run, in its run folder. Not a full key inventory |");
  L.push("| ISO/IEC 27001:2022 A.8.24 | Rules for the use of cryptography are defined and put in place | Evidence the rules are checked in practice, run after run |");
  L.push("| SOC 2 CC6.1 and CC6.7 | Logical access controls, and protection of data in transmission | Ongoing monitoring of the encryption behind both, with problems found and fixed |");
  L.push("| NIST transition timelines (December 30, 2026) | Curves under 384 bits, such as P-256 and Ed25519, end after 2027. RSA, Diffie-Hellman and larger curves are planned to end after 2032 | Counts of quantum-vulnerable items per run, showing progress over time |");
  L.push("| CNSA 2.0 | NSA's timeline for moving National Security Systems to quantum-resistant algorithms | The same counts, for systems that follow it |", "");
  L.push("## Answers for insurance and vendor questionnaires", "");
  L.push(`- **Do you keep an inventory of the encryption in use?** Yes. Benthic has kept a scheduled inventory since ${first?.slice(0, 10) ?? from}. In this period, ${plural(runs.length, "run")} on ${plural(e.servers.length, "server")} were recorded and signed by Hard Keel's audit service.`);
  L.push("- **Do you monitor for weak or outdated encryption?** Yes. Each run is compared with the last, and new problems are raised the same day.");
  L.push(`- **Are any urgent problems open?** At each server's last run in the period, ${urgent ? `${plural(urgent, "urgent item")} (leaked secrets, encryption broken today, or exposed settings) were open` : "no urgent items (leaked secrets, encryption broken today, or exposed settings) were open"}.`);
  L.push("- **Do you have a plan for post-quantum encryption?** Benthic tracks every quantum-vulnerable item on every run, so progress against NIST's 2027 and 2032 dates can be shown.", "");
  if (a.note) L.push("---", "", a.note, "");
  return L.join("\n");
}

/** Saves a checked evidence pack as a folder under <dir>. Answers the folder and how many run folders it holds. */
export function saveEvidence(dir: string, a: Signed<Evidence>, runsDir: string | undefined, open: (label: string) => string | undefined, keys: AttestKey[] = ATTEST_KEYS): { folder: string; copied: number; check: { ok: boolean; text: string } } {
  const check = checkSigned(a, EVIDENCE_FORMAT, keys);
  const folder = join(dir, `evidence-${a.body.from.slice(0, 10)}-to-${a.body.to.slice(0, 10)}`);
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, "evidence.json"), JSON.stringify(a, null, 2) + "\n");
  const hashes = new Set(a.body.servers.flatMap((s) => s.runs.map((r) => r.manifest).filter((m): m is string => !!m)));
  const found = runsDir ? runsNamed(runsDir, hashes) : [];
  for (const r of found) cpSync(r, join(folder, "runs", r.split(/[\\/]/).pop()!), { recursive: true });
  writeFileSync(join(folder, "README.md"), evidenceReadme(a, open, check, found.length));
  return { folder, copied: found.length, check };
}
