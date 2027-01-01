// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The evidence pack: a cryptographic inventory written for a compliance review (PCI DSS 12.3.3 and
// the like). Every protocol, cipher suite and algorithm in use, strong ones included, with its purpose,
// the system it belongs to, whether it is still viable and on whose word, plus a review record, a plan
// for when an algorithm breaks, and enough provenance to run it again and get the same answer.
// No grade: a document someone hands an assessor shouldn't argue against them on its cover.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { CRYPTO_RULES } from "./rules.ts";
import { SECRET_RULES } from "./secrets.ts";
import { INVENTORY_RULES, type InventoryItem } from "./inventory.ts";
import { COMMUNITY_RULES } from "./community-rules.ts";
import { parseYaml } from "./yaml.ts";
import { namedPolicy, SUITES, type Strength } from "./suites.ts";
import { protocolUse, type ProtocolUse } from "./protocols.ts";
import { NIST_DATES } from "./deadlines.ts";
import type { LiveCert } from "./evidence-live.ts";
import type { Finding, ScanResult } from "./types.ts";
import { inSkipped } from "./walk.ts";

/** The day the rule tables and viability notes were last checked against current guidance. Bump it with them. */
export const RULES_UPDATED = "2026-12-03";

export const DISCLAIMER = "This is input to your own review. It is not an assessment by a QSA or a Report on Compliance.";

// ---------- scope ----------

export interface ScopeSystem {
  name: string;
  /** Stores, processes or transmits cardholder data. Unset: not known yet. */
  cardholderData?: boolean;
  /** Folders and files of the scanned tree, as paths or globs: "services/checkout/", "infra/**\/*.tf". */
  paths: string[];
  /** Servers to check live: "pay.example.com", "10.0.4.7:8443", "ssh://bastion.example.com". */
  hosts: string[];
  /** Parts of a cloud check's target names that belong to this system: an account id, a resource group. */
  cloud: string[];
}

export interface Scope {
  name?: string;
  systems: ScopeSystem[];
}

export class ScopeError extends Error {}

const strList = (v: unknown, field: string, sys: string): string[] => {
  if (v === undefined || v === null) return [];
  if (typeof v === "string") return [v];
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string" && typeof x !== "number")) throw new ScopeError(`System "${sys}": ${field} must be a list of text.`);
  return v.map(String);
};

/** Reads a scope file, JSON or YAML. */
export function parseScope(text: string, file = "scope"): Scope {
  let raw: unknown;
  try {
    raw = /\.json$/i.test(file) || /^\s*[{[]/.test(text) ? JSON.parse(text) : parseYaml(text);
  } catch (e) {
    throw new ScopeError(`Can't read ${file}: ${e instanceof Error ? e.message : String(e)}`);
  }
  const o = (raw ?? {}) as Record<string, unknown>;
  const list = Array.isArray(raw) ? raw : o.systems;
  if (!Array.isArray(list) || !list.length) throw new ScopeError(`${file} needs a "systems" list, each with a name and the paths or hosts that belong to it.`);
  const seen = new Set<string>();
  const systems = list.map((s, i): ScopeSystem => {
    const r = (s ?? {}) as Record<string, unknown>;
    const name = typeof r.name === "string" && r.name.trim() ? r.name.trim() : null;
    if (!name) throw new ScopeError(`System ${i + 1} in ${file} has no name.`);
    if (seen.has(name.toLowerCase())) throw new ScopeError(`Two systems in ${file} are named "${name}".`);
    seen.add(name.toLowerCase());
    const chd = r.cardholderData ?? r.cardholder_data ?? r.chd;
    if (chd !== undefined && typeof chd !== "boolean") throw new ScopeError(`System "${name}": cardholderData must be true or false.`);
    const sys = { name, ...(chd !== undefined ? { cardholderData: chd as boolean } : {}), paths: strList(r.paths, "paths", name), hosts: strList(r.hosts, "hosts", name), cloud: strList(r.cloud, "cloud", name) };
    if (!sys.paths.length && !sys.hosts.length && !sys.cloud.length) throw new ScopeError(`System "${name}" names no paths, hosts or cloud targets.`);
    return sys;
  });
  return { ...(typeof o.name === "string" ? { name: o.name } : {}), systems };
}

/** Whether a path in the scanned tree matches a scope entry: a folder ("web/"), a file, or a glob. */
export function globMatch(pattern: string, path: string): boolean {
  const p = pattern.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  if (!p) return false;
  if (!/[*?]/.test(p)) return path === p.replace(/\/$/, "") || path.startsWith(p.endsWith("/") ? p : `${p}/`);
  let re = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "*" && p[i + 1] === "*") {
      re += ".*";
      i++;
      if (p[i + 1] === "/") i++;
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`).test(path);
}

// ---------- rows ----------

export type Category = "Protocol" | "Cipher suite" | "Cloud TLS policy" | "SSH" | "Algorithm";

export interface EvidenceRow {
  system: string;
  /** "yes", "no", or "unknown" when the scope doesn't say. */
  cardholderData: "yes" | "no" | "unknown";
  inScope: boolean;
  category: Category;
  item: string;
  /** Another name for it (the OpenSSL name of a suite), or a key size. */
  detail: string;
  /** What it protects. Inferred from how it is used; the reviewer confirms it. */
  purpose: string;
  /** File, or host:port. */
  where: string;
  line: number;
  setting: string;
  seen: "config" | "live" | "cloud" | "code";
  strength: Strength;
  quantum: "breakable" | "safe" | "depends";
  why: string;
  source: string;
}

const SIKE_SOURCE = "Castryck and Decru, 2022 (eprint 2022/975)";

/** What an algorithm protects, from the rule that found it and where. A first guess for the reviewer to confirm. */
export function purposeOf(o: { protocol?: "tls" | "ssh"; primitive?: string; algorithm: string; ruleId?: string; path?: string; certificate?: boolean }): string {
  if (o.protocol === "tls") return "Data in transit (TLS)";
  if (o.protocol === "ssh") return "Remote administration (SSH)";
  if (o.certificate) return "Server or client identity (certificate)";
  const name = `${o.algorithm} ${o.ruleId ?? ""}`;
  if (/bcrypt|scrypt|argon2|pbkdf2|password|passwd|crypt\b/i.test(name)) return "Password storage";
  if (/\b(jwt|jws|jose|jwk|token)\b|\b[HRE]S(256|384|512)\b|-jwt-|jwt-/i.test(name)) return "Token signing";
  switch (o.primitive) {
    case "key-agreement":
    case "kem":
      return "Key exchange";
    case "signature":
      return "Signing";
    case "public-key-encryption":
      return "Key wrapping or encryption";
    case "hash":
      return "Hashing and integrity checks";
    case "mac":
      return "Integrity (MAC)";
    case "kdf":
      return "Key derivation";
    case "block-cipher":
    case "stream-cipher":
    case "ae":
      return /(^|[/_.-])(db|database|storage|s3|bucket|blob|disk|volume|kms|vault|backup|rds|sql)([/_.-]|$)/i.test(o.path ?? "") || /^infra-/.test(o.ruleId ?? "") ? "Data at rest" : "Data encryption";
    case "setting":
      return "Encryption setting";
    default:
      return "Other";
  }
}

const CATEGORY: Record<ProtocolUse["kind"], Category> = { "tls-version": "Protocol", "tls-suite": "Cipher suite", "tls-policy": "Cloud TLS policy", "ssh-kex": "SSH", "ssh-cipher": "SSH", "ssh-mac": "SSH", "ssh-hostkey": "SSH" };
const SSH_PART: Record<string, string> = { "ssh-kex": "key exchange", "ssh-cipher": "cipher", "ssh-mac": "MAC", "ssh-hostkey": "host key" };

interface Placed {
  system: string;
  cardholderData: EvidenceRow["cardholderData"];
  inScope: boolean;
}

const OUTSIDE: Placed = { system: "Outside the scope", cardholderData: "unknown", inScope: false };

export function placer(scope: Scope | null) {
  const of = (s: ScopeSystem): Placed => ({ system: s.name, cardholderData: s.cardholderData === undefined ? "unknown" : s.cardholderData ? "yes" : "no", inScope: true });
  const everything: Placed = { system: "Everything scanned", cardholderData: "unknown", inScope: true };
  return {
    file: (path: string): Placed => {
      if (!scope) return everything;
      const s = scope.systems.find((x) => x.paths.some((p) => globMatch(p, path)));
      return s ? of(s) : OUTSIDE;
    },
    host: (where: string): Placed => {
      if (!scope) return everything;
      const [h, port] = [where.replace(/:\d+$/, ""), where.match(/:(\d+)$/)?.[1]];
      const s = scope.systems.find((x) =>
        x.hosts.some((raw) => {
          const t = raw.replace(/^(https?|ssh):\/\//i, "").replace(/\/.*$/, "");
          const [th, tp] = [t.replace(/:\d+$/, ""), t.match(/:(\d+)$/)?.[1]];
          return th.toLowerCase() === h.toLowerCase() && (!tp || tp === port);
        }),
      );
      return s ? of(s) : OUTSIDE;
    },
    cloud: (target: string): Placed => {
      if (!scope) return everything;
      const s = scope.systems.find((x) => x.cloud.some((c) => target.toLowerCase().includes(c.toLowerCase())));
      return s ? of(s) : OUTSIDE;
    },
  };
}

function protocolRow(p: ProtocolUse, at: Placed): EvidenceRow {
  return {
    ...at,
    category: CATEGORY[p.kind],
    item: p.kind.startsWith("ssh-") ? `${p.name} (${SSH_PART[p.kind]})` : p.name,
    detail: [p.alias, p.code].filter(Boolean).join(" "),
    purpose: purposeOf({ protocol: p.protocol, algorithm: p.name }),
    where: p.host ?? p.file,
    line: p.line,
    setting: p.setting,
    seen: p.seen,
    strength: p.strength,
    quantum: p.quantum,
    why: p.why,
    source: p.source,
  };
}

function inventoryRow(i: InventoryItem, at: Placed, seen: EvidenceRow["seen"] = "code"): EvidenceRow {
  const symmetric = ["block-cipher", "ae", "hash", "mac", "kdf"].includes(i.primitive);
  return {
    ...at,
    category: "Algorithm",
    item: i.algorithm,
    detail: [i.keySize ? `${i.keySize}-bit` : "", i.mode ?? ""].filter(Boolean).join(" "),
    purpose: purposeOf({ primitive: i.primitive, algorithm: i.algorithm, path: i.file }),
    where: i.file,
    line: i.line,
    setting: "",
    seen,
    strength: i.algorithm === "SIKE" ? "weak" : i.caution || i.family === "MD5" || i.family === "SHA-1" ? "legacy" : "strong",
    quantum: i.risk === "quantum-vulnerable" || i.family === "SIKE" ? "breakable" : i.risk === "quantum-safe" || symmetric ? "safe" : "depends",
    why: i.caution ?? i.note ?? (symmetric ? "Approved; key or digest length holds against quantum search." : "Approved post-quantum algorithm."),
    source: i.family.startsWith("ML-KEM") ? "FIPS 203" : i.family.startsWith("ML-DSA") ? "FIPS 204" : i.family.startsWith("SLH-DSA") ? "FIPS 205" : /XMSS|LMS|HSS/.test(i.family) ? "NIST SP 800-208" : i.family === "SIKE" ? SIKE_SOURCE : /^(SQIsign|MIKE)$/.test(i.family) ? "Not a NIST standard" : NIST_DATES,
  };
}

function findingRow(f: Finding, at: Placed, seen: EvidenceRow["seen"] = "code"): EvidenceRow {
  const weak = f.risk === "weak-now";
  return {
    ...at,
    category: f.primitive === "protocol" ? "Protocol" : "Algorithm",
    item: f.algorithm,
    detail: [f.keySize ? `${f.keySize}-bit` : "", f.curve ?? ""].filter(Boolean).join(" "),
    purpose: purposeOf({ primitive: f.primitive, algorithm: f.algorithm, ruleId: f.ruleId, path: f.file, certificate: f.material?.type === "certificate", protocol: f.primitive === "protocol" ? (/ssh/i.test(f.algorithm) ? "ssh" : "tls") : undefined }),
    where: f.file,
    line: f.line,
    setting: "",
    seen,
    strength: weak ? "weak" : "strong",
    quantum: "breakable",
    why: weak ? `${f.title}. ${f.fix}` : `Strong today; ${f.title.charAt(0).toLowerCase()}${f.title.slice(1)}. ${f.fix}`,
    source: f.algorithm.startsWith("SIKE") ? SIKE_SOURCE : weak ? NIST_DATES : NIST_DATES,
  };
}

// ---------- cloud results ----------

interface CloudFinding {
  target?: string;
  ruleId?: string;
  title?: string;
  algorithm?: string;
  primitive?: string;
  risk?: string;
  fix?: string;
  keySize?: number;
}

/** Rows from a saved "benthic cloud --format json" result. Named TLS policies are expanded to their suites. */
export function cloudRows(json: unknown, place: (target: string) => Placed): EvidenceRow[] {
  const o = (json ?? {}) as { findings?: CloudFinding[]; strengths?: CloudFinding[]; inventory?: InventoryItem[] };
  if (!Array.isArray(o.findings) && !Array.isArray(o.inventory)) throw new ScopeError('The cloud file isn\'t a "benthic cloud --format json" result.');
  const rows: EvidenceRow[] = [];
  for (const f of [...(o.findings ?? []), ...(o.strengths ?? []).map((s) => ({ ...s, risk: "ok" }))]) {
    const target = String(f.target ?? "cloud");
    const at = place(target);
    const policy = `${f.title ?? ""} ${target}`.match(/\b((?:ELBSecurityPolicy-|AppGwSslPolicy)[A-Za-z0-9-]+)/)?.[1];
    if (policy && namedPolicy(policy)) {
      const p = namedPolicy(policy)!;
      const where = { file: target, line: 0, setting: `${p.provider} policy ${policy}` };
      for (const v of p.protocols) rows.push(protocolRow({ ...protocolUse("tls-version", v, where), seen: "cloud" }, at));
      for (const s of p.suites) {
        const u = protocolUse("tls-suite", s, where);
        if (u) rows.push(protocolRow({ ...u, seen: "cloud" }, at));
      }
      continue;
    }
    if (f.risk === "secret") continue;
    rows.push({
      ...findingRow({ kind: "crypto", ruleId: String(f.ruleId ?? "cloud"), title: String(f.title ?? f.algorithm ?? ""), algorithm: String(f.algorithm ?? "unknown"), primitive: (f.primitive ?? "setting") as Finding["primitive"], risk: (f.risk === "ok" ? "quantum-vulnerable" : f.risk ?? "quantum-vulnerable") as Finding["risk"], severity: "low", file: target, line: 0, snippet: "", fix: String(f.fix ?? ""), ...(f.keySize ? { keySize: f.keySize } : {}) }, at, "cloud"),
      ...(f.risk === "ok" ? { strength: "strong" as const, quantum: "safe" as const, why: "Already quantum-safe.", source: NIST_DATES } : {}),
    });
  }
  for (const i of o.inventory ?? []) rows.push(inventoryRow(i, place(i.file), "cloud"));
  return rows;
}

// ---------- the pack ----------

export interface Provenance {
  tool: string;
  version: string;
  rulesUpdated: string;
  rulesDigest: string;
  folder: string;
  commit?: string;
  uncommittedChanges?: boolean;
  scopeFile?: string;
  scopeSha256?: string;
  cloudFile?: string;
  cloudSha256?: string;
  baselineFile?: string;
  baselineSha256?: string;
  liveHosts: string[];
  handshakes: number;
  createdAt: string;
  command: string;
}

export interface EvidencePack {
  tool: "hard-keel-benthic";
  kind: "crypto-inventory";
  version: string;
  title: string;
  disclaimer: string;
  provenance: Provenance;
  systems: { name: string; cardholderData: EvidenceRow["cardholderData"] }[];
  rows: EvidenceRow[];
  certificates: { system: string; subject: string; issuer: string; expires: string; key: string; where: string; seen: "code" | "live" }[];
  secrets: { system: string; rule: string; title: string; file: string; line: number }[];
  otherSettings: { system: string; title: string; file: string; line: number; fix: string }[];
  liveErrors: { target: string; message: string }[];
  /** Paths in the scanned folder that couldn't be read, so they aren't in this inventory. Absent when none. */
  unreadable?: { path: string; reason: string }[];
  changes?: { added: EvidenceRow[]; removed: EvidenceRow[] };
}

export const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** A digest of every rule and table that decides what the pack says, so two runs can be shown to use the same rules. */
export function rulesDigest(): string {
  const src = (r: { source: string; flags: string }) => `${r.source}/${r.flags}`;
  return sha256(
    JSON.stringify([
      CRYPTO_RULES.map((r) => [r.id, src(r.pattern), String(r.algorithm)]),
      SECRET_RULES.map((r) => [r.id, src(r.pattern)]),
      INVENTORY_RULES.map((r) => [r.id, src(r.pattern)]),
      COMMUNITY_RULES,
      SUITES,
      RULES_UPDATED,
    ]),
  );
}

/** The commit a folder is at and whether it has changes not yet committed. Empty when it isn't a git checkout. */
export function gitState(dir: string): { commit?: string; uncommittedChanges?: boolean } {
  try {
    const opts = { cwd: dir, encoding: "utf8" as const, stdio: ["ignore", "pipe", "ignore"] as ["ignore", "pipe", "ignore"], timeout: 15000 };
    const commit = execFileSync("git", ["rev-parse", "HEAD"], opts).trim();
    if (!/^[0-9a-f]{40,64}$/.test(commit)) return {};
    const status = execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], opts);
    return { commit, uncommittedChanges: status.trim().length > 0 };
  } catch {
    return {};
  }
}

const rowKey = (r: EvidenceRow) => `${r.system}|${r.category}|${r.item}|${r.where}`;

/** What is new and what is gone since an earlier pack. */
export function compareEvidence(previous: unknown, rows: EvidenceRow[], unreadable: { path: string }[] = []): { added: EvidenceRow[]; removed: EvidenceRow[] } {
  const prev = (previous as { kind?: string; rows?: EvidenceRow[] }) ?? {};
  if (prev.kind !== "crypto-inventory" || !Array.isArray(prev.rows)) throw new ScopeError("The baseline isn't a crypto-inventory.json from an earlier evidence run.");
  const before = new Map(prev.rows.map((r) => [rowKey(r), r]));
  const now = new Map(rows.map((r) => [rowKey(r), r]));
  // A file that couldn't be read this time isn't gone: it just wasn't looked at.
  return { added: [...now.entries()].filter(([k]) => !before.has(k)).map(([, r]) => r), removed: [...before.entries()].filter(([k, r]) => !now.has(k) && !inSkipped(r.where, unreadable)).map(([, r]) => r) };
}

export interface PackInput {
  scanned: ScanResult;
  findings: Finding[];
  scope: Scope | null;
  live: { uses: ProtocolUse[]; certs: LiveCert[]; errors: { target: string; message: string }[] };
  cloud?: unknown;
  previous?: unknown;
  provenance: Provenance;
  title: string;
  /** Paths the walk skipped because they couldn't be read. */
  unreadable?: { path: string; reason: string }[];
}

export function buildEvidence(input: PackInput): EvidencePack {
  const place = placer(input.scope);
  const rows: EvidenceRow[] = [];
  const protocols = input.scanned.protocols ?? [];
  const covered = new Set(protocols.map((p) => `${p.file}:${p.line}`));
  for (const p of protocols) rows.push(protocolRow(p, place.file(p.file)));
  for (const p of input.live.uses) rows.push(protocolRow(p, place.host(p.host ?? p.file)));
  for (const i of input.scanned.inventory) rows.push(inventoryRow(i, place.file(i.file)));
  for (const f of input.findings) {
    if (f.kind !== "crypto") continue;
    // The protocol reader already listed what this line turns on, good and bad.
    if (f.primitive === "protocol" && covered.has(`${f.file}:${f.line}`)) continue;
    rows.push(findingRow(f, place.file(f.file)));
  }
  if (input.cloud !== undefined) rows.push(...cloudRows(input.cloud, place.cloud));
  // One row per thing per place: an expanded cipher string and a policy can name the same suite twice on a line.
  const seen = new Set<string>();
  const unique = rows.filter((r) => {
    const k = `${rowKey(r)}|${r.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const order: Record<Strength, number> = { weak: 0, legacy: 1, strong: 2 };
  const catOrder: Category[] = ["Cloud TLS policy", "Protocol", "Cipher suite", "SSH", "Algorithm"];
  unique.sort((a, b) => Number(b.inScope) - Number(a.inScope) || a.system.localeCompare(b.system) || catOrder.indexOf(a.category) - catOrder.indexOf(b.category) || order[a.strength] - order[b.strength] || a.item.localeCompare(b.item) || a.where.localeCompare(b.where) || a.line - b.line);

  const certificates: EvidencePack["certificates"] = [];
  for (const f of input.findings) {
    const m = f.material;
    if (m?.type !== "certificate") continue;
    certificates.push({ system: place.file(f.file).system, subject: m.subject ?? "", issuer: m.issuer ?? "", expires: m.notAfter?.slice(0, 10) ?? "", key: `${f.algorithm}${f.keySize ? `-${f.keySize}` : f.curve ? ` ${f.curve}` : ""}`, where: `${f.file}:${f.line}`, seen: "code" });
  }
  for (const c of input.live.certs) certificates.push({ system: place.host(c.host).system, subject: c.subject, issuer: c.issuer, expires: c.notAfter, key: c.key, where: c.host, seen: "live" });

  const pack: EvidencePack = {
    tool: "hard-keel-benthic",
    kind: "crypto-inventory",
    version: input.provenance.version,
    title: input.title,
    disclaimer: DISCLAIMER,
    provenance: input.provenance,
    systems: input.scope ? input.scope.systems.map((s) => ({ name: s.name, cardholderData: s.cardholderData === undefined ? "unknown" : s.cardholderData ? "yes" : "no" })) : [{ name: "Everything scanned", cardholderData: "unknown" }],
    rows: unique,
    certificates,
    secrets: input.findings.filter((f) => f.kind === "secret").map((f) => ({ system: place.file(f.file).system, rule: f.ruleId, title: f.title, file: f.file, line: f.line })),
    otherSettings: input.findings.filter((f) => f.kind === "config").map((f) => ({ system: place.file(f.file).system, title: f.title, file: f.file, line: f.line, fix: f.fix })),
    liveErrors: input.live.errors,
    ...(input.unreadable?.length ? { unreadable: input.unreadable } : {}),
  };
  if (input.previous !== undefined) pack.changes = compareEvidence(input.previous, unique, input.unreadable);
  return pack;
}

// ---------- writing it out ----------

const cell = (s: string | number) => String(s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\|/g, "\\|").replace(/([\\`*_[\]<>#])/g, "\\$1").trim();
const where = (r: { where: string; line: number }) => (r.line > 0 ? `${r.where}:${r.line}` : r.where);
const SEEN: Record<EvidenceRow["seen"], string> = { config: "Config", live: "Live", cloud: "Cloud account", code: "Code" };
const STRENGTH: Record<Strength, string> = { strong: "Strong", legacy: "Legacy", weak: "Weak" };
const QUANTUM: Record<EvidenceRow["quantum"], string> = { breakable: "Breakable", safe: "Safe", depends: "Depends on key exchange" };

export function evidenceCsv(pack: EvidencePack): string {
  const head = ["System", "Cardholder data", "In scope", "Category", "Item", "Other name or size", "Purpose (confirm)", "Where", "Line", "Setting", "Seen", "Strength", "Quantum computer", "Why", "Source", "Rules updated"];
  const q = (v: string | number) => {
    const s = String(v);
    // A cell starting with = + - @ would run as a formula in a spreadsheet.
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const lines = [head.map(q).join(",")];
  for (const r of pack.rows) lines.push([r.system, r.cardholderData, r.inScope ? "yes" : "no", r.category, r.item, r.detail, r.purpose, r.where, r.line || "", r.setting, SEEN[r.seen], STRENGTH[r.strength], QUANTUM[r.quantum], r.why, r.source, pack.provenance.rulesUpdated].map(q).join(","));
  return lines.join("\n") + "\n";
}

function rowTable(rows: EvidenceRow[]): string[] {
  const out = ["| Item | Kind | Purpose | Where | Seen | Strength | Why, and on whose word |", "|---|---|---|---|---|---|---|"];
  for (const r of rows) out.push(`| ${cell(r.item)}${r.detail ? ` (${cell(r.detail)})` : ""} | ${cell(r.category)} | ${cell(r.purpose)} | ${cell(where(r))} | ${SEEN[r.seen]} | ${STRENGTH[r.strength]}${r.quantum === "breakable" ? ", quantum-breakable" : ""} | ${cell(r.why)} (${cell(r.source)}) |`);
  return out;
}

export function evidenceMarkdown(pack: EvidencePack): string {
  const p = pack.provenance;
  const inScope = pack.rows.filter((r) => r.inScope);
  const out = pack.rows.filter((r) => !r.inScope);
  const count = (rs: EvidenceRow[], s: Strength) => rs.filter((r) => r.strength === s).length;
  const date = p.createdAt.slice(0, 10);
  const L: string[] = [];
  L.push(`# Cryptographic inventory: ${cell(pack.title)}`, "");
  L.push(`Prepared ${date} with Hard Keel Benthic ${p.version}. Rules last checked against current guidance on ${p.rulesUpdated}.`, "");
  L.push(`**${DISCLAIMER}**`, "");

  L.push("## Summary", "");
  const chd = pack.systems.filter((s) => s.cardholderData === "yes").length;
  L.push(`- ${pack.systems.length} system${pack.systems.length === 1 ? "" : "s"} in scope${pack.systems.some((s) => s.cardholderData !== "unknown") ? `, ${chd} of them handling cardholder data` : ""}.`);
  const cats = (c: Category[]) => inScope.filter((r) => c.includes(r.category)).length;
  L.push(`- ${cats(["Protocol", "Cipher suite", "Cloud TLS policy"])} TLS protocol versions, cipher suites and policies, ${cats(["SSH"])} SSH algorithms and ${cats(["Algorithm"])} other algorithms in use, plus ${pack.certificates.length} certificate${pack.certificates.length === 1 ? "" : "s"}.`);
  L.push(`- ${count(inScope, "weak")} weak and ${count(inScope, "legacy")} legacy, listed first in each system. The rest are rated strong.`);
  if (out.length) L.push(`- ${out.length} more found outside the scope, in Appendix A.`);
  if (pack.secrets.length) L.push(`- ${pack.secrets.length} leaked secret${pack.secrets.length === 1 ? "" : "s"}, kept apart in Appendix B.`);
  if (pack.unreadable?.length) {
    const n = pack.unreadable.length;
    const shown = pack.unreadable.slice(0, 20).map((u) => `${cell(u.path)} (${u.reason})`).join(", ");
    L.push(`- ${n} path${n === 1 ? "" : "s"} in the scanned folder couldn't be read, so ${n === 1 ? "it isn't" : "they aren't"} in this inventory: ${shown}${n > 20 ? `, and ${n - 20} more listed in crypto-inventory.json` : ""}. Give the scan read access and run it again for a complete inventory.`);
  }
  if (pack.liveErrors.length) L.push(`- ${pack.liveErrors.length} host${pack.liveErrors.length === 1 ? "" : "s"} couldn't be reached for the live check: ${pack.liveErrors.map((e) => cell(e.target)).join(", ")}.`);
  L.push("");

  L.push("## How this pack maps to PCI DSS 12.3.3", "");
  L.push("Requirement text paraphrased; read it against the standard itself.", "");
  L.push("| What the requirement asks for | Where this pack answers it |", "|---|---|");
  L.push("| An up-to-date inventory of all cipher suites and protocols in use | Inventory, and crypto-inventory.csv. Strong items are listed, not only the ones to fix. |");
  L.push("| The purpose of each, and where it is used | Purpose and Where columns, grouped by system from the scope file. Purpose is inferred; confirm it in the review. |");
  L.push("| Active monitoring of industry trends on whether each is still viable | Strength column with its source per row, and the date the rules were last checked. Run the pack again and compare: Changes since the last review. |");
  L.push("| A documented strategy to respond to anticipated changes in cryptographic vulnerabilities | When an algorithm breaks. For the slow, scheduled change to post-quantum encryption, the migration plan. |");
  L.push("| Reviewed at least once every 12 months | Review record. |");
  L.push("");
  L.push("Nearby requirements:", "");
  L.push("- **4.2.1** (strong cryptography for cardholder data in transit): the TLS rows of systems marked as handling cardholder data, and the Certificates section.");
  L.push("- **4.2.1.1** (inventory of trusted keys and certificates): the Certificates section lists the certificates found in files and on the servers checked. It is not a full key inventory.");
  L.push("- **3.6 and 3.7** (key management procedures): not covered by this pack.");
  L.push("");

  L.push("## Inventory", "");
  if (!inScope.length) L.push("Nothing in scope was found.", "");
  for (const sys of [...new Set(inScope.map((r) => r.system))]) {
    const rs = inScope.filter((r) => r.system === sys);
    const c = rs[0].cardholderData;
    L.push(`### ${cell(sys)}`, "");
    L.push(`Cardholder data: ${c === "yes" ? "yes" : c === "no" ? "no" : "not stated in the scope file"}. ${rs.length} item${rs.length === 1 ? "" : "s"}: ${count(rs, "weak")} weak, ${count(rs, "legacy")} legacy, ${count(rs, "strong")} strong.`, "");
    L.push(...rowTable(rs), "");
  }

  L.push("## Certificates", "");
  if (!pack.certificates.length) L.push("No certificates were found in the files scanned or on the servers checked.", "");
  else {
    L.push("| Subject | Issuer | Expires | Key | Where | System |", "|---|---|---|---|---|---|");
    for (const c of [...pack.certificates].sort((a, b) => a.expires.localeCompare(b.expires))) L.push(`| ${cell(c.subject)} | ${cell(c.issuer)} | ${cell(c.expires)} | ${cell(c.key)} | ${cell(c.where)} | ${cell(c.system)} |`);
    L.push("");
  }

  if (pack.changes) {
    L.push("## Changes since the last review", "");
    L.push(`Compared with ${cell(p.baselineFile ?? "the earlier pack")}: ${pack.changes.added.length} new, ${pack.changes.removed.length} gone.`, "");
    for (const [label, rs] of [["New", pack.changes.added], ["Gone", pack.changes.removed]] as const) {
      if (!rs.length) continue;
      L.push(`**${label}**`, "");
      for (const r of rs.slice(0, 200)) L.push(`- ${cell(r.item)} (${cell(r.category)}, ${STRENGTH[r.strength].toLowerCase()}) in ${cell(r.system)}, ${cell(where(r))}`);
      if (rs.length > 200) L.push(`- and ${rs.length - 200} more, in crypto-inventory.json`);
      L.push("");
    }
  }

  L.push("## When an algorithm breaks", "");
  L.push("The plan for sudden change: a cipher, protocol or key size found broken or deprecated between reviews. Fill in the blanks and keep it with this pack.", "");
  L.push("1. **What starts it.** A deprecation or new guidance from NIST, the IETF or PCI SSC; a published practical attack; a vendor or CVE advisory for a library or device listed here; or a weak item found in a review.");
  L.push("2. **Who decides.** Owner: ____________________ (role: ______________). Backup: ____________________. They decide whether it applies, how urgent it is, and sign off the change.");
  L.push("3. **How fast.** A practical attack on something protecting cardholder data: turn it off within ______ days. A deprecation with no practical attack: within ______ days. Record the dates in the review record.");
  L.push("4. **How to turn it off.** The Where and Setting columns name the file, policy or server for each item. Make the change there, then block it from coming back with a rule in the scanner's policy file (.benthic.yml) checked in CI.");
  L.push("5. **Test and roll back.** Check the change with this pack's live check before and after. Keep the previous setting ready to restore if clients fail, and note any exception with a reason and an end date.");
  L.push("6. **Incident response.** If keys or traffic may already have been exposed, hand over to your incident response plan (PCI DSS 12.10): rotate keys, reissue certificates, and assess what was protected.");
  L.push("7. **Record it.** Run this pack again, compare it with this one, and add the result to the review record.");
  L.push("");

  L.push("## Review record", "");
  L.push("A decision for each weak or legacy item, and one for the strong items as a group.", "");
  const toDecide = new Map<string, EvidenceRow>();
  for (const r of inScope) if (r.strength !== "strong") toDecide.set(`${r.system}|${r.item}`, r);
  if (toDecide.size) {
    L.push("| System | Item | Strength | Decision (accept, fix or exception) | Reason, owner and date |", "|---|---|---|---|---|");
    for (const r of toDecide.values()) L.push(`| ${cell(r.system)} | ${cell(r.item)} | ${STRENGTH[r.strength]} |  |  |`);
    L.push("");
  }
  L.push(`All ${count(inScope, "strong")} items rated strong: accepted / not accepted (circle one). Notes: ______________________________`, "");
  L.push("Reviewed by: ____________________  Role: ____________________", "");
  L.push("Date of review: ____________  Next review due: ____________ (12 months at most)", "");
  L.push("Signature: ______________________________", "");

  L.push("## Appendix A: found outside the scope", "");
  if (!out.length) L.push(pack.title && p.scopeFile ? "Everything found fell inside the scope." : "No scope file was given, so everything scanned is in the inventory above.", "");
  else {
    L.push("These are in the scanned files but not in any system the scope file names: test data, training material, tools. Listed so nothing is hidden; move a path into a system in the scope file if it belongs there.", "");
    L.push(...rowTable(out), "");
  }

  L.push("## Appendix B: leaked secrets", "");
  if (!pack.secrets.length) L.push("None found.", "");
  else {
    L.push("Passwords, tokens and private keys written into files. They are not cipher suites or protocols, so they stay out of the inventory, but each one needs revoking and rotating (key management, and your secrets process).", "");
    L.push("| Kind | Where | System |", "|---|---|---|");
    for (const s of pack.secrets) L.push(`| ${cell(s.title)} | ${cell(`${s.file}:${s.line}`)} | ${cell(s.system)} |`);
    L.push("");
  }

  L.push("## Appendix C: other encryption settings to fix", "");
  if (!pack.otherSettings.length) L.push("None found.", "");
  else {
    L.push("| Setting | Where | System | Fix |", "|---|---|---|---|");
    for (const s of pack.otherSettings) L.push(`| ${cell(s.title)} | ${cell(`${s.file}:${s.line}`)} | ${cell(s.system)} | ${cell(s.fix)} |`);
    L.push("");
  }

  L.push("## Appendix D: how this pack was made", "");
  L.push(`- Scanner: Hard Keel Benthic ${p.version}`);
  L.push(`- Rules last checked: ${p.rulesUpdated}; rules digest (SHA-256): ${p.rulesDigest}`);
  L.push(`- Folder: ${cell(p.folder)}${p.commit ? `, at commit ${p.commit}${p.uncommittedChanges ? ", with changes not yet committed" : ", no uncommitted changes"}` : " (not a git checkout)"}`);
  if (p.scopeFile) L.push(`- Scope file: ${cell(p.scopeFile)} (SHA-256 ${p.scopeSha256})`);
  else L.push("- Scope file: none; everything scanned counts as in scope");
  if (p.cloudFile) L.push(`- Cloud result: ${cell(p.cloudFile)} (SHA-256 ${p.cloudSha256})`);
  if (p.baselineFile) L.push(`- Compared with: ${cell(p.baselineFile)} (SHA-256 ${p.baselineSha256})`);
  L.push(`- Live checks: ${p.liveHosts.length ? `${p.liveHosts.map(cell).join(", ")}; ${p.handshakes} read-only handshake${p.handshakes === 1 ? "" : "s"}` : "none"}`);
  L.push(`- Made: ${p.createdAt}`);
  L.push(`- To run it again: \`${p.command.replace(/`/g, "'")}\``);
  L.push("- manifest.sha256 holds the SHA-256 of this file, the CSV and the JSON, so later changes to any of them show.");
  L.push("");
  L.push("Live results depend on the servers at the time of the run; the same commit, rules and scope give the same file-based results.", "");
  return L.join("\n");
}

/** The manifest of output hashes, in the format sha256sum reads. */
export function manifest(files: { name: string; body: string }[]): string {
  return files.map((f) => `${sha256(f.body)}  ${f.name}`).join("\n") + "\n";
}
