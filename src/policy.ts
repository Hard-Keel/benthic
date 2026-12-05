// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Your own encryption policy, in YAML: what isn't allowed, the smallest key sizes, the exceptions you
// have agreed to and until when, and severities that fit your project. Read from .benthic.yml at
// the top of the scanned folder, or from --policy <file>.
//
//   name: Acme encryption policy
//   deny: [SHA-1, 3DES, RSA-1024]          # nothing here, anywhere: findings and the inventory
//   min-key-size:
//     RSA: 3072
//     AES: 256
//   allow:                                 # agreed exceptions, each with a reason
//     - path: legacy/**
//       algorithm: RSA
//       reason: The payments partner only takes RSA until its 2027 upgrade
//       expires: 2027-06-30
//   severity:                              # by algorithm or rule id
//     MD5: critical
//   fail: true                             # same as --fail-on policy
//
// A policy never changes the grade, which is the same for everyone. Severity changes show in the
// report, SARIF and JSON. To hide a finding altogether, use .benthic-ignore.

import type { InventoryItem } from "./inventory.ts";
import type { Finding, Severity } from "./types.ts";
import { parseYaml, YamlError } from "./yaml.ts";

export const POLICY_FILES = [".benthic.yml", ".benthic.yaml", ".quantum-scan.yml", ".quantum-scan.yaml"]; // the last two: names from before Benthic

export interface AllowEntry {
  path?: string;
  algorithm?: string;
  rule?: string;
  reason: string;
  expires?: string; // YYYY-MM-DD
}

export interface Policy {
  name: string;
  deny: string[];
  minKeySize: Record<string, number>;
  allow: AllowEntry[];
  severity: Record<string, Severity>;
  fail: boolean;
}

export interface PolicyViolation {
  file: string;
  line: number;
  algorithm: string;
  keySize?: number;
  why: string;
  /** Set when an exception in the policy covers it. */
  allowed?: { reason: string; expires?: string };
  /** Set when an exception covered it until a date that has passed. */
  expired?: string;
  /** Whether it is also a finding, or only in the inventory. */
  finding: boolean;
  ruleId?: string;
}

export interface PolicyResult {
  name: string;
  violations: PolicyViolation[];
  /** Exceptions that matched nothing, so they can be removed. */
  unusedAllows: AllowEntry[];
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const KEYS = new Set(["name", "deny", "min-key-size", "allow", "severity", "fail"]);

export class PolicyError extends Error {}

/** Read a policy file. Throws a PolicyError that says what to fix. */
export function parsePolicy(text: string): Policy {
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (e) {
    throw new PolicyError(e instanceof YamlError ? e.message : String(e));
  }
  if (doc === null) doc = {};
  if (typeof doc !== "object" || Array.isArray(doc)) throw new PolicyError("the file should be a map of settings (name, deny, min-key-size, allow, severity, fail)");
  const d = doc as Record<string, unknown>;
  for (const k of Object.keys(d)) if (!KEYS.has(k)) throw new PolicyError(`unknown setting "${k}". Use name, deny, min-key-size, allow, severity or fail.`);
  const list = (v: unknown, what: string): string[] => {
    if (v === undefined || v === null) return [];
    if (typeof v === "string") return [v];
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string" && typeof x !== "number")) throw new PolicyError(`${what} should be a list of algorithm names`);
    return v.map(String);
  };
  const minKeySize: Record<string, number> = {};
  if (d["min-key-size"] !== undefined && d["min-key-size"] !== null) {
    const m = d["min-key-size"];
    if (typeof m !== "object" || Array.isArray(m)) throw new PolicyError("min-key-size should be a map, like RSA: 3072");
    for (const [k, v] of Object.entries(m as Record<string, unknown>)) {
      if (typeof v !== "number" || !Number.isInteger(v) || v <= 0) throw new PolicyError(`min-key-size for ${k} should be a whole number of bits`);
      minKeySize[k] = v;
    }
  }
  const allow: AllowEntry[] = [];
  const a = d.allow;
  if (a !== undefined && a !== null) {
    if (!Array.isArray(a)) throw new PolicyError("allow should be a list of exceptions");
    a.forEach((e, i) => {
      if (!e || typeof e !== "object" || Array.isArray(e)) throw new PolicyError(`allow item ${i + 1} should have path, algorithm or rule, and a reason`);
      const x = e as Record<string, unknown>;
      for (const k of Object.keys(x)) if (!["path", "algorithm", "rule", "reason", "expires"].includes(k)) throw new PolicyError(`allow item ${i + 1}: unknown setting "${k}"`);
      if (typeof x.reason !== "string" || !x.reason.trim()) throw new PolicyError(`allow item ${i + 1} needs a reason`);
      if (x.path === undefined && x.algorithm === undefined && x.rule === undefined) throw new PolicyError(`allow item ${i + 1} needs a path, an algorithm or a rule`);
      if (x.expires !== undefined && !(typeof x.expires === "string" && /^\d{4}-\d{2}-\d{2}$/.test(x.expires) && !Number.isNaN(Date.parse(x.expires)))) throw new PolicyError(`allow item ${i + 1}: expires should be a date, like 2027-06-30`);
      allow.push({ ...(x.path !== undefined ? { path: String(x.path) } : {}), ...(x.algorithm !== undefined ? { algorithm: String(x.algorithm) } : {}), ...(x.rule !== undefined ? { rule: String(x.rule) } : {}), reason: x.reason.trim(), ...(x.expires ? { expires: x.expires as string } : {}) });
    });
  }
  const severity: Record<string, Severity> = {};
  if (d.severity !== undefined && d.severity !== null) {
    if (typeof d.severity !== "object" || Array.isArray(d.severity)) throw new PolicyError("severity should be a map, like MD5: critical");
    for (const [k, v] of Object.entries(d.severity as Record<string, unknown>)) {
      if (!SEVERITIES.includes(v as Severity)) throw new PolicyError(`severity for ${k} should be critical, high, medium or low`);
      severity[k] = v as Severity;
    }
  }
  if (d.fail !== undefined && typeof d.fail !== "boolean") throw new PolicyError("fail should be true or false");
  if (d.name !== undefined && typeof d.name !== "string") throw new PolicyError("name should be text");
  return { name: (d.name as string | undefined) ?? "Your policy", deny: list(d.deny, "deny"), minKeySize, allow, severity, fail: d.fail === true };
}

/** One spelling per algorithm: SHA1 and SHA-1, DESede and 3DES, EC and ECDSA. */
function norm(name: string): string {
  let n = name.toUpperCase().replace(/[\s_]+/g, "-");
  n = n.replace(/^SHA(\d)/, "SHA-$1").replace(/^(DESEDE|TRIPLEDES|TRIPLE-DES|TDEA)/, "3DES").replace(/^ARCFOUR/, "RC4");
  if (n === "EC") n = "ECDSA";
  return n;
}

/** Whether a policy name covers an algorithm: RSA covers RSA, RSA signature and RSA encryption; AES covers AES-128-GCM. */
export function covers(entry: string, algorithm: string, keySize?: number): boolean {
  const e = norm(entry);
  const a = norm(algorithm);
  if (a === e || a.startsWith(`${e}-`) || a.startsWith(`${e}/`)) return true;
  // RSA-1024 covers an RSA finding with a 1024-bit key; AES-128 an AES item with a 128-bit key.
  const sized = e.match(/^(.+)-(\d{3,5})$/);
  return !!sized && keySize === Number(sized[2]) && (a === sized[1] || a.startsWith(`${sized[1]}-`));
}

function glob(pattern: string): RegExp {
  let p = pattern.split("\\").join("/").replace(/^\.\//, "");
  if (p.endsWith("/")) p += "**";
  let re = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "*" && p[i + 1] === "*") {
      re += p[i + 2] === "/" ? "(?:.*/)?" : ".*";
      i += p[i + 2] === "/" ? 2 : 1;
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

function allowMatches(e: AllowEntry, v: { file: string; algorithm: string; keySize?: number; ruleId?: string }): boolean {
  if (e.path !== undefined && !glob(e.path).test(v.file) && !v.file.startsWith(`${e.path.replace(/\/$/, "")}/`) && v.file !== e.path) return false;
  if (e.algorithm !== undefined && !covers(e.algorithm, v.algorithm, v.keySize)) return false;
  if (e.rule !== undefined && e.rule !== v.ruleId) return false;
  return true;
}

/** Change severities the policy sets, by rule id first, then by algorithm. Call after the grade is worked out. */
export function applySeverity(policy: Policy, findings: Finding[]): void {
  const entries = Object.entries(policy.severity);
  if (!entries.length) return;
  for (const f of findings) {
    const byRule = policy.severity[f.ruleId];
    const byAlg = entries.find(([k]) => covers(k, f.algorithm, f.keySize))?.[1];
    const s = byRule ?? byAlg;
    if (s) f.severity = s;
  }
}

/** What the scan found that the policy doesn't allow. */
export function checkPolicy(policy: Policy, findings: Finding[], inventory: InventoryItem[], today = new Date().toISOString().slice(0, 10)): PolicyResult {
  const out: PolicyViolation[] = [];
  const used = new Set<AllowEntry>();
  const consider = (v: Omit<PolicyViolation, "allowed" | "expired">) => {
    const hit = policy.allow.filter((e) => allowMatches(e, v));
    for (const h of hit) used.add(h);
    const live = hit.find((e) => !e.expires || e.expires >= today);
    const expired = hit.find((e) => e.expires && e.expires < today);
    out.push({ ...v, ...(live ? { allowed: { reason: live.reason, ...(live.expires ? { expires: live.expires } : {}) } } : expired ? { expired: expired.expires } : {}) });
  };
  const items: { file: string; line: number; algorithm: string; family?: string; keySize?: number; finding: boolean; ruleId?: string }[] = [
    ...findings.filter((f) => f.kind === "crypto" || (f.kind === "config" && f.risk !== "exposed")).map((f) => ({ file: f.file, line: f.line, algorithm: f.algorithm, ...(f.keySize !== undefined ? { keySize: f.keySize } : {}), finding: true, ruleId: f.ruleId })),
    ...inventory.map((i) => ({ file: i.file, line: i.line, algorithm: i.algorithm, family: i.family, ...(i.keySize !== undefined ? { keySize: i.keySize } : {}), finding: false })),
  ];
  for (const { family, ...it } of items) {
    const is = (name: string, size?: number) => covers(name, it.algorithm, size) || (family !== undefined && covers(name, family, size));
    const denied = policy.deny.find((d) => is(d, it.keySize));
    if (denied) {
      consider({ ...it, why: `${denied} isn't allowed by ${policy.name}.` });
      continue;
    }
    for (const [alg, min] of Object.entries(policy.minKeySize)) {
      if (it.keySize !== undefined && it.keySize < min && is(alg)) {
        consider({ ...it, why: `${policy.name} needs ${alg} keys of at least ${min} bits; this one is ${it.keySize}.` });
        break;
      }
    }
  }
  return { name: policy.name, violations: out, unusedAllows: policy.allow.filter((e) => !used.has(e)) };
}

/** RSA-1024, or AES-128-GCM as it is (its size is in the name already). */
export function violationLabel(v: { algorithm: string; keySize?: number }): string {
  return v.keySize && !v.algorithm.includes(String(v.keySize)) ? `${v.algorithm}-${v.keySize}` : v.algorithm;
}

/** Violations that count: not covered by an exception that is still in date. */
export function policyFailures(r: PolicyResult): PolicyViolation[] {
  return r.violations.filter((v) => !v.allowed);
}

export function policyText(r: PolicyResult): string {
  const failing = policyFailures(r);
  const allowed = r.violations.filter((v) => v.allowed);
  const out = [`${r.name} (doesn't change the grade)`];
  if (!r.violations.length) out.push("  Nothing found that the policy rules out.");
  for (const v of failing) out.push(`  ${v.file}${v.line > 0 ? `:${v.line}` : ""}  ${violationLabel(v)}`, `    ${v.why}${v.expired ? ` The exception for it ended on ${v.expired}.` : ""}`);
  if (allowed.length) {
    out.push(`  Allowed by an exception: ${allowed.length}`);
    for (const v of allowed.slice(0, 10)) out.push(`    ${v.file}${v.line > 0 ? `:${v.line}` : ""}  ${v.algorithm}: ${v.allowed!.reason}${v.allowed!.expires ? ` (until ${v.allowed!.expires})` : ""}`);
    if (allowed.length > 10) out.push(`    and ${allowed.length - 10} more`);
  }
  if (r.unusedAllows.length) out.push(`  ${r.unusedAllows.length} exception${r.unusedAllows.length === 1 ? "" : "s"} matched nothing and can be removed.`);
  return out.join("\n");
}
