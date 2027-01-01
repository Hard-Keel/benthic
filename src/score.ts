// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel quantum readiness score, method version 2.
// Turns a full-repository scan into a 0-100 score and a grade from A+ to F.
// The method is public: docs/readiness-score.md and hardkeel.com/learn/quantum-readiness-score/.
// Change a weight, cap or threshold only by bumping METHOD_VERSION and the docs together.

import type { PqcSignal } from "./pqc.ts";
import type { Finding, Severity, SignaturePart } from "./types.ts";
import { lastYear } from "./deadlines.ts";
import { shortLabel } from "./report.ts";
import { ANACRON_FINDING } from "./anacron.ts";
import { PLANTED_FINDING } from "./wpplugins.ts";

export const METHOD_VERSION = "2";

export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";
const GRADES: Grade[] = ["A+", "A", "B", "C", "D", "F"];

export type Category = "secret" | "weak" | "exposed" | "quantum-key-exchange" | "quantum-signature";

/** Points taken off for one kind of problem (one algorithm or setting), before the use multiplier. */
const BASE: Record<Category, (s: Severity) => number> = {
  secret: () => 25,
  weak: (s) => (s === "critical" || s === "high" ? 10 : 6),
  exposed: (s) => ({ critical: 12, high: 8, medium: 5, low: 2 })[s],
  "quantum-key-exchange": () => 5,
  "quantum-signature": () => 2,
};

/** Most a category can take off in total, so one area can't hide every other. */
const CAP: Record<Category, number> = {
  secret: 50,
  weak: 30,
  exposed: 30,
  "quantum-key-exchange": 20,
  "quantum-signature": 8,
};

/** What holds a grade down, worst first. Each has one best grade while any of it is left. */
export type Hold = "break-in" | "secret" | "takeover" | "weak" | "exposed" | "recorded" | "authority" | "key-exchange" | "later-authority" | "signing";
const HOLDS: Record<Hold, Grade> = {
  "break-in": "F", // a stranger's program is in the files, or a page runs what strangers send it
  secret: "D",
  takeover: "D", // a hole that hands over the machine or its keys
  weak: "C",
  exposed: "C",
  recorded: "C", // key exchange on a curve under 384 bits with no post-quantum half: recorded today, opened later
  authority: "C", // a certificate authority on such a curve: what it signs is trusted for years
  "key-exchange": "B", // RSA, Diffie-Hellman and the larger curves: only a quantum computer reaches these
  "later-authority": "B", // the same methods in an authority, trusted past the year NIST plans to end them
  signing: "B", // signing on a curve under 384 bits
};
const HOLD_ORDER = Object.keys(HOLDS) as Hold[];

/** A line that only checks signatures, and one that makes them or the keys for them. */
const CHECKS = /verif(?:y|ies|ier|ying)|createPublicKey|(?:From|Load|Parse|Import)\w*Public|PublicKey\b/i;
const SIGNS = /\bsign(?:ing|er|s)?\b|sign(?:ing)?_?(?:key|message|typed|transaction)|private|secret|pkcs8|generate|keygen/i;
/** A name in a comparison or a table of names, which chooses nothing by itself. */
const NAMES = /[=!]==?\s*["'`][\w-]+["'`]|["'`][\w-]+["'`]\s*[=!]==?|\bcase\s+["'`]|\[\w+\[["'`][\w-]+["'`]\]\s*=|["'`][\w-]+["'`]\s*:\s*-?\d+\s*,?$/;

/** What one line does with a signature method. A file about checking or signing, by its name, says it for a line that doesn't. */
export function partOf(f: Finding): SignaturePart {
  if (f.part) return f.part;
  if (/-public-key$/.test(f.ruleId) || f.material?.type === "public-key") return "checks";
  const code = f.snippet.replace(/\bverif\w*/gi, "");
  const place = f.file.split("/").pop() ?? "";
  if (SIGNS.test(code)) return "signs";
  if (CHECKS.test(f.snippet) || /verif/i.test(place)) return "checks";
  if (/^sign/i.test(place)) return "signs";
  return NAMES.test(f.snippet) ? "names" : "unclear";
}

const SMALL = /25519|(?:P|nistp|prime|secp|curve)[-_]?(?:192|224|256)|secp256k1|bn256/i;
const LARGE = /384|521|448|ffdhe|group1[4-8]|group-exchange|modp|\bRSA\b/i;
/** Key exchange on a curve under 384 bits. A finding that doesn't say its curve counts as one: X25519 and P-256 are the defaults. */
function smallKeyExchange(f: Finding): boolean {
  if (/^(?:TLS|SSH) key exchange$/.test(f.algorithm)) {
    const said = `${f.title} ${f.snippet}`;
    return SMALL.test(said) || !LARGE.test(said);
  }
  return lastYear(f) === 2027;
}

/** Findings about a certificate authority the owner runs. */
const AUTHORITY = /^(?:cloud|host)-ca-/;
/** An authority on the public web that browsers stop trusting is its own finding, with its own risk (map-web.ts). */
const PUBLIC_AUTHORITY = "web-cert-p256-authority";
const BREAK_IN = new Set(["agent-planted-file", "web-shell", "iis-intruder-task"]);

/**
 * What a finding holds the grade to, or null. The grades follow what an attacker can do with it and when, on what was
 * publicly known on December 31, 2026. docs/readiness-score.md gives the sources and what nobody knows yet.
 */
function holdOf(f: Finding, pairedKex: Set<string>, pairedSig: Set<string>): Hold | null {
  const c = categoryOf(f);
  // An old certificate in a file costs its points, but it breaks nothing and opens nothing by itself. One a live server still sends is another matter.
  if (f.ruleId === "pem-certificate-expired") return null;
  if (c === "secret" || c === "weak") return c;
  if (c === "exposed") {
    if (BREAK_IN.has(f.ruleId) || (f.algorithm === PLANTED_FINDING && f.severity === "critical")) return "break-in";
    return f.severity === "critical" || f.algorithm === ANACRON_FINDING ? "takeover" : "exposed";
  }
  if (c === "quantum-key-exchange") return smallKeyExchange(f) && !f.paired && !pairedKex.has(f.file) ? "recorded" : "key-exchange";
  if (AUTHORITY.test(f.ruleId)) return lastYear(f) === 2027 ? "authority" : "later-authority";
  if (lastYear(f) !== 2027 || f.ruleId === PUBLIC_AUTHORITY || f.paired || pairedSig.has(f.file)) return null;
  if (f.ruleId === "ssh-host-key") return f.severity !== "low" && /ed25519|ecdsa/i.test(f.title) ? "signing" : null;
  return partOf(f) === "checks" ? null : "signing";
}

const THRESHOLDS: [number, Grade][] = [
  [90, "A"],
  [75, "B"],
  [60, "C"],
  [40, "D"],
  [0, "F"],
];

export interface Deduction {
  category: Category;
  algorithm: string;
  uses: number;
  points: number; // after the use multiplier and any credit, before the category cap
  /** What people call it, from its most serious use: "RSA-1024 key", "MD5 hash". */
  label: string;
}

export interface ReadinessScore {
  method: string; // "2"
  score: number; // 0-100
  grade: Grade;
  counts: Record<Category, number>;
  /** What holds the grade down, worst first, with the best grade while it's left and in how many places it is. */
  holds: { by: Hold; grade: Grade; places: number }[];
  pqc: { keyExchange: boolean; signatures: boolean; algorithms: string[] };
  /** When the most urgent remaining work is due: now, or the last year NIST allows it (deadlines.ts). */
  due: "now" | "2027" | "2032" | null;
  deductions: Deduction[];
}

export function categoryOf(f: Finding): Category {
  if (f.risk === "secret") return "secret";
  if (f.risk === "weak-now") return "weak";
  if (f.risk === "exposed") return "exposed";
  return f.primitive === "signature" ? "quantum-signature" : "quantum-key-exchange";
}

/** 1 use counts once; more uses count more, up to double (16 or more uses). */
export function useMultiplier(uses: number): number {
  return Math.min(2, 1 + 0.25 * Math.log2(Math.max(1, uses)));
}

function worse(a: Grade, b: Grade): Grade {
  return GRADES[Math.max(GRADES.indexOf(a), GRADES.indexOf(b))];
}

export function readinessScore(findings: Finding[], pqc: PqcSignal[] = []): ReadinessScore {
  const pqcKex = pqc.some((p) => p.use === "key-establishment");
  const pqcSig = pqc.some((p) => p.use === "signature");

  // One deduction per category and algorithm (or setting), however many files use it.
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const k = `${categoryOf(f)}|${f.algorithm}`;
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }

  const deductions: Deduction[] = [];
  for (const g of groups.values()) {
    const category = categoryOf(g[0]);
    // A group is as serious as its most serious use.
    const worst = [...g].sort((a, b) => sevRank(a.severity) - sevRank(b.severity))[0];
    const sev = worst.severity;
    let points = BASE[category](sev) * useMultiplier(g.length);
    // Credit for migration under way: half off where post-quantum methods are already in use.
    if ((category === "quantum-key-exchange" && pqcKex) || (category === "quantum-signature" && pqcSig)) points /= 2;
    deductions.push({ category, algorithm: g[0].algorithm, uses: g.length, points: round1(points), label: shortLabel(worst) });
  }

  const counts = { secret: 0, weak: 0, exposed: 0, "quantum-key-exchange": 0, "quantum-signature": 0 } as Record<Category, number>;
  const byCategory = { ...counts };
  for (const d of deductions) {
    counts[d.category] += d.uses;
    byCategory[d.category] += d.points;
  }
  let total = 0;
  for (const c of Object.keys(CAP) as Category[]) total += Math.min(CAP[c], byCategory[c]);
  const score = Math.max(0, Math.round(100 - total));

  let grade: Grade = THRESHOLDS.find(([min]) => score >= min)![1];
  const filesWith = (use: PqcSignal["use"]) => new Set(pqc.filter((p) => p.use === use).map((p) => p.file));
  const pairedKex = filesWith("key-establishment"), pairedSig = filesWith("signature");
  // Code that checks signatures and never makes one also names the methods it accepts. Those names are part of the checking.
  const sigs = findings.filter((f) => categoryOf(f) === "quantum-signature" && !f.ruleId.includes("cert")).map(partOf);
  const onlyChecks = sigs.includes("checks") && !sigs.includes("signs") && !sigs.includes("unclear");
  const places = new Map<Hold, number>();
  for (const f of findings) {
    const h = holdOf(f, pairedKex, pairedSig);
    if (h && !(h === "signing" && onlyChecks && partOf(f) === "names")) places.set(h, (places.get(h) ?? 0) + 1);
  }
  const holds = HOLD_ORDER.filter((h) => places.has(h)).map((by) => ({ by, grade: HOLDS[by], places: places.get(by)! }));
  for (const h of holds) grade = worse(grade, h.grade);
  // A+ is for repositories with nothing left to fix that already use post-quantum methods.
  if (grade === "A" && !findings.length && (pqcKex || pqcSig)) grade = "A+";

  const due = counts.secret || counts.weak || counts.exposed ? "now" : !findings.length ? null : findings.some((f) => lastYear(f) === 2027) ? "2027" : "2032";

  return {
    method: METHOD_VERSION,
    score,
    grade,
    counts,
    holds,
    pqc: { keyExchange: pqcKex, signatures: pqcSig, algorithms: [...new Set(pqc.map((p) => p.algorithm))] },
    due,
    deductions: deductions.sort((a, b) => b.points - a.points),
  };
}

function sevRank(s: Severity): number {
  return { critical: 0, high: 1, medium: 2, low: 3 }[s];
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

/**
 * What pulled the grade down, by name, worst first: "Pulled down most by MD5 hash in 16 places and RSA-1024 key in 1 place."
 * Names the findings themselves, never the points behind them. "" when the grade is A or better.
 */
export function pulledDown(s: ReadinessScore, max = 2): string {
  if (s.grade === "A" || s.grade === "A+") return "";
  const seen = new Set<string>();
  const top: Deduction[] = [];
  for (const d of s.deductions) {
    if (seen.has(d.label)) continue;
    seen.add(d.label);
    top.push(d);
  }
  if (!top.length) return "";
  const name = (d: Deduction) => `${d.category === "secret" ? `a leaked ${d.label}` : d.label} in ${d.uses === 1 ? "1 place" : `${d.uses} places`}`;
  const names = top.slice(0, max).map(name);
  const rest = top.length - names.length;
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
  return `Pulled down most by ${list}${rest ? `, plus ${rest} smaller ${rest === 1 ? "problem" : "problems"}` : ""}.`;
}

/** One plain sentence about the grade, for reports and the command line, naming what pulled it down. */
export function gradeSentence(s: ReadinessScore): string {
  const lead = `Quantum readiness: ${s.grade} (${s.score}/100, Hard Keel method v${s.method}).`;
  if (s.grade === "A+") return `${lead} Nothing to fix, and post-quantum encryption is already in use.`;
  if (s.due === null) return `${lead} Nothing to fix.`;
  const why = pulledDown(s);
  const head = why ? `${lead} ${why}` : lead;
  if (!s.holds.length) return `${head} ${s.due === "2027" ? "What's left on the curves NIST ends after 2027 only checks signatures, or stands beside a post-quantum method, so it doesn't hold the grade down." : `Only signatures are left to move to post-quantum methods, by the end of ${s.due}.`}`;
  const top = s.holds.filter((h) => h.grade === s.holds[0].grade).map((h) => h.by);
  return `${head} ${holdSentence(top)}`;
}

/** Why the grade can't be better yet, for the reasons that share the strictest grade. */
export function holdSentence(top: Hold[]): string {
  const has = (h: Hold) => top.includes(h);
  if (has("break-in")) return "A program a stranger planted, or a page that runs what strangers send it, holds the grade at F until it is gone.";
  if (has("secret")) return "A leaked key or password holds the grade at D or lower until it is revoked and removed.";
  if (has("takeover")) return "A hole that hands a stranger the machine or its keys holds the grade at D or lower until it is closed.";
  if (has("weak") || has("exposed")) return "Weak encryption or exposed settings hold the grade at C or lower until they are fixed.";
  if (has("recorded")) return "Key exchange on X25519, P-256 or another curve under 384 bits, with no post-quantum half, holds the grade at C: what is recorded today can be opened later. Add ML-KEM, as X25519MLKEM768 does.";
  if (has("authority")) return "A certificate authority on a curve under 384 bits holds the grade at C, because what it signs is trusted for years.";
  if (has("signing") && top.length > 1) return "Key exchange, RSA keys or an authority that quantum computers will break, and signing on curves NIST ends after 2027, hold the grade at B until both move.";
  if (has("signing")) return "Signing with P-256, Ed25519 or another curve under 384 bits holds the grade at B until it moves to ML-DSA, or to P-384 as a stopgap. NIST ends those curves for new signatures after 2027.";
  if (has("key-exchange")) return "Key exchange or RSA keys that quantum computers will break hold the grade at B until they move to post-quantum methods.";
  return "A certificate authority on RSA or a larger curve holds the grade at B, because it stays trusted past 2032, when NIST plans to end those methods.";
}
