// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Types for the encryption map: one picture of encryption across code, websites and machines.

import { DATES_SENTENCE } from "./deadlines.ts";
import type { AreaName, ErrorKind } from "./share.ts";
import type { Primitive, Risk, Severity, SignaturePart } from "./types.ts";

/**
 * What breaks first.
 * 1 broken now: fix now.
 * 2 recorded now, read later: internet-facing key exchange, captured today and decrypted once quantum computers arrive.
 * 3 long-lived signatures: certificate authorities and other keys that must stay trusted for years. Plan now.
 * 4 everything else that uses RSA or elliptic curves. Move by NIST's dates (deadlines.ts).
 */
export type Tier = 1 | 2 | 3 | 4;

export const TIER_TITLES: Record<Tier, string> = {
  1: "Broken now",
  2: "Recorded now, read later",
  3: "Long-lived signatures",
  4: "Everything else",
};

export const TIER_NOTES: Record<Tier, string> = {
  1: "Open or weak today, without any quantum computer. Fix these first.",
  2: "Internet-facing key exchange with no quantum-safe option. Traffic recorded today can be decrypted once quantum computers arrive.",
  3: `Signatures that must stay trusted for years. ${DATES_SENTENCE}`,
  4: `Uses RSA or elliptic-curve encryption. ${DATES_SENTENCE}`,
};

/**
 * How urgent one finding is, inside its tier, for people who want a plain rating.
 * High: broken now (unless minor), internet-facing key exchange, and signatures that must stay trusted for years.
 * Medium: other quantum-breakable encryption that faces the internet, lasts for years, or protects data that can be recorded or stored.
 * Low: the rest, mostly short-lived signatures inside your own systems.
 */
export type Rating = "high" | "medium" | "low";

export const RATING_TITLES: Record<Rating, string> = { high: "High", medium: "Medium", low: "Low" };

export interface MapFinding {
  area: AreaName;
  target: string; // where it was found. Stays on this machine; never shared.
  ruleId: string; // fixed identifier, safe to count
  title: string;
  algorithm: string;
  primitive: Primitive;
  risk: Risk;
  severity: Severity;
  fix: string;
  internetFacing: boolean;
  longLived?: boolean;
  keySize?: number;
  curve?: string;
  part?: SignaturePart; // code findings: what the line does with a signature
  /** A security finding, judged by the security grade and left out of quantum readiness. */
  audit?: true;
  /** On CISA's list of flaws used in real attacks. Listed first. */
  attacked?: true;
  /** From a check still in beta (beta.ts): shown in full, never counted in a grade. */
  beta?: true;
  /** What the fix may interrupt, and how to take it back. */
  interrupts?: string;
  undo?: string;
  paired?: boolean; // code findings: one half of a pair with a post-quantum method in the same file
  tier?: Tier;
  rating?: Rating;
}

/** Something already quantum-safe, so customers see progress, not only problems. */
export interface MapStrength {
  area: AreaName;
  target: string;
  algorithm: string; // one of share.ts PQC_NAMES
  title: string;
}

export interface MapError {
  area: AreaName;
  target: string;
  kind: ErrorKind;
  message: string; // local report only
}

/** How far an account gets: root at once, root with its own password, or only its own files. */
export type Rights = "root" | "asks" | "own";

export interface Clues {
  /** Private keys found in code, by the fingerprint of their public half. */
  keys?: { id: string; target: string; locked: boolean }[];
  /** Websites' certificates, by the same fingerprint. */
  sites?: { id: string; target: string }[];
  /** Cloud keys from the code that the account itself says it knows. */
  cloudKeys?: { target: string; owner: string; admin: boolean }[];
  /** Keys this machine's accounts let in over SSH. */
  doors?: { id: string; account: string; from: boolean; command: boolean }[];
  /** Packages with a flaw under attack that works over the network without signing in. */
  reachable?: { family: string; holes: { source: string; packages: string[]; cves: string[] }[] };
  /** Packages whose old files are still in use by running programs, and old files that no package claims any more. */
  oldCopies?: { sources: string[]; unclaimed: string[] };
  /** Whether SSH can be reached from other machines. */
  ssh?: Reach;
  rights?: Record<string, Rights>;
  /** What was there and couldn't be judged this time, by steady() in recheck.ts, and why. */
  unjudged?: Record<string, string>;
  /** Programs other machines can reach: the account they run as, and flaws under attack in them that need no sign-in. */
  services?: { port: number; program: string; account: string | null; reach: Reach; holes: string[]; source?: string; pid?: string; /** Whoever reaches it has the machine, unless a setting stops it. */ hands?: string }[];
  backups?: { at: string; who: "root" | "everyone" | string; /** The other machine it is mounted from. */ from?: string; path?: string }[];
  /** Printers and storage boxes: what opens without a sign-in, and what the router lets in. */
  boxes?: { ip: string; label: string; kind: string | null; open: { port: number; what: string; paths?: string[] }[]; fromInternet: { outside: number; inside: number }[] }[];
}
/** Who can reach a port, going by this machine's own firewall. */
export type Reach = "open" | "limited" | "closed" | "unseen";

export interface AreaResult {
  area: AreaName;
  findings: MapFinding[];
  strengths: MapStrength[];
  errors: MapError[];
  checked: string[]; // targets looked at
  skipped: { target: string; reason: string }[];
  /** Each security check: done, done in part, or not done, and why. */
  /** What the attack paths are joined from. Stays in memory: no report holds it. */
  clues?: Clues;
  coverage?: { check: string; state: "done" | "part" | "no"; why?: string; /** What it was compared with, and whose data that is. */ against?: string; /** What it couldn't have found this time, because the source that shows it didn't answer: rule ids, or "*" for all of them. */ blind?: string[] }[];
}

export function emptyResult(area: AreaName): AreaResult {
  return { area, findings: [], strengths: [], errors: [], checked: [], skipped: [] };
}
