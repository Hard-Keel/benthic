// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Compliance profiles: what a scan found that a named algorithm suite doesn't allow.
// CNSA 2.0 (NSA's suite for National Security Systems) allows AES-256, SHA-384 and SHA-512,
// ML-KEM-1024, ML-DSA-87, and LMS and XMSS from NIST SP 800-208 (single-tree only: HSS and XMSS^MT
// are not allowed). Everything quantum-breakable is already a finding, so it is counted, not repeated.
// A profile never changes the grade.

import type { InventoryItem } from "./inventory.ts";
import type { Finding } from "./types.ts";

export const PROFILES = ["cnsa2"] as const;
export type ProfileName = (typeof PROFILES)[number];

export interface ProfileGap {
  algorithm: string;
  file: string;
  line: number;
  why: string;
}

export interface ProfileResult {
  profile: ProfileName;
  title: string;
  gaps: ProfileGap[];
  /** Findings (quantum-breakable or weak encryption) that the suite also rules out. */
  findings: number;
}

function cnsa2Why(i: InventoryItem): string | null {
  const a = i.algorithm.toUpperCase();
  if (i.family === "AES") {
    if (i.keySize === 256) return null;
    return i.keySize ? "CNSA 2.0 uses AES-256 only." : "CNSA 2.0 uses AES-256 only; the key size isn't stated here.";
  }
  if (/^(SHA-?224|SHA-?256|SHA-?512\/2(24|56)|SHA3-(224|256))$/.test(a)) return "CNSA 2.0 hashes with SHA-384 or SHA-512.";
  if (i.family === "HMAC" && /SHA-?(224|256|1)$|MD5$/.test(a)) return "CNSA 2.0 hashes with SHA-384 or SHA-512.";
  if (i.family === "ML-KEM" && /^ML-KEM-(512|768)$/.test(a)) return "CNSA 2.0 key establishment is ML-KEM-1024.";
  if (/MLKEM/.test(a)) return "CNSA 2.0 key establishment is ML-KEM-1024 on its own.";
  if (i.family === "ML-DSA" && /^ML-DSA-(44|65)$/.test(a)) return "CNSA 2.0 signatures are ML-DSA-87.";
  if (i.family === "SLH-DSA") return "SLH-DSA isn't in CNSA 2.0; use ML-DSA-87, or LMS or XMSS for firmware and software signing.";
  if (i.family === "XMSS^MT") return "CNSA 2.0 allows single-tree XMSS, not XMSS^MT.";
  if (/^(CHACHA20|XCHACHA20)/.test(a)) return "ChaCha20 isn't in CNSA 2.0; use AES-256-GCM.";
  if (/^(BLAKE2|BLAKE3)/.test(a)) return "BLAKE hashes aren't in CNSA 2.0; use SHA-384 or SHA-512.";
  return null;
}

/** What one scan has that the profile doesn't allow. */
export function checkProfile(name: ProfileName, findings: Finding[], inventory: InventoryItem[]): ProfileResult {
  const gaps: ProfileGap[] = [];
  for (const i of inventory) {
    if (i.risk === "check" && i.family === "ECDSA") continue; // account addresses are already listed to check
    const why = cnsa2Why(i);
    if (why) gaps.push({ algorithm: i.algorithm, file: i.file, line: i.line, why });
  }
  const counted = findings.filter((f) => f.kind === "crypto" || (f.kind === "config" && f.risk !== "exposed")).length;
  return { profile: name, title: "CNSA 2.0", gaps, findings: counted };
}

export function profileText(r: ProfileResult): string {
  const out = [`${r.title} (doesn't change the grade)`];
  if (!r.gaps.length && !r.findings) {
    out.push("  Nothing found that CNSA 2.0 rules out.");
    return out.join("\n");
  }
  if (r.findings) out.push(`  The ${r.findings} encryption finding${r.findings === 1 ? "" : "s"} above ${r.findings === 1 ? "is" : "are"} also outside CNSA 2.0.`);
  const by = new Map<string, ProfileGap[]>();
  for (const g of r.gaps) by.set(`${g.algorithm}\u0000${g.why}`, [...(by.get(`${g.algorithm}\u0000${g.why}`) ?? []), g]);
  for (const gs of by.values()) {
    const g = gs[0];
    out.push(`  ${g.file}:${g.line}  ${g.algorithm}${gs.length > 1 ? ` (${gs.length} places)` : ""}`, `    ${g.why}`);
  }
  return out.join("\n");
}
