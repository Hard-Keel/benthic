// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Compliance profiles: what a scan found that a named algorithm suite doesn't allow.
// CNSA 2.0 (NSA's suite for National Security Systems) allows AES-256, SHA-384 and SHA-512,
// ML-KEM-1024, ML-DSA-87, and LMS and XMSS from NIST SP 800-208 (single-tree only: HSS and XMSS^MT
// are not allowed). Everything quantum-breakable is already a finding, so it is counted, not repeated,
// and split by whether CNSA 1.0 still accepts it (RSA 3072 bits or more, P-384) until the cut-over.
// NSA's December 1, 2026 advisory (Immediate Actions to Push Toward Post-Quantum) asks for TLS 1.3 with
// post-quantum key exchange, so live TLS gets the same profile: TLS 1.3, ML-KEM-1024 key exchange
// (SecP384r1MLKEM1024 as the hybrid), AES-256, and a certificate key CNSA allows.
// A profile never changes the grade.

import type { InventoryItem } from "./inventory.ts";
import type { Finding } from "./types.ts";
import type { TlsCheck } from "./tls-check.ts";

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
  /** Of those, the ones at sizes CNSA 1.0 still accepts until the cut-over: RSA 3072+, P-384, DH 3072+. */
  interim: number;
}

/** True when a finding uses a size CNSA 1.0 accepts: RSA or finite-field DH of 3072 bits or more, or P-384. */
export function cnsa1Interim(f: Finding): boolean {
  const a = f.algorithm.toUpperCase();
  if (/RSA/.test(a)) return (f.keySize ?? 0) >= 3072;
  if (/^(ECDSA|ECDH|EC)\b/.test(a)) return /^(P-?384|SECP384R1)$/i.test(f.curve ?? "");
  if (/^(DH|FFDH|DIFFIE)/.test(a)) return (f.keySize ?? 0) >= 3072;
  return false;
}

function cnsa2Why(i: InventoryItem): string | null {
  const a = i.algorithm.toUpperCase();
  if (i.family === "AES") {
    if (i.keySize === 256) return null;
    return i.keySize ? "CNSA 2.0 uses AES-256 only." : "CNSA 2.0 uses AES-256 only; the key size isn't stated here.";
  }
  if (/^(SHA-?224|SHA-?256|SHA-?512\/2(24|56)|SHA3-(224|256))$/.test(a)) return "CNSA 2.0 hashes with SHA-384 or SHA-512.";
  if (i.family === "MD5" || i.family === "SHA-1") return "CNSA 2.0 hashes with SHA-384 or SHA-512.";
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
  const counted = findings.filter((f) => f.kind === "crypto" || (f.kind === "config" && f.risk !== "exposed"));
  const interim = counted.filter((f) => f.risk === "quantum-vulnerable" && cnsa1Interim(f)).length;
  return { profile: name, title: "CNSA 2.0", gaps, findings: counted.length, interim };
}

export function profileText(r: ProfileResult): string {
  const out = [`${r.title} (doesn't change the grade)`];
  if (!r.gaps.length && !r.findings) {
    out.push("  Nothing found that CNSA 2.0 rules out.");
    return out.join("\n");
  }
  if (r.findings) out.push(`  The ${r.findings} encryption finding${r.findings === 1 ? "" : "s"} above ${r.findings === 1 ? "is" : "are"} also outside CNSA 2.0.`);
  if (r.interim)
    out.push(
      `  ${r.interim === r.findings ? (r.findings === 1 ? "It uses" : "All of them use") : `${r.interim} of ${r.findings === 1 ? "it" : "them"} use${r.interim === 1 ? "s" : ""}`} RSA-3072 or larger, or P-384, which CNSA 1.0 still accepts until the move to CNSA 2.0.`,
    );
  const by = new Map<string, ProfileGap[]>();
  for (const g of r.gaps) by.set(`${g.algorithm}\u0000${g.why}`, [...(by.get(`${g.algorithm}\u0000${g.why}`) ?? []), g]);
  for (const gs of by.values()) {
    const g = gs[0];
    out.push(`  ${g.file}:${g.line}  ${g.algorithm}${gs.length > 1 ? ` (${gs.length} places)` : ""}`, `    ${g.why}`);
  }
  return out.join("\n");
}

export interface LiveGap {
  target: string;
  why: string;
}

export interface LiveProfileResult {
  profile: ProfileName;
  title: string;
  /** Hosts with nothing CNSA 2.0 rules out. */
  meets: string[];
  gaps: LiveGap[];
  /** What couldn't be tested here, like ML-KEM-1024 on a Node.js without OpenSSL 3.5. */
  untested: LiveGap[];
}

const CNSA_CERT = /^(RSA-(\d+)|EC P-(384|521)|ML-DSA-87)$/;

function certWhy(key: string | undefined): string | null {
  if (!key) return null;
  const m = key.match(CNSA_CERT);
  if (m && (!m[2] || Number(m[2]) >= 3072)) return null;
  return `The certificate key is ${key}. CNSA accepts RSA-3072 or larger, or P-384, until ML-DSA-87 certificates are available.`;
}

/** What CNSA 2.0 rules out in live TLS and SSH, host by host. */
export function checkLiveProfile(name: ProfileName, results: TlsCheck[]): LiveProfileResult {
  const r: LiveProfileResult = { profile: name, title: "CNSA 2.0", meets: [], gaps: [], untested: [] };
  for (const c of results) {
    if (!c.ok) continue;
    const label = c.kind === "ssh" ? `ssh://${c.target}` : c.target;
    const before = r.gaps.length;
    if (c.kind === "ssh") {
      const kex = c.ssh?.kex ?? [];
      if (!kex.includes("mlkem1024nistp384-sha384"))
        r.gaps.push({
          target: label,
          why: kex.some((k) => /mlkem|sntrup/.test(k))
            ? "SSH key exchange is post-quantum, but not ML-KEM-1024. CNSA 2.0 uses mlkem1024nistp384-sha384."
            : "SSH key exchange has no ML-KEM-1024 option (mlkem1024nistp384-sha384).",
        });
    } else {
      if (c.protocol !== "TLSv1.3") r.gaps.push({ target: label, why: `It uses ${(c.protocol ?? "an old TLS version").replace("TLSv", "TLS ")}. NSA's December 2026 advisory asks for TLS 1.3.` });
      else {
        const k = c.cnsa?.kex;
        if (k === false)
          r.gaps.push({
            target: label,
            why: c.hybrid
              ? `Key exchange is post-quantum (${c.keyExchange ?? "hybrid ML-KEM-768"}), but CNSA 2.0 uses ML-KEM-1024: offer SecP384r1MLKEM1024.`
              : "No ML-KEM-1024 key exchange. Offer SecP384r1MLKEM1024 (OpenSSL 3.5 or later).",
          });
        else if (k === undefined || k === null) r.untested.push({ target: label, why: "ML-KEM-1024 key exchange wasn't tested: this needs Node.js with OpenSSL 3.5 or later." });
        if (c.cnsa?.aes256 === false) r.gaps.push({ target: label, why: "It doesn't accept TLS_AES_256_GCM_SHA384. CNSA 2.0 encrypts with AES-256." });
      }
      const cw = certWhy(c.certificate?.key);
      if (cw) r.gaps.push({ target: label, why: cw });
    }
    if (r.gaps.length === before) r.meets.push(label);
  }
  return r;
}

export function liveProfileText(r: LiveProfileResult): string {
  const out = [`${r.title} (doesn't change any finding)`];
  for (const t of r.meets) out.push(`  ${t}  nothing CNSA 2.0 rules out${r.untested.some((u) => u.target === t) ? " in what was tested" : ""}`);
  const by = new Map<string, string[]>();
  for (const g of r.gaps) by.set(g.target, [...(by.get(g.target) ?? []), g.why]);
  for (const [t, whys] of by) {
    out.push(`  ${t}`);
    for (const w of whys) out.push(`    ${w}`);
  }
  for (const u of r.untested) out.push(`  ${u.target}  ${u.why}`);
  return out.join("\n");
}
