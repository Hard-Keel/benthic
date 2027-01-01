// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Measures how well the scanner finds what it should, and only that, on the
// labeled corpus in bench/fixtures/corpus. See bench/README.md and docs/ACCURACY.md.
//
//   node bench/run.ts            print the table
//   node bench/run.ts --json     print the numbers as JSON
//   node bench/run.ts --check    fail if any number falls below bench/baseline.json

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { scanFiles } from "../src/scan.ts";
import { walkFolder } from "../src/walk.ts";
import type { Finding } from "../src/types.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const CORPUS = join(HERE, "fixtures", "corpus");
const SKIP = new Set(["labels.json"]);

export const FAMILIES = ["RSA", "ECC", "DH", "DSA", "KEX", "MD5", "SHA1", "DES", "RC4", "ECB", "TLS-VERSION", "TLS-CIPHER", "SECRET", "CONFIG"] as const;
export type Family = (typeof FAMILIES)[number];

const BY_ALGORITHM: Record<string, Family> = {
  RSA: "RSA", "RSA signature": "RSA", "RSA encryption": "RSA",
  ECDSA: "ECC", EC: "ECC", Ed25519: "ECC", Ed448: "ECC", ECDH: "ECC", X25519: "ECC", X448: "ECC",
  DH: "DH", DSA: "DSA", "TLS key exchange": "KEX", "SSH key exchange": "KEX", SIKE: "KEX", "SIKE hybrid": "KEX",
  MD5: "MD5", "SHA-1": "SHA1", DES: "DES", "3DES": "DES", RC4: "RC4", "ECB mode": "ECB",
  "TLS 1.0/1.1": "TLS-VERSION", "Weak TLS ciphers": "TLS-CIPHER",
};

/** The family a finding counts toward, or null when it has none. */
export function familyOf(f: Finding): Family | null {
  if (f.kind === "secret") return "SECRET";
  return BY_ALGORITHM[f.algorithm] ?? (f.kind === "config" ? "CONFIG" : null);
}

const LABEL = /(?:#|\/\/)\s*expect:\s*([A-Z0-9 ,-]+?)\s*$/;

/** Reads the labels, and returns each file with its labels taken out. */
export function loadCorpus(root = CORPUS) {
  const walked = walkFolder(root).files.filter((f) => !SKIP.has(f.path));
  const expected = new Map<string, Set<Family>>();
  const add = (key: string, fams: string[]) => {
    for (const fam of fams) {
      if (!(FAMILIES as readonly string[]).includes(fam)) throw new Error(`Unknown family "${fam}" at ${key}`);
      (expected.get(key) ?? expected.set(key, new Set()).get(key)!).add(fam as Family);
    }
  };
  const stripped = walked.map((f) => {
    const lines = f.content.split("\n").map((text, i) => {
      const m = text.match(LABEL);
      if (!m) return text;
      add(`${f.path}:${i + 1}`, m[1].split(",").map((s) => s.trim()).filter(Boolean));
      return text.slice(0, m.index).replace(/\s+$/, "");
    });
    return { path: f.path, content: lines.join("\n") };
  });
  const sidecar = JSON.parse(readFileSync(join(root, "labels.json"), "utf8")) as { expect: Record<string, string[]> };
  for (const [key, fams] of Object.entries(sidecar.expect)) add(key, fams);
  return { labeled: walked, stripped, expected };
}

export interface Row { family: Family | "all"; expected: number; found: number; truePositives: number; precision: number | null; recall: number | null }

export function measure(root = CORPUS) {
  const { labeled, stripped, expected } = loadCorpus(root);
  const run = (files: { path: string; content: string }[]) => {
    const got = new Map<string, Set<Family>>();
    for (const f of scanFiles(files).findings) {
      const fam = familyOf(f);
      if (!fam) continue;
      const key = `${f.file}:${f.line}`;
      (got.get(key) ?? got.set(key, new Set()).get(key)!).add(fam);
    }
    return got;
  };
  const got = run(stripped);
  // The labels sit in comments the scanner ignores. Prove it: scanning with them must give the same answer.
  const withLabels = run(labeled);
  const same = JSON.stringify([...got].map(([k, v]) => [k, [...v].sort()]).sort()) === JSON.stringify([...withLabels].map(([k, v]) => [k, [...v].sort()]).sort());

  const missed: string[] = [];
  const extra: string[] = [];
  const count = (fam: Family | "all") => {
    let exp = 0, found = 0, tp = 0;
    const match = (s: Family) => fam === "all" || s === fam;
    for (const [key, fams] of expected) for (const s of fams) if (match(s)) { exp++; if (got.get(key)?.has(s)) tp++; else if (fam === "all") missed.push(`${key} ${s}`); }
    for (const [key, fams] of got) for (const s of fams) if (match(s)) { found++; if (fam === "all" && !expected.get(key)?.has(s)) extra.push(`${key} ${s}`); }
    return { family: fam, expected: exp, found, truePositives: tp, precision: found ? tp / found : null, recall: exp ? tp / exp : null };
  };
  const rows: Row[] = FAMILIES.map(count).filter((r) => r.expected || r.found);
  const all = count("all");
  return { files: stripped.length, labels: all.expected, rows, all, missed, extra, labelsIgnored: same };
}

const pct = (n: number | null) => (n === null ? "  -  " : `${(n * 100).toFixed(1).padStart(5)}%`);

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const r = measure();
  const args = process.argv.slice(2);
  if (args.includes("--json")) {
    console.log(JSON.stringify({ files: r.files, labels: r.labels, all: r.all, rows: r.rows, missed: r.missed, extra: r.extra }, null, 2));
  } else {
    console.log(`${r.files} files, ${r.labels} labeled findings\n`);
    console.log("Family        Expected  Found  Correct  Precision  Recall");
    for (const x of [...r.rows, r.all]) console.log(`${String(x.family === "all" ? "All" : x.family).padEnd(13)} ${String(x.expected).padStart(8)} ${String(x.found).padStart(6)} ${String(x.truePositives).padStart(8)}  ${pct(x.precision).padStart(9)} ${pct(x.recall).padStart(7)}`);
    if (r.missed.length) console.log(`\nMissed:\n  ${r.missed.join("\n  ")}`);
    if (r.extra.length) console.log(`\nReported but not expected:\n  ${r.extra.join("\n  ")}`);
  }
  let code = 0;
  if (!r.labelsIgnored) {
    console.error("The labels changed what the scanner reported. Labels must sit in comments it ignores.");
    code = 1;
  }
  if (args.includes("--check")) {
    const base = JSON.parse(readFileSync(join(HERE, "baseline.json"), "utf8")) as { precision: number; recall: number };
    if ((r.all.precision ?? 0) < base.precision || (r.all.recall ?? 0) < base.recall) {
      console.error(`Accuracy fell below the baseline (precision ${pct(base.precision).trim()}, recall ${pct(base.recall).trim()}).`);
      code = 1;
    }
  }
  process.exitCode = code;
}
