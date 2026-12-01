// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Precision on real code: scans public repositories at pinned commits and compares every finding
// with the hand labels in bench/real/labels.json. Needs git and network access.
//
//   node bench/real.ts                  clone into a temporary folder, scan, print the table
//   node bench/real.ts --dir <folder>   reuse clones in <folder> (one subfolder per repository)
//   node bench/real.ts --json           print the numbers as JSON
//
// It measures precision only: whether what is reported is right. It cannot measure what is
// missed, because nobody has listed every use of encryption in these repositories.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { scanFiles } from "../src/scan.ts";
import { walkFolder } from "../src/walk.ts";
import { FAMILIES, familyOf, type Family } from "./run.ts";

const HERE = dirname(fileURLToPath(import.meta.url));

interface Repo { name: string; url: string; commit: string }
type Verdict = "tp" | "fp" | "debatable";
interface Label { repo: string; file: string; line: number; family: Family; label: Verdict; reason?: string }

const data = JSON.parse(readFileSync(join(HERE, "real", "labels.json"), "utf8")) as { repos: Repo[]; labels: Label[] };

function checkout(repo: Repo, root: string): string {
  const dir = join(root, repo.name);
  const git = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { stdio: ["ignore", "ignore", "inherit"] });
  if (existsSync(join(dir, ".git"))) {
    const head = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    if (head === repo.commit) return dir;
  } else {
    mkdirSync(dir, { recursive: true });
    git("init", "-q");
    git("remote", "add", "origin", repo.url);
  }
  git("fetch", "-q", "--depth", "1", "origin", repo.commit);
  git("checkout", "-q", "--detach", "FETCH_HEAD");
  return dir;
}

export function compare(name: string, findings: { file: string; line: number; family: Family }[]) {
  const labels = new Map(data.labels.filter((l) => l.repo === name).map((l) => [`${l.file}:${l.line}:${l.family}`, l]));
  const reported = new Set<string>();
  const unlabeled: string[] = [];
  const counts = new Map<Family, Record<Verdict, number>>();
  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.family}`;
    if (reported.has(key)) continue;
    reported.add(key);
    const l = labels.get(key);
    if (!l) {
      unlabeled.push(`${name} ${key}`);
      continue;
    }
    const c = counts.get(f.family) ?? counts.set(f.family, { tp: 0, fp: 0, debatable: 0 }).get(f.family)!;
    c[l.label]++;
  }
  // Labeled true findings the scanner no longer reports.
  const lost = [...labels.values()].filter((l) => l.label === "tp" && !reported.has(`${l.file}:${l.line}:${l.family}`)).map((l) => `${name} ${l.file}:${l.line} ${l.family}`);
  return { counts, unlabeled, lost };
}

const pct = (a: number, b: number) => (b ? `${((a / b) * 100).toFixed(1)}%` : "-");

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const at = args.indexOf("--dir");
  const root = at >= 0 ? args[at + 1] : mkdtempSync(join(tmpdir(), "qs-real-"));
  const total = new Map<Family, Record<Verdict, number>>();
  const perRepo: { repo: string; commit: string; tp: number; fp: number; debatable: number }[] = [];
  const unlabeled: string[] = [];
  const lost: string[] = [];
  for (const repo of data.repos) {
    const dir = checkout(repo, root);
    const findings = scanFiles(walkFolder(dir).files).findings.flatMap((f) => {
      const family = familyOf(f);
      return family ? [{ file: f.file, line: f.line, family }] : [];
    });
    const r = compare(repo.name, findings);
    unlabeled.push(...r.unlabeled);
    lost.push(...r.lost);
    const row = { repo: repo.name, commit: repo.commit.slice(0, 12), tp: 0, fp: 0, debatable: 0 };
    for (const [fam, c] of r.counts) {
      const t = total.get(fam) ?? total.set(fam, { tp: 0, fp: 0, debatable: 0 }).get(fam)!;
      for (const k of ["tp", "fp", "debatable"] as Verdict[]) {
        t[k] += c[k];
        row[k] += c[k];
      }
    }
    perRepo.push(row);
  }
  const sum = { tp: 0, fp: 0, debatable: 0 };
  for (const c of total.values()) for (const k of ["tp", "fp", "debatable"] as Verdict[]) sum[k] += c[k];
  const n = sum.tp + sum.fp + sum.debatable;
  if (args.includes("--json")) {
    console.log(JSON.stringify({ repos: perRepo, families: Object.fromEntries(total), all: { ...sum, strictPrecision: n ? sum.tp / n : null, lenientPrecision: n ? (sum.tp + sum.debatable) / n : null }, unlabeled, lost }, null, 2));
  } else {
    console.log("Repository            Commit        Findings  Right  Wrong  Debatable");
    for (const r of perRepo) console.log(`${r.repo.padEnd(21)} ${r.commit}  ${String(r.tp + r.fp + r.debatable).padStart(8)} ${String(r.tp).padStart(6)} ${String(r.fp).padStart(6)} ${String(r.debatable).padStart(10)}`);
    console.log("\nFamily        Findings  Right  Wrong  Debatable  Precision");
    for (const fam of FAMILIES) {
      const c = total.get(fam);
      if (!c) continue;
      const k = c.tp + c.fp + c.debatable;
      console.log(`${fam.padEnd(13)} ${String(k).padStart(8)} ${String(c.tp).padStart(6)} ${String(c.fp).padStart(6)} ${String(c.debatable).padStart(10)}  ${pct(c.tp, k).padStart(9)}`);
    }
    console.log(`${"All".padEnd(13)} ${String(n).padStart(8)} ${String(sum.tp).padStart(6)} ${String(sum.fp).padStart(6)} ${String(sum.debatable).padStart(10)}  ${pct(sum.tp, n).padStart(9)}`);
    console.log(`\nPrecision ${pct(sum.tp, n)} counting debatable findings as wrong, ${pct(sum.tp + sum.debatable, n)} counting them as right.`);
    if (unlabeled.length) console.log(`\nNot labeled yet (label these before trusting the numbers):\n  ${unlabeled.join("\n  ")}`);
    if (lost.length) console.log(`\nLabeled right but no longer reported:\n  ${lost.join("\n  ")}`);
  }
  if (unlabeled.length) process.exitCode = 1;
}
