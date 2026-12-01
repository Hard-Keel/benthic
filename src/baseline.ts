// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Compare a scan with an earlier one, so a team can stop new quantum-vulnerable or weak encryption
// from creeping in while they work through what is already there. The earlier run is a CBOM this
// tool wrote (--cbom), usually committed to the repository, or its --format json output.

import type { InventoryItem } from "./inventory.ts";
import type { Finding } from "./types.ts";

export interface BaselineCount {
  name: string;
  count: number;
  risk: string;
}

/** Risks that count: what is weak now, breakable by quantum computers, or worth a look. */
const COUNTED = new Set(["quantum-vulnerable", "weak-now", "check", "exposed", "secret"]);

/** Counts per algorithm from an earlier CBOM (--cbom) or --format json run. Throws a plain-English error otherwise. */
export function readBaseline(text: string): Map<string, BaselineCount> {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("The baseline isn't JSON. Use a CBOM from --cbom, or --format json output.");
  }
  const out = new Map<string, BaselineCount>();
  const d = doc as { bomFormat?: string; components?: unknown[]; findings?: Finding[] };
  if (d.bomFormat === "CycloneDX" && Array.isArray(d.components)) {
    for (const c of d.components as { name?: string; cryptoProperties?: { assetType?: string }; properties?: { name: string; value: string }[] }[]) {
      if (c.cryptoProperties?.assetType !== "algorithm" && c.cryptoProperties?.assetType !== "protocol") continue;
      const prop = (n: string) => c.properties?.find((p) => p.name === n)?.value;
      const risk = prop("hardkeel:risk") ?? "unknown";
      const count = Number(prop("hardkeel:occurrences") ?? "0");
      if (c.name && COUNTED.has(risk) && count > 0) out.set(c.name, { name: c.name, count, risk });
    }
    return out;
  }
  if (Array.isArray(d.findings)) {
    for (const [name, list] of group(d.findings)) out.set(name, { name, count: list.length, risk: list[0].risk });
    return out;
  }
  throw new Error("The baseline isn't a Quantum Scan CBOM or JSON report.");
}

/** The same name the CBOM gives each algorithm: "RSA-2048", "ECDSA P-256", "MD5". */
export function baselineName(f: Finding): string {
  return f.kind === "crypto" || f.kind === "config" ? (f.keySize ? `${f.algorithm}-${f.keySize}` : f.curve ? `${f.algorithm} ${f.curve}` : f.algorithm) : f.algorithm;
}

function group(findings: Finding[]): Map<string, Finding[]> {
  const m = new Map<string, Finding[]>();
  for (const f of findings) if (COUNTED.has(f.risk)) m.set(baselineName(f), [...(m.get(baselineName(f)) ?? []), f]);
  return m;
}

export interface BaselineDiff {
  up: { name: string; before: number; after: number }[];
  down: { name: string; before: number; after: number }[];
}

/** Algorithms used more (or for the first time) and less (or no longer) than in the baseline. */
export function compareBaseline(base: Map<string, BaselineCount>, findings: Finding[], inventory: InventoryItem[] = []): BaselineDiff {
  const now: Map<string, unknown[]> = group(findings.filter((f) => f.kind !== "secret"));
  // Inventory entries marked worth a look (LMS/XMSS parameter sets) are counted too.
  for (const i of inventory) if (i.risk === "check") now.set(i.algorithm, [...(now.get(i.algorithm) ?? []), i]);
  const up: BaselineDiff["up"] = [];
  const down: BaselineDiff["down"] = [];
  for (const [name, list] of now) {
    const before = base.get(name)?.count ?? 0;
    if (list.length > before) up.push({ name, before, after: list.length });
    else if (list.length < before) down.push({ name, before, after: list.length });
  }
  for (const [name, b] of base) if (!now.has(name) && b.risk !== "secret") down.push({ name, before: b.count, after: 0 });
  const byName = (a: { name: string }, b: { name: string }) => a.name.localeCompare(b.name);
  return { up: up.sort(byName), down: down.sort(byName) };
}

export function baselineText(d: BaselineDiff): string {
  if (!d.up.length && !d.down.length) return "Compared with the baseline: no change.";
  const line = (x: { name: string; before: number; after: number }) => `  ${x.name}: ${x.before} -> ${x.after}${x.before === 0 ? " (new)" : x.after === 0 ? " (gone)" : ""}`;
  const out = ["Compared with the baseline:"];
  if (d.up.length) out.push(" More than before", ...d.up.map(line));
  if (d.down.length) out.push(" Fewer than before", ...d.down.map(line));
  return out.join("\n");
}
