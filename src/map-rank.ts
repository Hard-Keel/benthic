// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Ranks every finding by what breaks first, and turns code findings into map findings.

import { CERT_STOPGAP, lastYear } from "./deadlines.ts";
import type { Finding } from "./types.ts";
import type { PqcSignal } from "./pqc.ts";
import { partOf } from "./score.ts";
import type { MapFinding, Rating, Tier } from "./map-types.ts";

export function tierOf(f: MapFinding): Tier {
  if (f.risk !== "quantum-vulnerable") return 1;
  if ((f.primitive === "key-agreement" || f.primitive === "public-key-encryption") && f.internetFacing) return 2;
  if (f.primitive === "signature" && f.longLived) return 3;
  return 4;
}

const SEV = { critical: 0, high: 1, medium: 2, low: 3 } as const;
const RATE = { high: 0, medium: 1, low: 2 } as const;

/** Key exchange and public-key encryption protect data someone can record or store and read later. */
const recordable = (f: MapFinding) => f.primitive === "key-agreement" || f.primitive === "public-key-encryption";

export function ratingOf(f: MapFinding, tier = tierOf(f)): Rating {
  if (tier === 1) return f.severity === "critical" || f.severity === "high" ? "high" : f.severity === "medium" ? "medium" : "low";
  if (tier === 2 || tier === 3) return "high";
  return f.internetFacing || f.longLived || recordable(f) ? "medium" : "low";
}

/** What breaks first: tier, then rating, then NIST's earlier date, then internet-facing and long-lived ahead of the rest, then severity. */
export function rank(findings: MapFinding[]): MapFinding[] {
  return findings
    .map((f) => {
      const tier = tierOf(f);
      const small = /-cert-quantum$/.test(f.ruleId) && lastYear(f) === 2027 && !f.fix.includes(CERT_STOPGAP);
      return { ...f, ...(small ? { fix: `${f.fix} ${CERT_STOPGAP}` } : {}), tier, rating: ratingOf(f, tier) };
    })
    .sort(
      (a, b) =>
        a.tier - b.tier ||
        Number(!!b.attacked) - Number(!!a.attacked) ||
        RATE[a.rating] - RATE[b.rating] ||
        (a.tier === 1 ? 0 : lastYear(a) - lastYear(b)) ||
        Number(b.internetFacing) - Number(a.internetFacing) ||
        Number(!!b.longLived) - Number(!!a.longLived) ||
        SEV[a.severity] - SEV[b.severity] ||
        a.area.localeCompare(b.area) ||
        a.target.localeCompare(b.target),
    );
}

export function fromCodeFinding(f: Finding, pqc: PqcSignal[] = []): MapFinding {
  const use = f.primitive === "signature" ? "signature" : "key-establishment";
  return {
    area: "code",
    target: `${f.file}:${f.line}`,
    ruleId: f.ruleId,
    title: f.title,
    algorithm: f.algorithm,
    primitive: f.primitive,
    risk: f.risk,
    severity: f.severity,
    fix: f.fix,
    internetFacing: false,
    keySize: f.keySize,
    ...(f.curve ? { curve: f.curve } : {}),
    ...(f.primitive === "signature" ? { part: partOf(f) } : {}),
    ...(f.risk === "quantum-vulnerable" && pqc.some((p) => p.use === use && p.file === f.file) ? { paired: true } : {}),
  };
}

/** Back to the code scanner's shape, so the CycloneDX inventory builder can be reused. */
export function toFinding(f: MapFinding): Finding {
  return {
    kind: f.risk === "secret" ? "secret" : f.risk === "exposed" || f.primitive === "setting" ? "config" : "crypto",
    ruleId: f.ruleId,
    title: f.title,
    algorithm: f.algorithm,
    primitive: f.primitive,
    risk: f.risk,
    severity: f.severity,
    file: f.target,
    line: 0,
    snippet: "",
    ...(f.curve ? { curve: f.curve } : {}),
    ...(f.part ? { part: f.part } : {}),
    ...(f.paired ? { paired: true } : {}),
    fix: f.fix,
    keySize: f.keySize,
  };
}
