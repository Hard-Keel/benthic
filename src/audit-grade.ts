// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The security grade for a machine, beside the quantum readiness grade and never mixed with it. It follows what an
// attacker can do today. Attacks now follow a fix within days, so any flaw on CISA's list with a fix waiting holds the
// grade at D, whatever its score. What couldn't be checked keeps an A from being given.

import type { AreaResult, MapFinding } from "./map-types.ts";

export type AuditGrade = "A" | "B" | "C" | "D" | "F";
export interface SecurityGrade {
  /** Null when the patch check couldn't run, or ran without the patch lists: a grade without them would mislead. */
  grade: AuditGrade | null;
  why: string;
  /** Checks that didn't run or ran in part. */
  gaps: { check: string; state: "part" | "no"; why?: string }[];
}

const SIGNS = new Set(["agent-planted-file", "web-shell", "iis-intruder-task", "intruder-fake-kernel", "intruder-start-up", "intruder-preload"]);
const plural = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;

export function securityGrade(results: AreaResult[], findings: MapFinding[]): SecurityGrade | null {
  const host = results.find((r) => r.area === "host");
  const coverage = host?.coverage;
  if (!coverage) return null;
  const gaps = coverage.filter((c): c is typeof c & { state: "part" | "no" } => c.state !== "done");
  const mine = findings.filter((f) => f.area === "host" && (f.audit || f.risk === "exposed"));
  const signs = mine.filter((f) => SIGNS.has(f.ruleId));
  if (signs.length) return { grade: "F", why: "Something an intruder leaves behind is on this machine.", gaps };
  // A flaw with no fix yet is serious, but there is nothing to install, so it counts below.
  const attacked = mine.filter((f) => f.attacked && f.ruleId !== "patch-none-yet");
  const over = mine.filter((f) => f.ruleId === "system-unsupported");
  if (attacked.length) return { grade: "D", why: `${plural(attacked.length, "thing")} on this machine ${attacked.length === 1 ? "has" : "have"} a flaw attackers are using now. The grade stays at D until ${attacked.length === 1 ? "it is" : "they are"} fixed.`, gaps };
  if (over.length) return { grade: "D", why: `${over[0].target} gets no more security fixes, so the grade stays at D until it is replaced.`, gaps };
  if (mine.some((f) => f.severity === "critical")) return { grade: "D", why: "A hole that hands a stranger the machine holds the grade at D until it is closed.", gaps };
  const patches = coverage.find((c) => c.check === "Missing patches");
  if (!patches || patches.state === "no") return { grade: null, why: `Not graded, because missing patches couldn't be checked: ${patches?.why ?? "no reason given"}.`, gaps };
  // Windows Update's own record can answer without the lists, but it doesn't say which flaws are under attack, or judge other programs.
  if (patches.blind?.includes("patch-program-attacked")) return { grade: null, why: `Not graded, because only the patch lists show flaws attackers are using now: ${patches.why}.`, gaps };
  const serious = mine.filter((f) => f.severity === "high");
  if (serious.length) return { grade: "C", why: `${plural(serious.length, "serious problem")} ${serious.length === 1 ? "holds" : "hold"} the grade at C.`, gaps };
  if (mine.length) return { grade: "B", why: "Only smaller updates or settings are left.", gaps };
  if (gaps.length) return { grade: "B", why: "Nothing was found, but not every check could run in full, so this isn't an A.", gaps };
  return { grade: "A", why: "Nothing was found, and every check ran in full.", gaps };
}
