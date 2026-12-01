// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// SonarQube and SonarCloud: findings in Sonar's generic external issue format (SonarQube Server 10.3
// and later, SonarQube Cloud), read with sonar.externalIssuesReportPaths. Each kind of problem is a
// rule, with both the older type and severity and the newer impacts, so it shows in either mode.
//
//   quantum-scan . --format sonar --output quantum-scan-sonar.json
//   sonar-scanner -Dsonar.externalIssuesReportPaths=quantum-scan-sonar.json
//
// Paths are relative to the scanned folder (or to the repository root when that is above it), so run
// the scan from the folder Sonar uses as sonar.projectBaseDir.

import type { Finding } from "./types.ts";
import { violationLabel, type PolicyViolation } from "./policy.ts";
import { ruleId } from "./sarif.ts";
import { shortLabel } from "./report.ts";

const ENGINE = "hard-keel-quantum-scan";

const SEVERITY: Record<Finding["severity"], { old: string; impact: string }> = {
  critical: { old: "BLOCKER", impact: "BLOCKER" },
  high: { old: "CRITICAL", impact: "HIGH" },
  medium: { old: "MAJOR", impact: "MEDIUM" },
  low: { old: "MINOR", impact: "LOW" },
};

// Rough minutes to fix: a leaked key takes rotating; a quantum migration takes planning.
const EFFORT: Record<Finding["risk"], number> = { secret: 30, "weak-now": 30, exposed: 15, "quantum-vulnerable": 60 };

function path(prefix: string, file: string): string {
  const clean = (s: string) => s.replace(/\\/g, "/").replace(/^(\.\/)+/, "").replace(/\/+$/, "");
  const pre = clean(prefix);
  return pre && pre !== "." ? `${pre}/${clean(file)}` : clean(file);
}

const range = (line: number) => (line > 0 ? { textRange: { startLine: line } } : {});

export function buildSonar(findings: Finding[], opts: { pathPrefix?: string; policy?: PolicyViolation[] } = {}) {
  const pre = opts.pathPrefix ?? "";
  const rules = new Map<string, Record<string, unknown>>();
  const rank = (s: Finding["severity"]) => ["low", "medium", "high", "critical"].indexOf(s);
  const worst = new Map<string, Finding["severity"]>();
  for (const f of findings) {
    const id = ruleId(f);
    const w = worst.get(id);
    if (!w || rank(f.severity) > rank(w)) worst.set(id, f.severity);
  }
  for (const f of findings) {
    const id = ruleId(f);
    if (rules.has(id)) continue;
    const sev = SEVERITY[worst.get(id)!];
    rules.set(id, {
      id,
      name: shortLabel(f),
      description: `${f.title}. Fix: ${f.fix}`,
      engineId: ENGINE,
      cleanCodeAttribute: "TRUSTWORTHY",
      type: "VULNERABILITY",
      severity: sev.old,
      impacts: [{ softwareQuality: "SECURITY", severity: sev.impact }],
    });
  }
  const issues: Record<string, unknown>[] = findings.map((f) => ({
    ruleId: ruleId(f),
    effortMinutes: EFFORT[f.risk],
    primaryLocation: { message: `${f.title}. ${f.fix}`, filePath: path(pre, f.file), ...range(f.line) },
    ...(f.via?.length ? { secondaryLocations: f.via.map((v) => ({ message: v.note, filePath: path(pre, v.file), ...range(v.line) })) } : {}),
  }));
  // Your policy: what it rules out that isn't already a finding above, like AES-128 under a 256-bit rule.
  for (const v of opts.policy ?? []) {
    if (v.finding || v.allowed) continue;
    const id = "policy/inventory";
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        name: "Not allowed by your encryption policy",
        description: "An algorithm or key size that your .quantum-scan.yml rules out. It doesn't change the grade.",
        engineId: ENGINE,
        cleanCodeAttribute: "LAWFUL",
        type: "VULNERABILITY",
        severity: "MAJOR",
        impacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }],
      });
    }
    issues.push({ ruleId: id, effortMinutes: 30, primaryLocation: { message: `${violationLabel(v)}: ${v.why}`, filePath: path(pre, v.file), ...range(v.line) } });
  }
  return { rules: [...rules.values()], issues };
}
