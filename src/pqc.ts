// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Detects post-quantum encryption already in use (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, hybrids).
// Used only by the readiness score, to credit migration work. Never reported as a problem.

import { COMMENT_LINE, stripTrailingComment } from "./comments.ts";
import { inDetectionTable, inProse, isTranslationFile } from "./prose.ts";

export interface PqcSignal {
  algorithm: string; // e.g. "ML-KEM", "Hybrid X25519 + ML-KEM-768"
  use: "key-establishment" | "signature";
  file: string;
  line: number; // 1-based
}

interface PqcRule {
  pattern: RegExp;
  algorithm: string;
  use: PqcSignal["use"];
}

// Order matters: the first rule that matches a line wins, so hybrids come before plain ML-KEM.
const PQC_RULES: PqcRule[] = [
  { pattern: /\b(?:X25519|SecP256r1|SecP384r1)[-_]?MLKEM[-_]?(?:768|1024)\b|\bX25519Kyber768\b/i, algorithm: "Hybrid ML-KEM key exchange", use: "key-establishment" },
  { pattern: /\b(?:ML[-_]?KEM|MLKEM)(?:[-_]?(?:512|768|1024))?\b|\bcrypto\/mlkem\b/i, algorithm: "ML-KEM", use: "key-establishment" },
  { pattern: /\bKyber(?:512|768|1024)\b/, algorithm: "ML-KEM", use: "key-establishment" },
  { pattern: /\b(?:ML[-_]?DSA|MLDSA)(?:[-_]?(?:44|65|87))?\b/i, algorithm: "ML-DSA", use: "signature" },
  { pattern: /\bDilithium[2-5]\b/, algorithm: "ML-DSA", use: "signature" },
  { pattern: /\bSLH[-_]?DSA\b|\bSPHINCS\+/i, algorithm: "SLH-DSA", use: "signature" },
  { pattern: /\bFN[-_]?DSA\b|\bFalcon[-_]?(?:512|1024)\b/, algorithm: "FN-DSA", use: "signature" },
];

const CODE_OR_CONFIG = /\.(py|pyw|js|mjs|cjs|jsx|ts|mts|cts|tsx|go|java|kt|kts|scala|rs|c|cc|cpp|h|hpp|cs|rb|php|swift|conf|cfg|ini|ya?ml|toml|tf|hcl|json|properties)$|(^|\/)(nginx|httpd)[^/]*$/i;

/** Post-quantum algorithms used in one source or config file. Documentation is ignored. */
export function findPqc(path: string, content: string): PqcSignal[] {
  if (!CODE_OR_CONFIG.test(path) || content.includes("\u0000")) return [];
  // Most files name no post-quantum algorithm at all. A line can only match where the whole file does.
  if (!PQC_RULES.some((r) => r.pattern.test(content))) return [];
  const out: PqcSignal[] = [];
  const lines = content.split(/\r?\n/);
  // A translation catalog or a detection table names ML-KEM; it doesn't use it.
  if (isTranslationFile(path, lines)) return [];
  for (let i = 0; i < lines.length; i++) {
    // A comment that names ML-KEM is a plan, not use.
    if (lines[i].length > 2000 || COMMENT_LINE.test(lines[i])) continue;
    if (inDetectionTable(lines, i)) continue;
    const text = stripTrailingComment(lines[i], path);
    for (const r of PQC_RULES) {
      const m = text.match(r.pattern);
      if (m && !inProse(text, m.index ?? 0, (m.index ?? 0) + m[0].length, path)) {
        out.push({ algorithm: r.algorithm, use: r.use, file: path, line: i + 1 });
        break;
      }
    }
  }
  return out;
}
