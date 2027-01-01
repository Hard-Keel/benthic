// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Checks still marked as a beta feature. What they find is shown in full, carries the label wherever it is shown, and
// never lowers a grade or fails a build. To take the label off a check, take its name out of BETA: nothing else changes.

import type { MapFinding } from "./map-types.ts";

/** printers: what map-documents.ts asks a printer. storage: what it asks storage boxes and anything that shares files. */
export const BETA: ReadonlySet<"printers" | "storage"> = new Set<"printers" | "storage">(["printers", "storage"]);
export const BETA_LABEL = "beta feature";

export type BetaCheck = "printers" | "storage";
export const betaCheckOf = (kind: string | null): BetaCheck => (kind === "printer" ? "printers" : "storage");
/** "title (beta feature)" while the check is in beta, otherwise the title as it is. */
export const betaTitle = (check: BetaCheck, title: string): string => (BETA.has(check) ? `${title} (${BETA_LABEL})` : title);
export const betaFinding = (check: BetaCheck, f: MapFinding): MapFinding => (BETA.has(check) ? { ...f, beta: true, title: betaTitle(check, f.title) } : f);
/** What a grade and --fail-on may count. */
export const countsInGrade = (f: MapFinding): boolean => !f.beta;
