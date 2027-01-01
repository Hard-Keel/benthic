// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Checks in beta: labeled wherever they show, and never counted in a grade. The label lives in src/beta.ts alone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { BETA, betaFinding, betaTitle } from "../src/beta.ts";
import { documentFindings } from "../src/map-documents.ts";
import { joinPaths } from "../src/map-paths.ts";
import { rank } from "../src/map-rank.ts";
import { buildMapReport, mapText } from "../src/map-report.ts";
import type { AreaResult } from "../src/map-types.ts";

const area = (findings: AreaResult["findings"]): AreaResult => ({ area: "network", checked: ["10.0.0.9"], findings, strengths: [], skipped: [], errors: [] });
const box = (kind: "storage" | "printer") => documentFindings({ ip: "10.0.0.9", kind, label: "box", text: "ShareCenter", nfs: [{ path: "/backup", to: [] }], pages: ["Address Book"], fromInternet: [80] });

test("every finding of a beta check carries the label, and the grade stays where it was", () => {
  const clean = buildMapReport([area([])], [], "1.0.0");
  for (const kind of ["storage", "printer"] as const) {
    const { findings } = box(kind);
    assert.ok(findings.length >= 3);
    for (const f of findings) { assert.match(f.title, / \(beta feature\)$/); assert.equal(f.beta, true); }
    const r = buildMapReport([area(findings)], rank(findings), "1.0.0");
    assert.equal(r.score.grade, clean.score.grade);
    assert.equal(r.score.score, clean.score.score);
    assert.equal(r.findings.length, findings.length, "shown in full");
    assert.match(mapText(r), /\(beta feature\)/);
  }
});

test("an attack path through a beta check is labeled too", () => {
  const { paths } = joinPaths([{ ...area([]), clues: { boxes: [{ ip: "10.0.0.9", label: "NAS", kind: "storage", open: [{ port: 80, what: "Address Book opens without a sign-in" }], fromInternet: [{ outside: 8080, inside: 80 }] }] } }]);
  assert.equal(paths.length, 1);
  assert.match(paths[0].title, / \(beta feature\)$/);
});

test("taking a check out of the list takes the label off everywhere", () => {
  const list = BETA as Set<string>;
  const f = box("printer").findings[0];
  list.delete("printers");
  try {
    assert.equal(betaTitle("printers", "x"), "x");
    assert.equal(betaFinding("printers", { ...f, beta: undefined, title: "x" }).beta, undefined);
    assert.ok(box("printer").findings.every((x) => !x.beta && !/beta/.test(x.title)));
    assert.ok(box("storage").findings.every((x) => x.beta));
  } finally {
    list.add("printers");
  }
});
