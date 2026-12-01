// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Checks CBOM files against the official CycloneDX 1.6 JSON schema (copied in scripts/cyclonedx-1.6,
// from the CycloneDX specification repository, Apache-2.0).
// Needs ajv and ajv-formats, which CI installs for this step only:
//   npm install --no-save ajv@8.20.0 ajv-formats@3.0.1
//   node scripts/check-cbom.mjs a.cbom.json b.cbom.json

import { readFileSync } from "node:fs";
import Ajv from "ajv";
import addFormats from "ajv-formats";

const schema = (f) => JSON.parse(readFileSync(new URL(`./cyclonedx-1.6/${f}`, import.meta.url), "utf8"));
const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
addFormats(ajv);
ajv.addSchema(schema("spdx.schema.json"), "spdx.schema.json");
ajv.addSchema(schema("jsf-0.82.schema.json"), "jsf-0.82.schema.json");
const validate = ajv.compile(schema("bom-1.6.schema.json"));

const files = process.argv.slice(2);
if (!files.length) {
  console.error("Usage: node scripts/check-cbom.mjs <cbom.json>...");
  process.exit(2);
}
let bad = 0;
for (const f of files) {
  const doc = JSON.parse(readFileSync(f, "utf8"));
  if (validate(doc)) {
    console.log(`${f}: valid CycloneDX 1.6 (${doc.components?.length ?? 0} components)`);
    continue;
  }
  bad++;
  console.log(`${f}: not valid`);
  for (const e of validate.errors.slice(0, 10)) console.log(`  ${e.instancePath || "/"} ${e.message}`);
}
process.exit(bad ? 1 : 0);
