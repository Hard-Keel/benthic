#!/usr/bin/env node
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel Benthic, command line.
// Finds encryption quantum computers will break, weak encryption, exposed infrastructure settings
// and leaked keys in a folder,
// and writes an encryption inventory (CycloneDX CBOM) and a migration report.

import { countsInGrade } from "./beta.ts";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { skippedLine, walkFolder, type WalkResult } from "./walk.ts";
import { buildCbom } from "./cbom.ts";
import { evidenceCommand } from "./evidence-cli.ts";
import { alertsCommand, auditCommand, licenseCommand, PAID_HELP, watchCommand } from "./paid.ts";
import { gitState } from "./evidence.ts";
import { migrationReportMarkdown, prSummaryLine, shortLabel, sortFindings } from "./report.ts";
import { buildSarif } from "./sarif.ts";
import { scanFiles, shouldScan } from "./scan.ts";
import { badgeSvg } from "./badge.ts";
import { gradeSentence, readinessScore, type ReadinessScore } from "./score.ts";
import type { Finding } from "./types.ts";
import { applyIgnore, ignoreFileIn, parseIgnore } from "./ignore.ts";
import { ActivityLog } from "./map-activity.ts";
import { recheckText } from "./recheck.ts";
import { OLD_SCOPE_FILE, parseScope, runMap, runRecheck, SCOPE_FILE } from "./map-run.ts";
import { checkProof, parseTarget, proofRecord, publicLookup } from "./map-web.ts";
import { inventoryCautions, inventoryCounts, type InventoryItem } from "./inventory.ts";
import { pqcReliance, relianceLine } from "./agility.ts";
import type { PqcSignal } from "./pqc.ts";
import type { Library } from "./deps.ts";
import { LATER_NOTE } from "./deadlines.ts";
import { checkLiveProfile, checkProfile, liveProfileText, profileText, PROFILES, type ProfileName } from "./profile.ts";
import { applySeverity, checkPolicy, parsePolicy, POLICY_FILES, policyFailures, policyText, PolicyError, type Policy } from "./policy.ts";
import { buildSonar } from "./sonar.ts";
import { cbomDiffText, diffCbom, newRisk, readCbom } from "./cbom-diff.ts";
import { ctDomain, hostsText, lookupCt, type CtFetch } from "./map-ct.ts";
import { checkSshQuick, checkTlsQuick, tlsTargets, tlsText } from "./tls-check.ts";
import { imageScanInput, imageText, loadImage, type ImageScanInput } from "./image.ts";
import { loadFromRegistry, looksLikeImageRef } from "./registry.ts";
import { purlOf } from "./deps.ts";
import { baselineText, compareBaseline, readBaseline, type BaselineDiff } from "./baseline.ts";
import type { HandshakeFn, SshFn } from "./map-web.ts";
import type { PickFn } from "./evidence-live.ts";
import { buildPayload, diffRuns, sendPayload, type ErrorKind, type Payload, type RunFacts } from "./share.ts";
import { COMPARTMENT, LOCATION, PROFILE, PROJECT, PROVIDER_NAMES, PROVIDERS, REGION, runCloud, SUBSCRIPTION, TENANCY, type CloudRunner, type CloudScope, type Provider } from "./map-cloud.ts";
import { rank, toFinding } from "./map-rank.ts";
import { buildMapReport, mapHtml, mapText } from "./map-report.ts";
import { buildMapSarif } from "./map-sarif.ts";
import { startUpdateNotice } from "./update-notice.ts";
import { folderKey, INDUSTRIES, loadSettings, saveSettings, settingsPath, sharingState, showNoticeIfNeeded, SIZES, type FolderState, type Industry, type SharingReason, type Settings, type Size } from "./share-config.ts";

export const VERSION = "1.6.1";
const APP_URL = "https://hardkeel.com/benthic/";

const HELP = `Hard Keel Benthic ${VERSION}

Finds encryption quantum computers will break, weak encryption, exposed settings and
leaked keys or passwords in your code and infrastructure config (Terraform, CloudFormation,
Kubernetes, Dockerfiles, nginx and Apache). Writes an encryption inventory and a
migration report.

Usage:
  benthic [folder] [options]   Scan code and infrastructure config
  benthic map [options]        Security map: code, websites, your network and
                                    equipment, this machine and cloud accounts, asking
                                    before each area
  benthic recheck [options]    After fixing: look again only where the last map run found
                                    something, and say what is fixed (--out, --patch-data,
                                    --format json, --fail-on open)
  benthic cloud --provider <aws|azure|gcp|oci>
                                    Live cloud accounts: key service keys, certificates
                                    and TLS policies, read-only, with your own sign-in
  benthic prove <domain>       Show the DNS record that proves a domain is yours
  benthic hosts <domain>       List hostnames under a domain from public certificate
                                    logs, to check with map (--all, --json)
  benthic tls <host[:port]>... Quick check of sites you name: does TLS offer quantum-safe
                                    hybrid key exchange, and what key signs the certificate.
                                    ssh://host checks SSH key exchange the same way
                                    (--format json|cyclonedx, --cbom <file>, --require-pq,
                                    --profile cnsa2)
  benthic image <image>        Scan a container image: pulled read-only from its registry
                                    (nginx:1.27, ghcr.io/org/app@sha256:...) with the docker or
                                    podman login already on this machine, or saved to a file or
                                    folder (docker save, podman save, an OCI layout, or an
                                    unpacked root filesystem). Reads packages, settings, keys,
                                    programs with encryption built in and Java keystores. Takes
                                    the same options as a folder scan, plus --platform os/arch
                                    and --no-cache (layers are cached by digest)
  benthic diff <before> <after> Compare two encryption inventories (CycloneDX CBOMs):
                                    what was added, removed or changed (--format json,
                                    --fail-on added,removed,changed,new-risk)
  benthic evidence [folder]    Cryptographic inventory for a compliance review (PCI DSS
                                    12.3.3): every protocol, cipher suite and algorithm in use,
                                    by system, with purpose, viability, a review record and
                                    hashes. --scope <file> names systems and hosts to check
                                    live; benthic evidence --help for the rest
${PAID_HELP}  benthic config <setting>     Sharing, offline mode, industry and size

Options:
  --format <text|json|sarif|cyclonedx|sonar>
                               What to print (default: text). sarif is for GitHub code
                               scanning; cyclonedx is the encryption inventory (CBOM);
                               sonar is for SonarQube (sonar.externalIssuesReportPaths)
  --output <file>              Write the --format output to a file instead
  --cbom <file>                Write the encryption inventory (CycloneDX 1.6 CBOM)
  --report <file>              Write the migration report (Markdown)
  --badge <file>               Write a quantum readiness badge (SVG) for your README
  --name <name>                Repository name to use in the inventory and report
  --fail-on <list>             Exit with 1 on these: secret, weak-now, exposed,
                               quantum-vulnerable, increase (more than the baseline),
                               profile (anything --profile rules out),
                               policy (anything your policy rules out),
                               or none (default: secret,weak-now,exposed). Anything else
                               stops the scan with exit code 2
  --policy <file>              Your encryption policy in YAML: algorithms not allowed,
                               smallest key sizes, exceptions, severities (default:
                               .benthic.yml in the scanned folder, if there is one)
  --ignore-file <file>         Read what to ignore from this file instead of the
                               .benthic-ignore in the scanned folder
  --no-repo-config             Don't read .benthic-ignore or .benthic.yml from
                               the scanned folder. Use it on pull requests from people you
                               don't know, since those files arrive with the change
  --profile cnsa2              Also list what NSA's CNSA 2.0 suite doesn't allow, like
                               AES-128, SHA-256 or ML-KEM-768 (doesn't change the grade)
  --baseline <file>            Compare with an earlier run: a CBOM from --cbom, or
                               --format json output. Shows what went up and down
  --quiet                      Leave out the closing line about the Benthic app
  --offline                    Send nothing to Hard Keel
  --version                    Print the version
  --help                       Print this help

Map options:
  --scope <file>               Use saved answers (benthic.scope.json) instead of asking
  --out <folder>               Where to write the map (default: benthic-map)
  --fail-on broken             Exit with 1 when anything is broken now
  --patch-data <folder>        Use patch lists carried over by hand, for a machine with
                               no internet. --offline uses the ones kept from the last run

Cloud options:
  --provider <list>            aws, azure, gcp, oci, or several separated by commas
  --profile <name>             AWS or Oracle Cloud profile to use (default: the CLI's default)
  --region <list>              AWS or Oracle Cloud regions (default: every region the account uses)
  --subscription <list>        Azure subscriptions (default: the one az has selected)
  --project <list>             Google Cloud projects (default: the one gcloud has selected)
  --location <list>            Google Cloud KMS locations (default: all)
  --tenancy <ocid>             Oracle Cloud tenancy (default: the one in the OCI config profile)
  --compartment <list>         Oracle Cloud compartments (default: the root and every one below it)
  --format, --output, --cbom, --report work as for a folder scan. --html <file> writes
  the branded report. --fail-on broken exits with 1 when anything is broken now.
  Uses the aws, az, gcloud or oci command-line tool already signed in on this machine. Every
  call only lists or reads settings; nothing is changed, and credentials never leave it.

Config:
  benthic config show                Current settings
  benthic config show-shared         Exactly what the last run sent, or would have sent
  benthic config sharing on|off      Anonymized sharing (on by default)
  benthic config offline on|off      Send nothing at all, ever
  benthic config industry <name>     Optional. ${INDUSTRIES.join(", ")}, or none
  benthic config size <band>         Optional. ${SIZES.join(", ")}, or none

Sharing: unless you turn it off, each run sends an anonymized summary: rounded counts of
which checks fired and which encryption types were found. Never code, keys, server
names, IP addresses or company name. Details: https://hardkeel.com/privacy/
`;

const FLAGS = new Set(["quiet", "help", "version", "offline", "all", "json", "no-cache", "no-repo-config"]);
const VALUE_OPTIONS = new Set(["format", "output", "cbom", "report", "badge", "name", "fail-on", "policy", "profile", "baseline", "ignore-file", "scope", "out", "provider", "region", "subscription", "project", "location", "tenancy", "compartment", "html", "platform", "patch-data"]);

/**
 * Options and the folder. An option this tool doesn't know, or one that needs a value and has none, is an
 * error: guessing would swallow the folder name (--colour src) or quietly turn a check off.
 */
export function parseArgs(argv: string[]): { opts: Record<string, string | true>; dir: string; error?: string } {
  const opts: Record<string, string | true> = {};
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) {
      rest.push(a);
      continue;
    }
    const eq = a.indexOf("=");
    const k = eq < 0 ? a.slice(2) : a.slice(2, eq);
    const v = eq < 0 ? undefined : a.slice(eq + 1);
    if (FLAGS.has(k)) opts[k] = true;
    else if (!VALUE_OPTIONS.has(k)) return { opts, dir: rest[0] ?? ".", error: `Unknown option --${k}. Run benthic --help for the list.` };
    else if (v !== undefined) opts[k] = v;
    else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) opts[k] = argv[++i];
    else return { opts, dir: rest[0] ?? ".", error: `--${k} needs a value.` };
  }
  return { opts, dir: rest[0] ?? "." };
}

export const FAIL_ON = ["secret", "weak-now", "exposed", "quantum-vulnerable", "increase", "profile", "policy", "none"] as const;

/** The --fail-on list, or what's wrong with it. A misspelled entry would otherwise turn the check off. */
export function parseFailOn(value: string | undefined): { list: string[] } | { error: string } {
  if (value === undefined) return { list: ["secret", "weak-now", "exposed"] };
  const list = value.split(",").map((x) => x.trim()).filter(Boolean);
  const bad = list.filter((x) => !(FAIL_ON as readonly string[]).includes(x));
  if (!list.length || bad.length) return { error: `${bad.length ? `Unknown --fail-on "${bad.join(", ")}"` : "--fail-on is empty"}. Use ${FAIL_ON.join(", ")}, separated by commas.` };
  return { list };
}

/** A path for the terminal: no control characters, so a file name can't rewrite what a reviewer sees. */
export function safeText(s: string): string {
  return s.replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");
}

/**
 * The scanned folder's path inside its git repository, so SARIF paths start at the repository root
 * when only a subfolder was scanned. GitHub code scanning can't place a file otherwise. Outside a
 * repository, paths stay relative to the scanned folder.
 */
export function repoPrefix(dir: string): string {
  const abs = resolve(dir);
  for (let d = abs; ; d = dirname(d)) {
    if (existsSync(join(d, ".git"))) return relative(d, abs).split("\\").join("/");
    if (dirname(d) === d) return "";
  }
}

/** What an ignore file hid from this run, so nobody can hide a finding without it showing. */
export interface Suppressed {
  file: string;
  count: number;
  secrets: number;
  rules: Record<string, number>;
}

export function suppressedLine(s: Suppressed): string {
  return `Hidden by ${s.file}: ${s.count} finding${s.count === 1 ? "" : "s"}${s.secrets ? `, including ${s.secrets} leaked key${s.secrets === 1 ? "" : "s"} or password${s.secrets === 1 ? "" : "s"}` : ""}. Review changes to that file the way you review code.`;
}

function textReport(findings: Finding[], filesScanned: number, quiet: boolean, score: ReadinessScore, inventory: InventoryItem[] = [], libraries: Library[] = [], pqc: PqcSignal[] = [], suppressed?: Suppressed): string {
  const out = [`Hard Keel Benthic · ${filesScanned} file${filesScanned === 1 ? "" : "s"} scanned`, "", gradeSentence(score), ""];
  if (suppressed?.count) out.push(suppressedLine(suppressed), "");
  if (!findings.length) {
    out.push("Nothing found. No leaked keys, weak or quantum-breakable encryption, or exposed settings.");
  } else {
    out.push(prSummaryLine(findings).replace("This change adds", "Found"));
    const sorted = sortFindings(findings);
    const section = (title: string, list: Finding[], note?: string) => {
      if (!list.length) return;
      out.push("", title);
      if (note) out.push(`  ${note}`);
      for (const f of list) {
        out.push(`  ${safeText(f.file)}${f.line > 0 ? `:${f.line}` : ""}  ${shortLabel(f)}`);
        // Where the value came from, when it isn't on the line: a constant, or a caller.
        for (const v of f.via ?? []) out.push(`    from ${safeText(v.file)}:${v.line}  ${safeText(v.note)}`);
        out.push(`    ${f.fix}`);
      }
    };
    section("Fix now", sorted.filter((f) => f.risk !== "quantum-vulnerable"));
    section(
      "Plan the move",
      sorted.filter((f) => f.risk === "quantum-vulnerable"),
      LATER_NOTE,
    );
  }
  if (inventory.length) {
    // An MD5 or SHA-1 use nobody has classified isn't "nothing to fix" yet; it is listed under worth a look.
    const counts = inventoryCounts(inventory.filter((i) => !(i.risk === "check" && (i.family === "MD5" || i.family === "SHA-1"))));
    const shown = counts.slice(0, 6).map(([a, n]) => `${a} (${n})`).join(", ");
    if (counts.length) out.push("", `Also in use, nothing to fix: ${shown}${counts.length > 6 ? `, and ${counts.length - 6} more` : ""}. The full list is in the inventory (--cbom).`);
    const cautions = inventoryCautions(inventory);
    if (cautions.length) {
      out.push("", "Worth a look (doesn't change the grade)");
      for (const c of cautions) out.push(`  ${c.at}  ${c.algorithm}${c.more ? ` (${c.more + 1} places)` : ""}`, `    ${c.caution}`);
    }
  }
  const reliance = pqcReliance(pqc, inventory);
  if (reliance.places) {
    out.push("", `Post-quantum encryption in use (doesn't change the grade): ${relianceLine(reliance)}`);
    for (const n of reliance.notes) out.push(`  ${n}`);
  }
  if (libraries.length) {
    const label: Record<Library["risk"], string> = { "quantum-vulnerable": "quantum-breakable", "quantum-safe": "post-quantum", mixed: "has both kinds", check: "worth a look" };
    out.push("", "Encryption libraries in your dependencies (don't change the grade)");
    for (const l of libraries.slice(0, 10)) out.push(`  ${l.file}${l.line > 0 ? `:${l.line}` : ""}  ${l.name}: ${l.provides} (${label[l.risk]})`);
    if (libraries.length > 10) out.push(`  and ${libraries.length - 10} more in the inventory (--cbom)`);
  }
  if (!quiet) out.push("", `Check every pull request automatically with the Benthic app: ${APP_URL}`);
  return out.join("\n");
}

/** The lattice reliance block for --format json, only when post-quantum encryption was found. */
function pqcRelianceField(r: ReturnType<typeof pqcReliance>): { pqcReliance?: ReturnType<typeof pqcReliance> } {
  return r.places ? { pqcReliance: r } : {};
}

export function main(argv: string[]): number {
  return scanCommand(argv).code;
}

/** The folder scan. Returns its exit code and the counts the anonymized summary may use. */
export function scanCommand(argv: string[], image?: ImageScanInput): { code: number; facts?: RunFacts; stateKey?: string; state?: FolderState } {
  const { opts, dir, error } = parseArgs(argv);
  if (error) {
    console.error(error);
    return { code: 2 };
  }
  if (opts.help) {
    process.stdout.write(HELP);
    return { code: 0 };
  }
  if (opts.version) {
    console.log(VERSION);
    return { code: 0 };
  }
  const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
  const failOnParsed = parseFailOn(str("fail-on"));
  if ("error" in failOnParsed) {
    console.error(failOnParsed.error);
    return { code: 2 };
  }
  const format = str("format") ?? "text";
  if (!["text", "json", "sarif", "sonar", "cyclonedx", "cbom"].includes(format)) {
    console.error(`Unknown --format "${format}". Use text, json, sarif, cyclonedx or sonar.`);
    return { code: 2 };
  }
  // The ignore file and the policy arrive with the code. --no-repo-config leaves them out, for changes from people you don't know.
  const repoConfig = opts["no-repo-config"] !== true;

  let walked: WalkResult;
  if (image) walked = { files: image.files, unreadable: [] };
  else {
    try {
      walked = walkFolder(dir);
    } catch (e) {
      console.error(e instanceof Error ? e.message : String(e));
      return { code: 2 };
    }
  }
  // Paths that couldn't be read are skipped, never a reason to stop: every other file is still scanned.
  // The terminal gets a count and the first few; JSON, SARIF and the report list them all.
  const skipped = walked.unreadable;
  const skippedNote = skippedLine(skipped);
  const scanned = scanFiles(walked.files);
  if (image) {
    // A key or password in an image is there for anyone who pulls it, in every layer that holds it.
    for (const f of scanned.findings) {
      if (f.kind !== "secret") continue;
      f.title = f.title.replace("committed to the repository", "stored in the image");
      f.fix = "Revoke it and issue a new one, then pass it in at run time from a secret store. Deleting it in a later layer leaves it in the earlier one.";
    }
    scanned.findings.push(...image.findings);
    const seen = new Set((scanned.libraries ?? []).map((l) => `${purlOf(l)} ${l.file}`));
    for (const l of image.libraries) if (!seen.has(`${purlOf(l)} ${l.file}`)) (scanned.libraries ??= []).push(l);
  }
  const { filesScanned, pqc } = scanned;
  // An image's own files are what's being checked, so an ignore file inside it doesn't count.
  const ignorePath = str("ignore-file") ?? (repoConfig && !image ? ignoreFileIn(dir, existsSync) : undefined);
  if (str("ignore-file") && !existsSync(str("ignore-file")!)) {
    console.error(`Can't read the ignore file ${str("ignore-file")}.`);
    return { code: 2 };
  }
  const { kept: findings, ignored } = applyIgnore(scanned.findings, ignorePath && existsSync(ignorePath) ? parseIgnore(readFileSync(ignorePath, "utf8")) : []);
  const hiddenCount = Object.values(ignored).reduce((a, b) => a + b, 0);
  const suppressed: Suppressed | undefined = hiddenCount && ignorePath ? { file: str("ignore-file") ?? basename(ignorePath), count: hiddenCount, secrets: scanned.findings.filter((f) => f.kind === "secret").length - findings.filter((f) => f.kind === "secret").length, rules: ignored } : undefined;
  if (suppressed && format !== "text") console.error(suppressedLine(suppressed));
  const score = readinessScore(findings, pqc);
  const repo = str("name") ?? image?.summary.tags[0] ?? dir;
  let diff: BaselineDiff | undefined;
  const baselinePath = str("baseline");
  if (baselinePath) {
    try {
      diff = compareBaseline(readBaseline(readFileSync(baselinePath, "utf8")), findings, scanned.inventory);
    } catch (e) {
      console.error(`Can't use the baseline ${baselinePath}: ${e instanceof Error ? e.message : String(e)}`);
      return { code: 2 };
    }
  }
  const profileName = str("profile");
  if (profileName !== undefined && !(PROFILES as readonly string[]).includes(profileName)) {
    console.error(`Unknown --profile "${profileName}". Use ${PROFILES.join(", ")}.`);
    return { code: 2 };
  }
  const profile = profileName ? checkProfile(profileName as ProfileName, findings, scanned.inventory) : undefined;
  // Your own policy: --policy, or .benthic.yml at the top of the folder.
  let policy: Policy | undefined;
  const policyPath = str("policy") ?? (image || !repoConfig ? undefined : POLICY_FILES.map((n) => join(dir, n)).find((p) => existsSync(p)));
  if (policyPath) {
    try {
      policy = parsePolicy(readFileSync(policyPath, "utf8"));
    } catch (e) {
      console.error(`Can't use the policy ${policyPath}: ${e instanceof PolicyError ? e.message : e instanceof Error ? e.message : String(e)}`);
      return { code: 2 };
    }
    // After the grade, which stays the same for everyone.
    applySeverity(policy, findings);
  }
  const policyResult = policy ? checkPolicy(policy, findings, scanned.inventory) : undefined;
  const badgePath = str("badge");
  if (badgePath) writeFileSync(badgePath, badgeSvg(score) + "\n");
  // The commit scanned and whether it had uncommitted changes, so the inventory can be traced and run again.
  let gitCache: { ref?: string; dirty?: boolean } | undefined;
  const git = () => {
    if (!gitCache) {
      const g = gitState(dir);
      gitCache = g.commit ? { ref: g.commit, dirty: g.uncommittedChanges } : {};
    }
    return gitCache;
  };
  const cbomPath = str("cbom");
  if (cbomPath) writeFileSync(cbomPath, JSON.stringify(buildCbom(findings, { repo, toolVersion: VERSION, pqc, protocols: scanned.protocols, ...(image ? {} : git()) }, scanned.inventory, scanned.libraries), null, 2) + "\n");
  const reportPath = str("report");
  const reportNote = [suppressed ? suppressedLine(suppressed) : "", skippedLine(skipped, 50)].filter(Boolean).join(" ");
  if (reportPath) writeFileSync(reportPath, migrationReportMarkdown(repo, findings, new Date().toISOString().slice(0, 10), score, undefined, reportNote || undefined) + "\n");

  let body: string;
  if (format === "json") body = JSON.stringify({ tool: "hard-keel-benthic", version: VERSION, filesScanned, score, findings, inventory: scanned.inventory, protocols: scanned.protocols ?? [], libraries: scanned.libraries ?? [], ...pqcRelianceField(pqcReliance(pqc, scanned.inventory)), ...(diff ? { baseline: diff } : {}), ...(profile ? { profile } : {}), ...(policyResult ? { policy: policyResult } : {}), ...(image ? { image: image.summary } : {}), ...(suppressed ? { suppressed } : {}), ...(skipped.length ? { skipped } : {}) }, null, 2);
  else if (format === "sarif") body = JSON.stringify(buildSarif(findings, VERSION, { uriPrefix: image ? "" : repoPrefix(dir), policy: policyResult?.violations, suppressed, skipped }), null, 2);
  else if (format === "sonar") body = JSON.stringify(buildSonar(findings, { pathPrefix: image ? "" : repoPrefix(dir), policy: policyResult?.violations }), null, 2);
  else if (format === "cyclonedx" || format === "cbom") body = JSON.stringify(buildCbom(findings, { repo, toolVersion: VERSION, pqc, protocols: scanned.protocols, ...(image ? {} : git()) }, scanned.inventory, scanned.libraries), null, 2);
  else body = (image ? `${imageText(image.summary)}\n\n` : "") + textReport(findings, filesScanned, opts.quiet === true, score, scanned.inventory, scanned.libraries, pqc, suppressed) + (profile ? `\n\n${profileText(profile)}` : "") + (policyResult ? `\n\n${policyText(policyResult)}` : "") + (diff ? `\n\n${baselineText(diff)}` : "") + (skippedNote ? `\n\n${safeText(skippedNote)}` : "");
  const outPath = str("output");
  // Text printed here already ends with the skipped line; any other output gets it on stderr, so it's never silent.
  if (skippedNote && (format !== "text" || outPath)) console.error(safeText(skippedNote));
  if (outPath) {
    writeFileSync(outPath, body + "\n");
    console.log(`${filesScanned} files scanned, ${findings.length} finding${findings.length === 1 ? "" : "s"}. Wrote ${outPath}.`);
  } else console.log(body);

  const failOn = [...failOnParsed.list];
  if (policy?.fail && !failOn.includes("policy")) failOn.push("policy");
  if (failOn.includes("policy") && !policyResult) {
    console.error(`--fail-on policy needs --policy <file> or a ${POLICY_FILES[0]} in the scanned folder.`);
    return { code: 2 };
  }
  const policyFails = policyResult !== undefined && failOn.includes("policy") && policyFailures(policyResult).length > 0;
  if (failOn.includes("increase") && !diff) {
    console.error("--fail-on increase needs --baseline <file>.");
    return { code: 2 };
  }
  if (failOn.includes("profile") && !profile) {
    console.error("--fail-on profile needs --profile <name>.");
    return { code: 2 };
  }
  const profileFails = profile !== undefined && failOn.includes("profile") && (profile.gaps.length > 0 || profile.findings > 0);
  const code = findings.some((f) => failOn.includes(f.risk)) || (failOn.includes("increase") && diff!.up.length > 0) || profileFails || policyFails ? 1 : 0;

  const rules: Record<string, number> = {};
  const algorithms: RunFacts["algorithms"] = {};
  for (const f of findings) {
    rules[f.ruleId] = (rules[f.ruleId] ?? 0) + 1;
    if (f.kind === "secret") continue; // what kind of secret is a rule id already; no algorithm entry
    const a = (algorithms[f.algorithm] ??= { count: 0, quantumVulnerable: 0 });
    a.count++;
    if (f.risk === "quantum-vulnerable") a.quantumVulnerable++;
  }
  const pqcCounts: Record<string, number> = {};
  for (const p of pqc) pqcCounts[p.algorithm] = (pqcCounts[p.algorithm] ?? 0) + 1;
  const facts: RunFacts = { command: "scan", areas: ["code"], rules, algorithms, quantumSafe: pqcCounts, fixed: {}, ignored, replacements: {}, errors: walked.unreadable.some((u) => u.reason === "permission denied") ? ["permission"] : walked.unreadable.length ? ["read"] : [] };
  return { code, facts, stateKey: folderKey(dir), state: { rules, pqc: pqcCounts } };
}

/** Records this run, works out what was fixed since the last one, and sends the summary unless sharing is off. */
async function finishRun(facts: RunFacts | undefined, stateKey: string | undefined, state: FolderState | undefined, s: Settings, sharing: SharingReason, send: Sender): Promise<void> {
  if (!facts || !stateKey || !state) return;
  const key = stateKey.startsWith("map:") ? folderKey(stateKey) : stateKey;
  const diff = diffRuns(s.state[key], state);
  facts.fixed = diff.fixed;
  facts.replacements = diff.replacements;
  s.state[key] = state;
  const payload = buildPayload(facts, s, VERSION);
  s.lastShared = sharing === "on" ? payload : { notSent: sharing, wouldHaveSent: payload };
  // The notice comes before the first summary is sent, and only on runs that send one.
  showNoticeIfNeeded(s, sharing);
  saveSettings(s);
  if (sharing === "on") await send(payload);
}

export type Sender = (p: Payload) => Promise<boolean>;

function configCommand(args: string[], s: Settings): number {
  const [what, value] = args;
  const onOff = (v?: string) => (v === "on" || v === "off" ? v : null);
  if (!what || what === "show") {
    console.log(
      [
        `Settings file:  ${settingsPath()}`,
        `Sharing:        ${s.sharing}${sharingState(s, {}) !== s.sharing ? ` (overridden here: ${sharingState(s, {})})` : ""}`,
        `Offline mode:   ${s.offline ? "on" : "off"}`,
        `Industry:       ${s.industry ?? "not set"}`,
        `Size:           ${s.size ?? "not set"}`,
        `Random ID:      ${s.id}  (linked to nothing; quote it to ask us to delete your data)`,
      ].join("\n"),
    );
    return 0;
  }
  if (what === "show-shared") {
    console.log(s.lastShared ? JSON.stringify(s.lastShared, null, 2) : "Nothing yet. Run a scan first.");
    return 0;
  }
  if (what === "sharing" && onOff(value)) s.sharing = onOff(value)!;
  else if (what === "offline" && onOff(value)) s.offline = value === "on";
  else if (what === "industry" && value && (value === "none" || INDUSTRIES.includes(value as Industry))) s.industry = value === "none" ? undefined : (value as Industry);
  else if (what === "size" && value && (value === "none" || SIZES.includes(value as Size))) s.size = value === "none" ? undefined : (value as Size);
  else {
    console.error("Unknown setting. Run benthic --help for the list.");
    return 2;
  }
  s.profileAsked = true;
  saveSettings(s);
  console.log(`Saved: ${what} ${value}.`);
  return 0;
}

async function proveCommand(domain: string | undefined, s: Settings): Promise<number> {
  const p = domain ? parseTarget(domain) : { error: "missing domain" };
  if ("error" in p) {
    console.error("Usage: benthic prove <domain>, for example benthic prove example.com");
    return 2;
  }
  const scopeFile = [SCOPE_FILE, OLD_SCOPE_FILE].find((f) => existsSync(f));
  const scope = scopeFile ? parseScope(readFileSync(scopeFile, "utf8")) : null;
  const token = scope && !("error" in scope) && scope.ownershipToken ? scope.ownershipToken : s.ownershipToken;
  const r = proofRecord(p.host, token);
  console.log(`To prove you own ${p.host}, add this DNS record:\n\n  Name:  ${r.name}\n  Type:  TXT\n  Value: ${r.value}\n\nIt covers ${p.host} and everything under it. It only allows look-only checks from this machine${scope && !("error" in scope) && scope.ownershipToken ? " and anyone using this scope file" : ""}.`);
  const r2 = await checkProof(p.host, token, new ActivityLog(), undefined, publicLookup());
  if (r2.status === "found") console.log(`\nFound it. ${p.host} is proved.`);
  else if (r2.status === "missing") console.log("\nNot found yet. DNS changes can take a few minutes; run this again to check.");
  else console.log(`\nCouldn't check: ${r2.detail}. Check this machine's DNS settings, then run this again.`);
  return r2.status === "found" ? 0 : 1;
}

/** Lists hostnames under a domain from public certificate logs. One request to crt.sh; none of the hosts are contacted. */
export async function hostsCommand(args: string[], s: Settings, fetchFn?: CtFetch): Promise<number> {
  const { opts, dir, error } = parseArgs(args);
  if (error) {
    console.error(error);
    return 2;
  }
  const domain = ctDomain(dir);
  if (!domain) {
    console.error("Usage: benthic hosts <domain> [--all] [--json], for example benthic hosts example.com");
    return 2;
  }
  if (sharingState(s, { offline: Boolean(opts.offline) }) === "offline") {
    console.error(`Offline mode is on, so this won't look ${domain} up. It asks crt.sh, a public certificate log, for names under the domain. Turn offline mode off for this run, or search ${domain} on crt.sh yourself.`);
    return 2;
  }
  const r = await lookupCt(domain, VERSION, fetchFn);
  if ("error" in r) {
    console.error(`Couldn't list hostnames for ${domain}: ${r.error}`);
    return 1;
  }
  if (opts.json) process.stdout.write(JSON.stringify(r, null, 2) + "\n");
  else process.stdout.write(hostsText(r, Boolean(opts.all)));
  return 0;
}

/** map and cloud take --fail-on broken or none; anything else is a mistake, not a pass. */
export function checkMapFailOn(v: string | undefined): string | undefined {
  return v === undefined || v === "broken" || v === "none" ? undefined : `Unknown --fail-on "${v}". Use broken or none.`;
}

const csv = (v: string | undefined, re: RegExp) => (v ?? "").split(",").map((x) => x.trim()).filter((x) => re.test(x));

/** The scope a `cloud` run asked for, or what's wrong with the options. */
export function cloudScopeFromArgs(opts: Record<string, string | true>): { scope: CloudScope; providers: Provider[] } | { error: string } {
  const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
  const asked = (str("provider") ?? "").split(",").map((p) => p.trim().toLowerCase()).filter(Boolean);
  const bad = asked.filter((p) => !(PROVIDERS as readonly string[]).includes(p));
  if (!asked.length || bad.length) return { error: `${bad.length ? `Unknown provider ${bad.join(", ")}. ` : ""}Name one or more with --provider: aws, azure, gcp or oci. For example: benthic cloud --provider aws` };
  const providers = [...new Set(asked)] as Provider[];
  const scope: CloudScope = {};
  for (const [flag, re] of [["profile", PROFILE], ["region", REGION], ["subscription", SUBSCRIPTION], ["project", PROJECT], ["location", LOCATION], ["tenancy", TENANCY], ["compartment", COMPARTMENT]] as const) {
    const v = str(flag);
    if (v !== undefined && v.split(",").some((x) => x.trim() && !re.test(x.trim()))) return { error: `--${flag} "${v}" doesn't look right.` };
  }
  // AWS and Oracle Cloud both take --profile and --region. Their names never match, so one run takes one of them.
  if (providers.includes("aws") && providers.includes("oci") && (str("profile") || str("region"))) return { error: "--profile and --region name AWS or Oracle Cloud settings, not both. Check AWS and Oracle Cloud in separate runs to choose them." };
  if (providers.includes("aws")) scope.aws = { ...(str("profile") ? { profile: str("profile") } : {}), ...(csv(str("region"), REGION).length ? { regions: csv(str("region"), REGION) } : {}) };
  if (providers.includes("azure")) scope.azure = csv(str("subscription"), SUBSCRIPTION).length ? { subscriptions: csv(str("subscription"), SUBSCRIPTION) } : {};
  if (providers.includes("gcp")) scope.gcp = { ...(csv(str("project"), PROJECT).length ? { projects: csv(str("project"), PROJECT) } : {}), ...(csv(str("location"), LOCATION).length ? { locations: csv(str("location"), LOCATION) } : {}) };
  if (providers.includes("oci")) scope.oci = { ...(str("profile") ? { profile: str("profile") } : {}), ...(str("tenancy") ? { tenancy: str("tenancy") } : {}), ...(csv(str("region"), REGION).length ? { regions: csv(str("region"), REGION) } : {}), ...(csv(str("compartment"), COMPARTMENT).length ? { compartments: csv(str("compartment"), COMPARTMENT) } : {}) };
  return { scope, providers };
}

const CLOUD_COVERAGE = "This report lists what the scanner read from the cloud accounts named above: keys in the provider's key service, certificates and certificate authorities, TLS settings on load balancers, CDNs, APIs, apps and file transfer servers, and whether databases, caches, storage and file systems require encryption. It does not read the data itself, your code or your servers. Run benthic on your code and benthic map for websites, networks and machines.";

/** Live cloud accounts, read-only. Returns its exit code and the counts the anonymized summary may use. */
export async function cloudCommand(argv: string[], runner?: CloudRunner): Promise<{ code: number; facts?: RunFacts; stateKey?: string; state?: FolderState }> {
  const { opts, error } = parseArgs(argv);
  if (error) {
    console.error(error);
    return { code: 2 };
  }
  if (opts.help) {
    process.stdout.write(HELP);
    return { code: 0 };
  }
  const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
  const mapFailOn = checkMapFailOn(str("fail-on"));
  if (mapFailOn) {
    console.error(mapFailOn);
    return { code: 2 };
  }
  const parsed = cloudScopeFromArgs(opts);
  if ("error" in parsed) {
    console.error(parsed.error);
    return { code: 2 };
  }
  const format = str("format") ?? "text";
  if (!["text", "json", "sarif", "cyclonedx", "cbom"].includes(format)) {
    console.error(`Unknown --format "${format}". Use text, json, sarif or cyclonedx.`);
    return { code: 2 };
  }
  const log = new ActivityLog();
  const names = parsed.providers.map((p) => PROVIDER_NAMES[p]);
  process.stderr.write(`Reading ${names.join(", ")} settings, read-only. This can take a few minutes.\n`);
  const cloud = await runCloud(parsed.scope, log, { runner });
  const ranked = rank(cloud.result.findings);
  const report = buildMapReport([cloud.result], ranked, VERSION, new Date(), [], { cloudKeys: [], people: null });
  const findings = ranked.map(toFinding);
  const name = str("name") ?? "cloud accounts";
  const cbom = () => JSON.stringify(buildCbom(findings, { repo: name, toolVersion: VERSION }, cloud.inventory), null, 2);
  if (str("cbom")) writeFileSync(str("cbom")!, cbom() + "\n");
  if (str("report")) writeFileSync(str("report")!, migrationReportMarkdown(name, findings, new Date().toISOString().slice(0, 10), report.score, CLOUD_COVERAGE) + "\n");
  if (str("html")) writeFileSync(str("html")!, mapHtml(report, log.entries));

  let body: string;
  if (format === "json") body = JSON.stringify({ ...report, accounts: cloud.notes, inventory: cloud.inventory }, null, 2);
  else if (format === "sarif") body = JSON.stringify(buildMapSarif(ranked, VERSION), null, 2);
  else if (format === "cyclonedx" || format === "cbom") body = cbom();
  else {
    const text = mapText(report).replace("Hard Keel Benthic · encryption map", "Hard Keel Benthic · cloud accounts");
    const lines = text.split("\n");
    if (cloud.notes.length) lines.splice(1, 0, "", ...cloud.notes.map((n) => `Checked ${n}`));
    lines.push("", `Read-only: ${log.entries.length} list, describe, get or show call${log.entries.length === 1 ? "" : "s"}. Nothing was changed.`);
    lines.push("Key exchange and certificates on each website are also worth a live check: benthic map tests the real handshake.");
    body = lines.join("\n");
  }
  const outPath = str("output");
  if (outPath) {
    writeFileSync(outPath, body + "\n");
    console.log(`${ranked.length} finding${ranked.length === 1 ? "" : "s"}. Wrote ${outPath}.`);
  } else console.log(body);

  const nothing = !cloud.result.checked.length;
  const code = nothing ? 2 : str("fail-on") === "broken" && report.findings.some((f) => f.tier === 1 && countsInGrade(f)) ? 1 : 0;

  // Counts for the anonymized summary: rule ids and algorithm names only. Accounts, regions and resource names never leave this function.
  const rules: Record<string, number> = {};
  const algorithms: RunFacts["algorithms"] = {};
  for (const f of ranked) {
    rules[f.ruleId] = (rules[f.ruleId] ?? 0) + 1;
    const a = (algorithms[f.algorithm] ??= { count: 0, quantumVulnerable: 0 });
    a.count++;
    if (f.risk === "quantum-vulnerable") a.quantumVulnerable++;
  }
  const pqc: Record<string, number> = {};
  for (const st of cloud.result.strengths) pqc[st.algorithm] = (pqc[st.algorithm] ?? 0) + 1;
  const errors = [...new Set(cloud.result.errors.map((e) => e.kind))] as ErrorKind[];
  const facts: RunFacts = { command: "map", areas: ["cloud"], rules, algorithms, quantumSafe: pqc, fixed: {}, ignored: {}, replacements: {}, errors };
  return { code, facts, stateKey: `cloud:${parsed.providers.join(",")}`, state: { rules, pqc } };
}

/** Entry point: subcommands, the first-run notice and the anonymized summary. */
/**
 * benthic tls: two handshakes per host the person typed, like a browser makes, or one SSH banner
 * exchange for ssh:// hosts. Sends nothing to Hard Keel.
 * Exit 1 with --require-pq when a host offers no hybrid ML-KEM key exchange; 2 when none could be reached.
 */
export async function tlsCommand(args: string[], hs?: HandshakeFn, ssh?: SshFn): Promise<number> {
  const rest: string[] = [];
  const opts: Record<string, string | true> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith("--")) rest.push(a);
    else if (a === "--require-pq" || a === "--help") opts[a.slice(2)] = true;
    else opts[a.slice(2).split("=")[0]] = a.includes("=") ? a.split("=").slice(1).join("=") : (args[++i] ?? "");
  }
  if (opts.help || !rest.length) {
    process.stdout.write("Usage: benthic tls <host[:port] | ssh://host[:port]>... [--format text|json|cyclonedx] [--output <file>] [--cbom <file>] [--require-pq] [--profile cnsa2]\n");
    return opts.help ? 0 : 2;
  }
  const profileName = opts.profile;
  if (profileName !== undefined && !(PROFILES as readonly string[]).includes(String(profileName))) {
    console.error(`Unknown --profile "${profileName}". Use ${PROFILES.join(", ")}.`);
    return 2;
  }
  const cnsa = profileName === "cnsa2";
  const { targets, errors } = tlsTargets(rest);
  for (const e of errors) console.error(e);
  if (!targets.length) return 2;
  const results = [];
  for (const t of targets) results.push(t.kind === "ssh" ? await checkSshQuick(t, ssh) : await checkTlsQuick(t, hs, undefined, cnsa));
  const profile = cnsa ? checkLiveProfile("cnsa2", results) : undefined;
  const findings = results.flatMap((r) => r.findings);
  const cbom = () => buildCbom(findings, { repo: targets.map((t) => t.label).join(", "), toolVersion: VERSION });
  const format = typeof opts.format === "string" ? opts.format : "text";
  if (!["text", "json", "cyclonedx", "cbom"].includes(format)) {
    console.error(`Unknown --format "${format}". Use text, json or cyclonedx.`);
    return 2;
  }
  const body =
    format === "json"
      ? JSON.stringify({ version: VERSION, results, ...(profile ? { profile } : {}) }, null, 2)
      : format === "cyclonedx" || format === "cbom"
        ? JSON.stringify(cbom(), null, 2)
        : tlsText(results) + (profile ? `\n\n${liveProfileText(profile)}` : "");
  if (typeof opts.output === "string" && opts.output) writeFileSync(opts.output, body + "\n");
  else process.stdout.write(body + "\n");
  if (typeof opts.cbom === "string" && opts.cbom) writeFileSync(opts.cbom, JSON.stringify(cbom(), null, 2) + "\n");
  if (results.every((r) => !r.ok)) return 2;
  if (opts["require-pq"] && results.some((r) => r.ok && r.hybrid !== true)) return 1;
  return 0;
}

/** benthic diff <before> <after>: two encryption inventories, compared. */
export function diffCommand(args: string[]): number {
  const { opts, error } = parseArgs(args);
  if (error) {
    console.error(error);
    return 2;
  }
  const files = args.filter((a, i) => !a.startsWith("--") && !(i > 0 && /^--(format|output|fail-on)$/.test(args[i - 1])));
  if (opts.help || files.length !== 2) {
    console.error("Usage: benthic diff <before.cbom.json> <after.cbom.json> [--format text|json] [--output <file>] [--fail-on added,removed,changed,new-risk]");
    return opts.help ? 0 : 2;
  }
  let before, after;
  try {
    before = readCbom(readFileSync(files[0], "utf8"), files[0]);
    after = readCbom(readFileSync(files[1], "utf8"), files[1]);
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    return 2;
  }
  const d = diffCbom(before, after);
  const risk = newRisk(d, after);
  const format = typeof opts.format === "string" ? opts.format : "text";
  if (format !== "text" && format !== "json") {
    console.error(`Unknown --format "${format}". Use text or json.`);
    return 2;
  }
  const body = format === "json" ? JSON.stringify({ tool: "hard-keel-benthic", version: VERSION, ...d, newRisk: risk }, null, 2) : cbomDiffText(d) + (risk.length ? `\n\nSteps back (new or more places, with a risk to fix): ${risk.join(", ")}` : "");
  if (typeof opts.output === "string" && opts.output) writeFileSync(opts.output, body + "\n");
  else console.log(body);
  const failOn = typeof opts["fail-on"] === "string" ? opts["fail-on"].split(",").map((x) => x.trim()) : [];
  const known = new Set(["added", "removed", "changed", "new-risk", "none"]);
  const bad = failOn.find((x) => !known.has(x));
  if (bad) {
    console.error(`Unknown --fail-on "${bad}". Use added, removed, changed, new-risk or none.`);
    return 2;
  }
  const fails = (failOn.includes("added") && d.added.length > 0) || (failOn.includes("removed") && d.removed.length > 0) || (failOn.includes("changed") && d.changed.length > 0) || (failOn.includes("new-risk") && risk.length > 0);
  return fails ? 1 : 0;
}

export async function run(argv: string[], deps: { send?: Sender; interactive?: boolean; handshake?: HandshakeFn; ssh?: SshFn; cloudRunner?: CloudRunner; pick?: PickFn } = {}): Promise<number> {
  const send = deps.send ?? ((p: Payload) => sendPayload(p));
  const s = loadSettings();
  const [cmd, ...rest] = argv;
  if (cmd === "config") return configCommand(rest, s);
  if (cmd === "prove") return proveCommand(rest[0], s);
  if (cmd === "hosts") return hostsCommand(rest, s);
  if (cmd === "tls") return tlsCommand(rest, deps.handshake, deps.ssh);
  if (cmd === "diff") return diffCommand(rest);
  if (cmd === "license") return licenseCommand(rest);
  if (cmd === "alerts") return alertsCommand(rest);
  if (cmd === "evidence") return evidenceCommand(rest, VERSION, { hs: deps.handshake, ssh: deps.ssh, pick: deps.pick });

  const offline = argv.includes("--offline");
  const sharing = sharingState(s, { offline });
  const jobDeps = {
    offline: sharing === "offline",
    handshake: deps.handshake,
    ssh: deps.ssh,
    image: async (ref: string) => imageScanInput(looksLikeImageRef(ref) ? await loadFromRegistry(ref, { cache: { scanner: VERSION, enabled: true } }) : await loadImage(ref, { scanner: VERSION, enabled: true }), ref),
    evidence: (a: string[]) => evidenceCommand(a, VERSION, { hs: deps.handshake, ssh: deps.ssh }),
  };
  if (cmd === "audit") {
    const out = await auditCommand(rest, VERSION, jobDeps);
    await finishRun(out.facts, out.stateKey, out.state, s, sharing, send);
    return out.code;
  }
  if (cmd === "watch") return watchCommand(rest, VERSION, jobDeps);
  if (cmd === "cloud") {
    const out = await cloudCommand(rest, deps.cloudRunner);
    await finishRun(out.facts, out.stateKey, out.state, s, sharing, send);
    return out.code;
  }
  if (cmd === "map") {
    const { opts, error } = parseArgs(rest);
    const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
    const bad = error ?? checkMapFailOn(str("fail-on"));
    if (bad) {
      console.error(bad);
      return 2;
    }
    if (opts.help) {
      process.stdout.write(HELP);
      return 0;
    }
    const out = await runMap({
      scopePath: str("scope"),
      outDir: str("out") ?? "benthic-map",
      cwd: process.cwd(),
      version: VERSION,
      settings: s,
      sharingOn: sharing === "on",
      interactive: deps.interactive ?? Boolean(process.stdin.isTTY),
      patches: { dir: str("patch-data"), offline: sharing === "offline" },
    });
    await finishRun(out.facts, out.stateKey, out.state, s, sharing, send);
    if (str("fail-on") === "broken" && out.report && out.report.findings.some((f) => f.tier === 1 && countsInGrade(f))) return 1;
    return out.code;
  }

  if (cmd === "recheck") {
    const { opts, error } = parseArgs(rest);
    const str = (k: string) => (typeof opts[k] === "string" ? (opts[k] as string) : undefined);
    const fail = str("fail-on");
    if (error || (fail && fail !== "open")) {
      console.error(error ?? `Unknown --fail-on "${fail}". Use open.`);
      return 2;
    }
    if (opts.help) {
      process.stdout.write(HELP);
      return 0;
    }
    const outDir = str("out") ?? "benthic-map";
    const r = await runRecheck({ outDir, cwd: process.cwd(), version: VERSION, settings: s, patches: { dir: str("patch-data"), offline: sharing === "offline" } });
    if (!r) {
      console.error(`There is no earlier run in ${outDir} to compare with. Run benthic map first, from the same folder.`);
      return 2;
    }
    process.stdout.write(str("format") === "json" ? readFileSync(join(outDir, "recheck.json"), "utf8") : recheckText(r.recheck, r) + `\n\nThe full list is in ${join(outDir, "recheck.json")}. Benthic changed nothing.\n`);
    return fail === "open" && r.recheck.results.some((x) => x.outcome === "open" || x.outcome === "waiting") ? 1 : 0;
  }

  if (cmd === "image") {
    const { opts, dir, error } = parseArgs(rest);
    if (error) {
      console.error(error);
      return 2;
    }
    if (opts.help || !rest.length) {
      process.stdout.write(HELP);
      return rest.length ? 0 : 2;
    }
    let input: ImageScanInput;
    try {
      const cache = { scanner: VERSION, enabled: opts["no-cache"] !== true };
      const img = looksLikeImageRef(dir) ? await loadFromRegistry(dir, { platform: typeof opts.platform === "string" ? opts.platform : undefined, cache }) : await loadImage(dir, cache);
      input = imageScanInput(img, dir);
    } catch (e) {
      console.error(e instanceof Error ? e.message : String(e));
      return 2;
    }
    const r = scanCommand(rest, input);
    await finishRun(r.facts, r.stateKey, r.state, s, sharing, send);
    return r.code;
  }

  const r = scanCommand(argv);
  await finishRun(r.facts, r.stateKey, r.state, s, sharing, send);
  return r.code;
}

const invoked = process.argv[1] ?? "";
if (/cli\.(ts|js)$/.test(invoked) || /(benthic|quantum-scan)$/.test(invoked)) {
  const notice = startUpdateNotice({ current: VERSION, argv: process.argv.slice(2) });
  run(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
      return notice.finish();
    },
    (e) => {
      console.error(e instanceof Error ? e.message : e);
      process.exitCode = 2;
      return notice.finish();
    },
  );
}
