// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic evidence: the folder scan, live TLS and SSH checks of the hosts the scope names, and a
// saved cloud check, written as one cryptographic inventory for a compliance review. Sends nothing to
// Hard Keel.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { skippedLine, walkFolder } from "./walk.js";
import { scanFiles } from "./scan.js";
import { liveSsh, liveTarget, liveTls } from "./evidence-live.js";
import { buildEvidence, evidenceCsv, evidenceMarkdown, gitState, manifest, parseScope, RULES_UPDATED, rulesDigest, ScopeError, sha256 } from "./evidence.js";
import { MAX_TLS_TARGETS } from "./tls-check.js";
export const EVIDENCE_HELP = `Usage: benthic evidence [folder] [options]

Writes a cryptographic inventory for a compliance review (PCI DSS 12.3.3 and the like):
every protocol, cipher suite and algorithm in use, strong ones included, with purpose,
system, viability and its source, a review record, a plan for when an algorithm breaks
and the hashes to prove the files weren't changed. No grade. Sends nothing to Hard Keel.

Options:
  --scope <file>      Which folders, hosts and cloud targets belong to which system, and
                      whether each handles cardholder data (JSON or YAML). Never read from
                      the scanned folder by itself. Without it, everything counts as in scope
  --cloud <file>      A saved "benthic cloud --format json" result to include
  --baseline <file>   crypto-inventory.json from the last review, to list what changed
  --out <folder>      Where to write the pack (default: crypto-inventory)
  --name <name>       Title for the pack (default: the scope's name or the folder)
  --no-live           Skip the live TLS and SSH checks of the scope's hosts
  --fail-on weak      Exit with 1 when anything in scope is rated weak (default: none)

Scope file example (YAML):
  name: Payments
  systems:
    - name: Checkout API
      cardholderData: true
      paths: [services/checkout/, infra/checkout/**]
      hosts: [pay.example.com, ssh://bastion.example.com]
      cloud: ["123456789012"]
    - name: Marketing site
      cardholderData: false
      paths: [web/]
`;
const FLAGS = new Set(["help", "no-live", "offline", "quiet"]);
const VALUES = new Set(["scope", "cloud", "baseline", "out", "name", "fail-on"]);
export async function evidenceCommand(argv, version, deps = {}) {
    const opts = {};
    const rest = [];
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (!a.startsWith("--")) {
            rest.push(a);
            continue;
        }
        const eq = a.indexOf("=");
        const k = eq < 0 ? a.slice(2) : a.slice(2, eq);
        if (FLAGS.has(k))
            opts[k] = true;
        else if (!VALUES.has(k)) {
            console.error(`Unknown option --${k}. Run benthic evidence --help for the list.`);
            return 2;
        }
        else if (eq >= 0)
            opts[k] = a.slice(eq + 1);
        else if (i + 1 < argv.length && !argv[i + 1].startsWith("--"))
            opts[k] = argv[++i];
        else {
            console.error(`--${k} needs a value.`);
            return 2;
        }
    }
    if (opts.help) {
        process.stdout.write(EVIDENCE_HELP);
        return 0;
    }
    if (rest.length > 1) {
        console.error("Give one folder to scan.");
        return 2;
    }
    const str = (k) => (typeof opts[k] === "string" ? opts[k] : undefined);
    const failOn = str("fail-on") ?? "none";
    if (failOn !== "weak" && failOn !== "none") {
        console.error(`Unknown --fail-on "${failOn}". Use weak or none.`);
        return 2;
    }
    const dir = rest[0] ?? ".";
    if (!existsSync(dir)) {
        console.error(`Can't find the folder ${dir}.`);
        return 2;
    }
    const read = (file, what) => {
        try {
            return readFileSync(file, "utf8");
        }
        catch {
            console.error(`Can't read the ${what} ${file}.`);
            return null;
        }
    };
    let scope = null;
    let scopeText;
    const scopePath = str("scope");
    if (scopePath) {
        const t = read(scopePath, "scope file");
        if (t === null)
            return 2;
        try {
            scope = parseScope(t, scopePath);
        }
        catch (e) {
            console.error(e instanceof Error ? e.message : String(e));
            return 2;
        }
        scopeText = t;
        const inside = relative(resolve(dir), resolve(scopePath));
        if (!inside.startsWith("..") && !inside.startsWith("/") && !/^[a-zA-Z]:/.test(inside)) {
            console.error("Note: the scope file is inside the folder being scanned, so a change to that folder can change what counts as in scope. Keep it elsewhere, or protect it with code review.");
        }
    }
    else
        console.error("No --scope file: everything scanned counts as in scope, and no hosts are checked live.");
    let cloud;
    let cloudText;
    if (str("cloud")) {
        const t = read(str("cloud"), "cloud result");
        if (t === null)
            return 2;
        try {
            cloud = JSON.parse(t);
        }
        catch {
            console.error(`${str("cloud")} isn't JSON. Save it with benthic cloud --format json --output <file>.`);
            return 2;
        }
        cloudText = t;
    }
    let previous;
    let baselineText;
    if (str("baseline")) {
        const t = read(str("baseline"), "baseline");
        if (t === null)
            return 2;
        try {
            previous = JSON.parse(t);
        }
        catch {
            console.error(`${str("baseline")} isn't JSON. Use the crypto-inventory.json from the last review.`);
            return 2;
        }
        baselineText = t;
    }
    // The scope decides what's in, so nothing in the scanned folder can quietly hide a finding:
    // .benthic-ignore and .benthic.yml are not read here.
    let files;
    let unreadable;
    try {
        ({ files, unreadable } = walkFolder(dir));
    }
    catch (e) {
        console.error(e instanceof Error ? e.message : String(e));
        return 2;
    }
    // A path that can't be read is skipped and named in the pack, never left out silently.
    if (unreadable.length)
        console.error(skippedLine(unreadable));
    const scanned = scanFiles(files);
    const live = { uses: [], certs: [], errors: [] };
    const liveHosts = [];
    let handshakes = 0;
    if (scope && opts["no-live"] !== true) {
        const targets = scope.systems.flatMap((s) => s.hosts.map((h) => liveTarget(h, s.name)));
        for (const t of targets)
            if ("error" in t)
                live.errors.push({ target: "scope file", message: t.error });
        const ok = targets.filter((t) => !("error" in t));
        if (ok.length > MAX_TLS_TARGETS) {
            console.error(`The scope names ${ok.length} hosts; the live check takes at most ${MAX_TLS_TARGETS} at a time. Split the scope or use --no-live.`);
            return 2;
        }
        for (const t of ok) {
            process.stderr.write(`Checking ${t.ssh ? "SSH" : "TLS"} on ${t.host}:${t.port}, read-only...\n`);
            const r = t.ssh ? await liveSsh(t, deps) : await liveTls(t, deps);
            live.uses.push(...r.uses);
            live.certs.push(...r.certs);
            live.errors.push(...r.errors);
            handshakes += r.handshakes;
            liveHosts.push(`${t.host}:${t.port}`);
        }
    }
    const git = gitState(dir);
    const quote = (s) => (/^[A-Za-z0-9_./:=@,+-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);
    const title = str("name") ?? scope?.name ?? (resolve(dir).split(/[\\/]/).pop() || dir);
    let pack;
    try {
        pack = buildEvidence({
            scanned,
            findings: scanned.findings,
            scope,
            live,
            cloud,
            previous,
            title,
            unreadable,
            provenance: {
                tool: "Hard Keel Benthic",
                version,
                rulesUpdated: RULES_UPDATED,
                rulesDigest: rulesDigest(),
                folder: resolve(dir).split(/[\\/]/).pop() || dir,
                ...git,
                ...(scopePath ? { scopeFile: scopePath, scopeSha256: sha256(scopeText) } : {}),
                ...(str("cloud") ? { cloudFile: str("cloud"), cloudSha256: sha256(cloudText) } : {}),
                ...(str("baseline") ? { baselineFile: str("baseline"), baselineSha256: sha256(baselineText) } : {}),
                liveHosts,
                handshakes,
                createdAt: new Date().toISOString(),
                command: ["benthic", "evidence", ...argv].map(quote).join(" "),
            },
        });
    }
    catch (e) {
        console.error(e instanceof ScopeError ? e.message : e instanceof Error ? e.message : String(e));
        return 2;
    }
    const out = str("out") ?? "crypto-inventory";
    mkdirSync(out, { recursive: true });
    const docs = [
        { name: "crypto-inventory.md", body: evidenceMarkdown(pack) + "\n" },
        { name: "crypto-inventory.csv", body: evidenceCsv(pack) },
        { name: "crypto-inventory.json", body: JSON.stringify(pack, null, 2) + "\n" },
    ];
    for (const d of docs)
        writeFileSync(join(out, d.name), d.body);
    writeFileSync(join(out, "manifest.sha256"), manifest(docs));
    const inScope = pack.rows.filter((r) => r.inScope);
    const weak = inScope.filter((r) => r.strength === "weak").length;
    console.log(`${inScope.length} item${inScope.length === 1 ? "" : "s"} in scope (${weak} weak), ${pack.rows.length - inScope.length} outside it, ${pack.certificates.length} certificate${pack.certificates.length === 1 ? "" : "s"}. Wrote ${join(out, "crypto-inventory.md")}, .csv, .json and manifest.sha256.`);
    for (const e of live.errors)
        console.error(`Couldn't check ${e.target}: ${e.message}`);
    return failOn === "weak" && weak > 0 ? 1 : 0;
}
