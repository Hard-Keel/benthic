// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Core scanner: runs crypto and secret rules over file contents.
import { ALGORITHMS, CRYPTO_RULES, curveIn, langFor } from "./rules.js";
import { KEYCLOAK_FINDING, KEYCLOAK_FIX_OUTSIDE, setsOutsideProvider } from "./keycloak.js";
import { findPem } from "./der.js";
import { findLibraries } from "./deps.js";
import { COMMENT_LINE, blankRegexLiterals, stripTrailingComment } from "./comments.js";
import { fileConstants, statementAt, substitute, unaliasPython } from "./structure.js";
import { goModules, projectContext } from "./project.js";
import { scanInfra } from "./infra.js";
import { PLANTED_FINDING, wpUploadedProgram } from "./wpplugins.js";
import { findAgentSigns, isAgentFile } from "./agent-files.js";
import { LIVEWIRE_FINDING, livewireFix, livewireInLock, livewireLacksFix, livewireTitle, readsComposerLock, usesPaging } from "./livewire.js";
import { findPoisoned, isLockFile, POISONED_FINDING, readsPoisoned } from "./poisoned.js";
import { MAILCOW_FINDING, webmailOff } from "./mailcow.js";
import { findUitars, readsUitars } from "./uitars.js";
import { findOpenVite, readsVite, VITE_FINDING, viteFix, viteTitle } from "./vite.js";
import { findServerSigns, SCRIPT_PAGE, WEB_CONFIG } from "./web-shell.js";
import { entropy, findEnvPairSecret, findSecrets, GENERIC_RULES, mask, PROVIDER_RULES, redactSecrets, rulesForPath } from "./secrets.js";
import { findPqc } from "./pqc.js";
import { findInventory, uncountedHash } from "./inventory.js";
import { findProtocols } from "./protocols.js";
import { communityRulesFor } from "./community.js";
import { LOCALE_PATH, inDetectionTable, inProse, isTranslationFile } from "./prose.js";
import { couldMatch, runEnd } from "./prefilter.js";
const MAX_LINE = 2000;
const TYPES_FILE = /\.d\.[cm]?ts$/;
const DOC_FILE = /\.(md|mdx|rst|txt|html?|adoc)$/i;
// Test code is full of throwaway keys and passwords, including fakes in real token formats, so no secret counts there.
export const TEST_PATH = /(^|\/)(tests?|suites|__tests__|__snapshots__|testdata|test-data|testing|test[-_]?(?:utils?|helpers?|support|env|suite|fixtures?|resources?|data)|e2e[-_][a-z0-9_-]+|[a-z0-9_-]+[-_]tests?|(?!(?:la|con|at|pro|de)test\/)[a-z0-9]+test|fixtures?|spec|specs|mocks?|e2e|integration[-_]?tests?|vectors|test[-_]?vectors|[a-z0-9_]+_vectors)\/|(^|\/)src\/it\/|(_test\.go|_test\.py|\.(test|spec)\.[cm]?[jt]sx?)$|(^|\/)test[-_][^/]*$|(^|\/)testing[-_]?utils?\.[a-z]+$|(^|\/)fixtures?\.[cm]?[jt]sx?$|^integration\//i;
// Example and tutorial code, which is documentation in code form.
// Translation files: "password" and "token" there are labels shown to people.
export { LOCALE_PATH } from "./prose.js";
// Example settings files (.env.example), API specs and docs-site configs (public search keys).
export const EXAMPLE_FILE = /\.(example|sample|template|tmpl|dist)$|(^|\/)\.env\.(example|sample|template)|(^|\/)(openapi|swagger)[^/]*\.(ya?ml|json)$|(^|\/)docusaurus\.config\.[cm]?[jt]s$|\.stories\.[cm]?[jt]sx?$|(^|\/)\.secrets\.baseline$/i;
export const EXAMPLE_PATH = /(^|\/)(docs?_src|docs?|examples?|samples?|tutorials?)\//i;
const LOOSE_SECRET_RULES = new Set(["private-key", "db-url-password", "connection-string-password", ...GENERIC_RULES]);
const LONG_LINE_SECRET_RULES = new Set(["private-key", ...PROVIDER_RULES]);
const SKIP_PATH = /(^|\/)(node_modules|vendor|dist|build|\.git|__pycache__|\.venv|venv|target)\//;
const SKIP_FILE = /(\.min\.js|\.map|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|\.lock)$/;
// A settings key that lists what is NOT allowed: a line there forbids an algorithm, it doesn't use it.
const DENY_KEY = /(^|[^a-z])(deny|denied|disallow|disallowed|forbid|forbidden|block|blocked|blocklist|blacklist|reject|rejected|exclude|excluded|ban|banned|disable|disabled|unsupported|weak|deprecated|not_allowed)([^a-z]|$)/;
/** Whether a config line's key (the text before its first : or =) names a deny list. */
export function deniesOnLine(line) {
    const key = line.split(/[:=]/)[0].replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase();
    return DENY_KEY.test(key);
}
/** CycloneDX and SARIF documents, including this tool's own output: they list algorithms, they don't use them. */
export function isInventoryDocument(path, content) {
    if (!/\.(json|sarif|cdx|xml)$/i.test(path))
        return false;
    const head = content.slice(0, 4096);
    return /"bomFormat"\s*:\s*"CycloneDX"|<bom\s[^>]*xmlns="http:\/\/cyclonedx\.org|"\$schema"\s*:\s*"[^"]*sarif[^"]*"|"version"\s*:\s*"2\.1\.0"[\s\S]{0,400}"runs"\s*:/.test(head);
}
export function shouldScan(path) {
    if (SKIP_PATH.test(path) || SKIP_FILE.test(path))
        return false;
    return true;
}
/** A lock file outside the folders packages are unpacked into. Read for poisoned releases alone (poisoned.ts). */
export function readsLock(path) {
    return isLockFile(path) && !SKIP_PATH.test(path);
}
function poisonedIn(path, lines, code) {
    return findPoisoned(path, code).map((p) => ({
        kind: "config", ruleId: "poisoned-ai-package", title: p.title, algorithm: POISONED_FINDING, primitive: "setting", risk: "exposed", severity: p.severity,
        file: path, line: lines[p.index].no, snippet: trimSnippet(lines[p.index].text), fix: p.fix,
    }));
}
/** A source line for output: secrets masked first, then shortened, so a cut can't leave part of a secret showing. */
export function trimSnippet(line) {
    const t = redactSecrets(line).trim();
    return t.length > 160 ? `${t.slice(0, 157)}...` : t;
}
/**
 * Scan one file.
 * @param onlyLines if given, only report findings on these 1-based line numbers
 *                  (used for pull requests: only what the change added).
 */
export function scanFile(path, content, onlyLines, ctx = {}) {
    // A program in WordPress's uploads folder can carry zero bytes to pass for a picture (wpplugins.ts). Anything else with them is binary.
    if (content.includes("\u0000") && wpUploadedProgram(path))
        content = content.replace(/\u0000/g, " ");
    if (content.includes("\u0000") || isInventoryDocument(path, content))
        return []; // binary, or a CBOM or SARIF report
    const lines = content.split(/\r?\n/).map((text, i) => ({ no: i + 1, text }));
    // Scan the whole file so settings see their surrounding block, then keep only the lines asked for.
    const findings = scanLines(path, lines, ctx);
    return onlyLines ? findings.filter((f) => onlyLines.has(f.line)) : findings;
}
/** Scan the lines a pull request added, straight from GitHub's patch text. No file download needed. */
export function scanPatch(path, patch) {
    return scanLines(path, patchAddedLines(patch));
}
/** Each line as code (no comment after it, no regular expression literal in it) and the file's constants. */
export function prepareLines(path, lines) {
    const lang = langFor(path);
    let codeLines = lines.map((l) => (l.text.length > MAX_LINE || COMMENT_LINE.test(l.text) ? "" : blankRegexLiterals(stripTrailingComment(l.text, path), path)));
    if (lang === "python")
        codeLines = unaliasPython(codeLines);
    const consts = TYPES_FILE.test(path) || TEST_PATH.test(path) ? new Map() : fileConstants(path, codeLines);
    return { codeLines, consts };
}
/** Worse first: broken today before quantum-breakable, then the smaller key. */
function worse(a, b) {
    const r = (f) => (f.risk === "weak-now" ? 0 : 1);
    if (r(a) !== r(b))
        return r(a) < r(b);
    return (a.keySize ?? Infinity) < (b.keySize ?? Infinity);
}
function viaOf(path, used) {
    const out = [];
    for (const u of used) {
        const steps = u.via ?? (u.name ? [{ file: path, line: u.line, note: `${u.name} = ${u.value}` }] : []);
        for (const s of steps)
            if (!out.some((o) => o.file === s.file && o.line === s.line))
                out.push(s);
    }
    return out;
}
export function scanLines(path, lines, ctx = {}) {
    if (readsLock(path))
        return poisonedIn(path, lines, lines.map((l) => l.text));
    if (!shouldScan(path))
        return [];
    const lang = langFor(path);
    // What the path says about the file, asked once and not again for every line.
    const isTest = TEST_PATH.test(path);
    const isTypes = TYPES_FILE.test(path);
    const isDoc = DOC_FILE.test(path);
    const isLocale = LOCALE_PATH.test(path);
    const inExamples = EXAMPLE_PATH.test(path);
    const isExample = EXAMPLE_FILE.test(path);
    const rules = [...CRYPTO_RULES.filter((r) => r.langs.includes("any") || (lang !== null && r.langs.includes(lang))), ...communityRulesFor(path)];
    const findings = [];
    const prep = ctx.prepared ?? prepareLines(path, lines);
    const codeLines = prep.codeLines;
    const importBlock = importBlockLines(lang, codeLines);
    // This file's constants, and the ones it imports from other files (its own win on a clash).
    const consts = ctx.project?.imported.size && !isTest && !isTypes ? new Map([...ctx.project.imported, ...prep.consts]) : prep.consts;
    const scopes = isTest ? [] : (ctx.project?.params ?? []);
    const yaml = /\.ya?ml$/i.test(path);
    // A translation catalog is text shown to people: it names algorithms, it doesn't use them.
    const catalog = isTranslationFile(path, lines.map((l) => l.text));
    // Findings that came from a filled-in constant or a joined call, and what they rest on.
    const derived = new Map();
    // MD5 and SHA-1 uses left out of the findings, one per line and algorithm, for the inventory.
    // One seen only by reading a call over several lines waits until the end: the line that names it usually reports it itself.
    const uncounted = new Map();
    let joined;
    const notCounted = (algorithm, use, idx) => {
        const key = `${lines[idx].no}:${algorithm}`;
        const was = uncounted.get(key);
        if (!ctx.onUncountedHash || (was && !(was.span && !joined)))
            return;
        uncounted.set(key, { algorithm: algorithm, use, line: lines[idx].no, ...(joined ? { span: joined } : {}) });
    };
    /** Run the encryption rules over one piece of code, reported at lines[idx]. */
    const matchCrypto = (code, raw, idx, among = rules) => {
        const out = [];
        for (const rule of among) {
            // One line can name two algorithms through the same rule: {"default": "ES256", "legacy": "RS256"}.
            const seen = new Set();
            // A rule that names the text it needs is skipped, without running its pattern, on a line that has none of it.
            if (rule.needs && !rule.needs.some((n) => code.includes(n)))
                continue;
            for (const m of matchesOf(code, rule.pattern)) {
                const algorithm = typeof rule.algorithm === "string" ? rule.algorithm : rule.algorithm(m, { lines: codeLines, idx });
                if (!algorithm || seen.has(algorithm))
                    continue;
                // A sentence that names it ("Your files are protected with ML-KEM-768") doesn't use it.
                if (inProse(code, m.index ?? 0, (m.index ?? 0) + m[0].length, path))
                    continue;
                seen.add(algorithm);
                const info = ALGORITHMS[algorithm];
                if (!info)
                    continue;
                // Python's usedforsecurity=False marks a hash that is only a checksum.
                if (info.primitive === "hash" && /usedforsecurity\s*=\s*False/.test(code + raw)) {
                    notCounted(algorithm, "checksum", idx);
                    continue;
                }
                // MD5 and SHA-1 are mostly used for checksums, cache keys and ETags, which are fine.
                // Only flag them where the code around them is about passwords, signing, tokens and the like.
                // The rest still go in the inventory, so no use of either is dropped without a trace.
                if (algorithm === "MD5" || algorithm === "SHA-1") {
                    const use = weakHashUse(raw, lines, idx);
                    if (use !== "security") {
                        notCounted(algorithm, use, idx);
                        continue;
                    }
                }
                let keySize;
                if (rule.keySize) {
                    const k = code.match(rule.keySize);
                    if (k)
                        keySize = Number(k[1]);
                }
                const detail = rule.detail?.(m) ?? {};
                if (keySize === undefined && detail.keySize)
                    keySize = detail.keySize;
                let curve = detail.curve;
                if (!curve && /^(EC|ECDSA|ECDH)$/.test(algorithm))
                    curve = /\.(sol|vy)$/i.test(path) ? "secp256k1" : curveIn(code);
                out.push(withKeySize({
                    kind: "crypto",
                    ruleId: rule.id,
                    title: `${algorithm} is ${info.risk === "weak-now" ? "weak today" : "breakable by quantum computers"}`,
                    algorithm,
                    primitive: info.primitive,
                    risk: info.risk,
                    severity: info.severity,
                    file: path,
                    line: lines[idx].no,
                    snippet: trimSnippet(raw),
                    fix: info.fix,
                    keySize,
                    ...(curve ? { curve } : {}),
                    ...(detail.hash ? { hash: detail.hash } : {}),
                }));
            }
        }
        return out;
    };
    /** Keep a finding from a filled-in constant or a joined call, unless the line already says it. */
    const addDerived = (f, how) => {
        const same = findings.find((x) => x.kind === "crypto" && x.line === f.line && x.algorithm === f.algorithm);
        if (same) {
            refine(same, f);
            return;
        }
        findings.push(f);
        derived.set(f, how);
    };
    /** Findings from a filled-in line, each with what it rests on. */
    const fromSub = (text, raw, idx, used, span) => {
        joined = span;
        const found = matchCrypto(text, raw, idx);
        joined = undefined;
        for (const f of found) {
            const via = viaOf(path, used);
            if (via.length)
                f.via = via;
            addDerived(f, { from: used.filter((u) => !u.file).map((u) => u.line), ...(span ? { span } : {}), sources: via.filter((v) => v.file !== path || used.some((u) => u.file)) });
        }
    };
    // The rules worth trying on the lines up to runStop, for the code and for secrets.
    const rawLines = lines.map((l) => (l.text.length > MAX_LINE ? "" : l.text));
    let runStop = 0;
    let codeRules = rules;
    let secretRules = [];
    for (let idx = 0; idx < lines.length; idx++) {
        const { no: lineNo, text: raw } = lines[idx];
        if (idx >= runStop) {
            runStop = runEnd(rawLines, idx);
            codeRules = couldMatch(rules, codeLines.slice(idx, runStop).join("\n"));
            secretRules = couldMatch(rulesForPath(path), rawLines.slice(idx, runStop).join("\n"));
        }
        // A very long line (minified code, a one-line JSON key file) is only checked for a service's own token formats and private keys.
        const longLine = raw.length > MAX_LINE;
        // Secrets: every text file.
        const hits = longLine ? findSecrets(raw, path, LONG_LINE_SECRET_RULES) : findSecrets(raw, path, undefined, secretRules);
        // A container env entry in YAML: the name is on the line above its value.
        if (yaml && !hits.length && !longLine && idx > 0 && /^\s*value:/.test(raw))
            hits.push(...findEnvPairSecret(lines[idx - 1].text, raw));
        for (const hit of hits) {
            // A private-key header only counts when real key material follows it (docs often show "XXXX").
            if (hit.rule.id === "private-key" && !hasKeyMaterial(raw, lines[idx + 1]))
                continue;
            // Docs are full of example passwords; only specific token formats count there.
            if (GENERIC_RULES.has(hit.rule.id) && (isDoc || isLocale || isTypes || COMMENT_LINE.test(raw)))
                continue;
            if ((hit.rule.id === "db-url-password" || hit.rule.id === "connection-string-password") && isDoc)
                continue;
            // Test code is full of throwaway passwords and keys, but a service's own live token format counts there too.
            if (isTest && !(PROVIDER_RULES.has(hit.rule.id) && looksLive(hit.value)))
                continue;
            if (LOOSE_SECRET_RULES.has(hit.rule.id) && (inExamples || isExample || isDoc))
                continue;
            findings.push({
                kind: "secret",
                ruleId: hit.rule.id,
                title: `${hit.rule.name} committed to the repository`,
                algorithm: hit.rule.name,
                primitive: "credential",
                risk: "secret",
                severity: "critical",
                file: path,
                line: lineNo,
                snippet: trimSnippet(raw.split(hit.value).join(mask(hit.value))),
                fix: "Revoke it and issue a new one, then load it from a secret store. Deleting it from the code leaves it in git history.",
            });
        }
        if (longLine)
            continue;
        // Crypto: language-scoped rules. Type declarations and comments describe code; they don't run it.
        if (isTypes || COMMENT_LINE.test(raw))
            continue;
        // In settings, a deny list names what is turned off.
        if ((lang === "config" || lang === "any") && deniesOnLine(raw))
            continue;
        // Encryption in test code is not what ships, so it stays out of the inventory and the check.
        if (isTest)
            continue;
        if (catalog)
            continue;
        // A comment after the code describes it, and a regular expression only names an algorithm.
        const code = codeLines[idx];
        if (!code.trim())
            continue;
        // An import names a module; the code that uses it is what counts.
        if (importBlock.has(idx) || (lang && IMPORT_LINE[lang]?.test(code)))
            continue;
        // A detection rule or a finding record: { id: "ecdh", name: "ECDH", severity: "high" } looks for ECDH.
        if (inDetectionTable(codeLines, idx))
            continue;
        const direct = matchCrypto(code, raw, idx, codeRules);
        findings.push(...direct);
        // The same line with the file's constants filled in: key_size=KEY_BITS, getInstance(TRANSFORM).
        const sub = substitute(code, consts);
        if (sub)
            fromSub(sub.text, raw, idx, sub.used);
        // A call that runs over several lines, read as one.
        const st = statementAt(codeLines, idx);
        const span = st && lines[st.lastIdx].no - lineNo === st.lastIdx - idx ? [lineNo, lines[st.lastIdx].no] : undefined;
        // A call over several lines is read as one, unless part of it is a detection rule or finding record.
        if (st && span && !codeLines.slice(idx, st.lastIdx + 1).some((_, k) => inDetectionTable(codeLines, idx + k))) {
            const s2 = substitute(st.text, consts);
            fromSub(s2 ? s2.text : st.text, raw, idx, s2 ? s2.used : [], span);
        }
        // Inside a function: the values its callers pass in, worst first.
        const scope = scopes.length ? innermost(scopes, idx) : undefined;
        if (scope) {
            const texts = st && span ? [code, st.text] : [code];
            const names = [...scope.values.keys()].filter((n) => texts.some((t) => new RegExp(`(?<![\\w$.])${n.replace(/\$/g, "\\$")}(?![\\w$])`).test(t)));
            if (names.length) {
                const best = new Map();
                for (const combo of combos(names.map((n) => scope.values.get(n).map((k) => ({ ...k, name: n }))))) {
                    const map = new Map(consts);
                    for (const k of combo)
                        map.set(k.name, k);
                    texts.forEach((t, ti) => {
                        const s3 = substitute(t, map);
                        if (!s3 || !s3.used.some((u) => combo.includes(u)))
                            return;
                        joined = ti === 1 ? span : undefined;
                        const found = matchCrypto(s3.text, raw, idx);
                        joined = undefined;
                        for (const f of found) {
                            const was = best.get(f.algorithm);
                            if (!was || worse(f, was.f))
                                best.set(f.algorithm, { f, used: s3.used, ...(ti === 1 ? { span } : {}) });
                        }
                    });
                }
                for (const { f, used, span: sp } of best.values()) {
                    const via = viaOf(path, used);
                    if (via.length)
                        f.via = via;
                    addDerived(f, { from: used.filter((u) => !u.file).map((u) => u.line), ...(sp ? { span: sp } : {}), sources: via });
                }
            }
        }
    }
    if (ctx.onUncountedHash) {
        const all = [...uncounted.values()];
        for (const u of all) {
            // A use read from a joined call is dropped when a line inside the call already lists the same algorithm.
            if (u.span && all.some((o) => o !== u && o.algorithm === u.algorithm && o.line > u.span[0] && o.line <= u.span[1]))
                continue;
            // ...or when that line is a finding.
            if (u.span && findings.some((f) => f.kind === "crypto" && f.algorithm === u.algorithm && f.line >= u.span[0] && f.line <= u.span[1]))
                continue;
            if (findings.some((f) => f.kind === "crypto" && f.algorithm === u.algorithm && f.line === u.line))
                continue;
            ctx.onUncountedHash(uncountedHash(u.algorithm, u.use, path, u.line));
        }
    }
    settleDerived(findings, derived);
    if (ctx.onDerived)
        for (const [f, how] of derived)
            if (how.sources?.length && findings.includes(f))
                ctx.onDerived(f, how.sources);
    // Certificates and public keys committed as PEM, read for their real algorithm and size.
    if (!isTest && !inExamples && !isExample && !isDoc)
        findings.push(...findPem(path, lines).findings);
    joinJwk(findings, lang, lines);
    // Infrastructure config: test fixtures and examples are written to be wrong or to show options.
    if (!isTest && !inExamples) {
        findings.push(...scanInfra(path, lines));
        // A page left behind by an attacker, or a setting that makes odd files run. Read across lines, and
        // reported at the real line number when only a change's lines are here.
        // A planted page in a folder where WordPress keeps files is already named by its own check, with its own advice.
        if ((SCRIPT_PAGE.test(path) || WEB_CONFIG.test(path)) && !findings.some((f) => f.algorithm === PLANTED_FINDING && f.severity === "critical")) {
            for (const f of findServerSigns(path, lines.map((l) => l.text).join("\n"))) {
                const at = lines[f.line - 1];
                findings.push({ ...f, line: at?.no ?? f.line, snippet: trimSnippet(at?.text ?? "") });
            }
        }
    }
    // Files that make an AI assistant or an editor run something. A worm plants them in any folder, so test and
    // example folders count too. Reported at the real line number when only a change's lines are here.
    if (isAgentFile(path)) {
        for (const f of findAgentSigns(path, lines.map((l) => l.text).join("\n"))) {
            const at = lines[f.line - 1];
            findings.push({ ...f, line: at?.no ?? f.line, snippet: trimSnippet(at?.text ?? "") });
        }
    }
    // An AI package at a release an intruder published. A test or example folder installs it just the same.
    if (readsPoisoned(path))
        findings.push(...poisonedIn(path, lines, codeLines));
    // Every snippet shown anywhere, whatever kind of finding it belongs to, has its secrets masked.
    for (const f of findings) {
        if (f.snippet)
            f.snippet = redactSecrets(f.snippet);
        if (f.via)
            for (const v of f.via)
                if (v.note)
                    v.note = redactSecrets(v.note);
    }
    return dedupe(oneSecretPerValue(findings));
}
/**
 * One leaked value counts once. The settings checks and the name-and-value rules can both report the
 * same line; where a more specific finding names it (a service's token, a Kubernetes Secret), the
 * general "Hardcoded secret" on that line goes.
 */
function oneSecretPerValue(findings) {
    const specific = new Set(findings.filter((f) => f.kind === "secret" && f.algorithm !== "Hardcoded secret").map((f) => f.line));
    return specific.size ? findings.filter((f) => !(f.kind === "secret" && f.algorithm === "Hardcoded secret" && specific.has(f.line))) : findings;
}
const IMPORT_LINE = {
    python: /^\s*(?:from\s+[\w.]+\s+)?import\s+[\w.*(]/,
    java: /^\s*import\s+(?:static\s+)?[\w.*]+\s*;?\s*$/,
    go: /^\s*import\s+(?:[\w.]+\s+)?"[\w./-]+"\s*$/,
};
/** The lines inside Go's import ( ... ) blocks and Python's from x import ( ... ). */
function importBlockLines(lang, code) {
    const out = new Set();
    const open = lang === "go" ? /^\s*import\s*\(\s*$/ : lang === "python" ? /^\s*from\s+[\w.]+\s+import\s*\(\s*$/ : null;
    if (!open)
        return out;
    for (let i = 0; i < code.length; i++) {
        if (!open.test(code[i]))
            continue;
        for (let j = i + 1; j < code.length && !/^\s*\)/.test(code[j]); j++)
            out.add(j);
    }
    return out;
}
const GLOBAL = new WeakMap();
/** Every match of a pattern on a line, at most four. */
function matchesOf(text, pattern) {
    const first = text.match(pattern);
    if (!first)
        return [];
    let g = GLOBAL.get(pattern);
    if (!g)
        GLOBAL.set(pattern, (g = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g")));
    const out = [first];
    g.lastIndex = (first.index ?? 0) + Math.max(1, first[0].length);
    for (let m = g.exec(text); m; m = g.exec(text)) {
        if (m[0].length === 0)
            g.lastIndex++;
        out.push(m);
        if (out.length === 4)
            break;
    }
    return out;
}
function innermost(scopes, idx) {
    let best;
    for (const s of scopes)
        if (s.start <= idx && idx <= s.end && (!best || s.end - s.start < best.end - best.start))
            best = s;
    return best;
}
/** Every way to pick one value per parameter, at most 16. */
function combos(lists) {
    let out = [[]];
    for (const l of lists) {
        const next = [];
        for (const c of out)
            for (const k of l)
                if (next.length < 16)
                    next.push([...c, k]);
        out = next;
    }
    return out;
}
/** An RSA key or a classic Diffie-Hellman group under 2048 bits is weak today, not only later. */
function withKeySize(f) {
    if (f.keySize !== undefined && f.algorithm.startsWith("RSA") && f.keySize < 2048) {
        f.title = `RSA-${f.keySize} is weak today and breakable by quantum computers`;
        f.severity = "high";
        f.risk = "weak-now";
        f.fix = "Use 3072-bit keys or larger now, then plan the move to post-quantum methods.";
    }
    if (f.keySize !== undefined && f.algorithm === "DH" && f.keySize < 2048) {
        f.title = `Diffie-Hellman in a ${f.keySize}-bit group is weak today and breakable by quantum computers`;
        f.severity = "high";
        f.risk = "weak-now";
        f.fix = "Use a 3072-bit group or larger now, and add ML-KEM to the exchange.";
    }
    return f;
}
/** Give a finding the key size or curve that a fuller reading of the code found. */
function refine(f, from) {
    let changed = false;
    if (f.keySize === undefined && from.keySize !== undefined) {
        f.keySize = from.keySize;
        withKeySize(f);
        changed = true;
    }
    if (!f.curve && from.curve) {
        f.curve = from.curve;
        changed = true;
    }
    if (changed && from.via && !f.via)
        f.via = from.via;
}
/**
 * One use counts once. A finding from a filled-in constant goes when the constant's own line was
 * already reported for the same algorithm; one from a joined call goes when a line inside the call
 * was, and hands that finding its key size or curve.
 */
function settleDerived(findings, derived) {
    if (!derived.size)
        return;
    const plain = findings.filter((f) => f.kind === "crypto" && !derived.has(f));
    const drop = new Set();
    for (const [d, how] of derived) {
        if (how.from.some((line) => plain.some((p) => p.line === line && p.algorithm === d.algorithm))) {
            drop.add(d);
            continue;
        }
        if (how.span) {
            const [a, b] = how.span;
            const inside = plain.find((p) => p.line > a && p.line <= b && p.algorithm === d.algorithm);
            if (inside) {
                refine(inside, d);
                drop.add(d);
            }
        }
    }
    for (let i = findings.length - 1; i >= 0; i--)
        if (drop.has(findings[i]))
            findings.splice(i, 1);
}
// Words that say a hash is not protecting anything.
const HASH_NOT_SECURITY = /nosec|NOSONAR|noqa|usedforsecurity|e-?tag|cache|checksum|fingerprint|thumbprint|\bcrc|dedup|uuid|gravatar|content[-_]?md5|shard|partition|consistent.?hash|file.?hash|hash.?file|filename|file.?name|\bgit\b|identicon|colou?r/i;
// Words that say it is.
const HASH_SECURITY = /passw|passwd|\bpwd|signature|\bsign(ed|er|ing)?\b|verif|hmac|authenti|\bauth\b|token|secret|credential|certificat|\bcert\b|salt|nonce|session|encrypt|decrypt|login|\bjwt\b|\botp\b|api.?key|private|\bkdf\b|pbkdf|derive|card|\bssn\b|integrity/i;
/**
 * What an MD5 or SHA-1 call at lines[idx] is for, going by the words around it: protecting something
 * ("security"), a checksum or cache key ("checksum"), or nothing that says either way ("unclear").
 */
function weakHashUse(raw, lines, idx) {
    if (/hmac/i.test(raw))
        return "security";
    if (HASH_NOT_SECURITY.test(raw))
        return "checksum";
    if (HASH_SECURITY.test(raw))
        return "security";
    // The function or block around it: a few lines up (often the function name) and a couple down.
    const around = lines.slice(Math.max(0, idx - 6), idx + 3).map((l) => l.text).join("\n");
    if (HASH_NOT_SECURITY.test(around))
        return "checksum";
    return HASH_SECURITY.test(around) ? "security" : "unclear";
}
const KEY_BODY = /^[A-Za-z0-9+/=]{40,}$/;
/** A token in test code that looks issued, not typed: random enough, with no long run of one character. */
function looksLive(value) {
    const body = value.replace(/^[A-Za-z]+[_-]|^(?:AKIA|ASIA|AIza)/, "");
    return entropy(body) >= 4 && !/(.)\1{3}/.test(body);
}
function hasKeyMaterial(line, next) {
    const after = line.split(/PRIVATE KEY(?: BLOCK)?-----/)[1] ?? "";
    // Escaped line breaks inside a string: "\n", "\r\n" or "\r" (Windows-style keys pasted into code).
    if (after.split(/(?:\\r)?\\n|\\r|\s+/).some((part) => KEY_BODY.test(part)))
        return true;
    return next !== undefined && KEY_BODY.test(next.text.trim().replace(/^["']|["',]$/g, ""));
}
/**
 * A JSON Web Key spread over several lines gives its kty and its crv on different lines. Keep the kty
 * finding, give it the curve, and drop the crv one, so one key counts once.
 */
function joinJwk(findings, lang, lines) {
    if (lang === null)
        return;
    const kty = findings.filter((f) => f.ruleId === "jwk-kty" || f.ruleId === "js-jwk-kty");
    if (!kty.length)
        return;
    // "use": "enc" or an encryption alg can sit on another line of the same key object.
    for (const k of kty) {
        if (k.algorithm !== "RSA signature" && k.algorithm !== "EC")
            continue;
        const at = lines.findIndex((l) => l.no === k.line);
        if (at < 0)
            continue;
        let from = at;
        while (from > 0 && at - from < 12 && !lines[from].text.includes("{"))
            from--;
        let to = at;
        while (to < lines.length - 1 && to - at < 12 && !lines[to].text.includes("}"))
            to++;
        const obj = lines.slice(from, to + 1).map((l) => l.text).join("\n");
        if (!/["']?use["']?\s*:\s*["']enc["']|["']?alg["']?\s*:\s*["'](?:RSA-OAEP|RSA1_5|ECDH-ES)/.test(obj))
            continue;
        const algorithm = k.algorithm === "EC" ? "ECDH" : "RSA encryption";
        const info = ALGORITHMS[algorithm];
        Object.assign(k, { algorithm, primitive: info.primitive, severity: info.severity, fix: info.fix, title: `${algorithm} is breakable by quantum computers` });
    }
    for (let i = findings.length - 1; i >= 0; i--) {
        const c = findings[i];
        if (c.ruleId !== "jwk-crv" && c.ruleId !== "js-jwk-crv")
            continue;
        const k = kty.filter((f) => Math.abs(f.line - c.line) <= 6).sort((a, b) => Math.abs(a.line - c.line) - Math.abs(b.line - c.line))[0];
        if (!k)
            continue;
        if (!k.curve && c.curve)
            k.curve = c.curve;
        // An OKP key's curve says which algorithm it is.
        if (/^(Ed25519|Ed448|X25519|X448)$/.test(c.algorithm) && k.algorithm !== c.algorithm && /^(Ed25519|X25519)$/.test(k.algorithm)) {
            const info = ALGORITHMS[c.algorithm];
            Object.assign(k, { algorithm: c.algorithm, primitive: info.primitive, severity: info.severity, fix: info.fix, title: `${c.algorithm} is breakable by quantum computers` });
        }
        findings.splice(i, 1);
    }
}
// Two rules can hit the same line for the same algorithm; keep one.
function dedupe(findings) {
    const seen = new Set();
    return findings.filter((f) => {
        const k = `${f.file}:${f.line}:${f.kind}:${f.algorithm}:${f.material?.subject ?? ""}`;
        if (seen.has(k))
            return false;
        seen.add(k);
        return true;
    });
}
export function scanFiles(files) {
    const findings = [];
    const pqc = [];
    const inventory = [];
    const libraries = [];
    const protocols = [];
    let filesScanned = 0;
    // First the project pass: constants imported from other files, values passed into functions.
    const prepared = new Map();
    const forProject = [];
    for (const f of files) {
        if (!shouldScan(f.path) || f.content.includes("\u0000") || isInventoryDocument(f.path, f.content) || !PROJECT_FILE.test(f.path))
            continue;
        const lines = f.content.split(/\r?\n/).map((text, i) => ({ no: i + 1, text }));
        const prep = prepareLines(f.path, lines);
        prepared.set(f.path, prep);
        forProject.push({ path: f.path, code: prep.codeLines, consts: prep.consts, sideline: TEST_PATH.test(f.path) || EXAMPLE_PATH.test(f.path) || EXAMPLE_FILE.test(f.path) || TYPES_FILE.test(f.path) });
    }
    const project = forProject.length ? projectContext(forProject, goModules(files)) : new Map();
    const derivedAt = [];
    for (const f of files) {
        if (readsLock(f.path)) {
            filesScanned++;
            findings.push(...scanFile(f.path, f.content, f.onlyLines));
            continue;
        }
        if (!shouldScan(f.path))
            continue;
        filesScanned++;
        if (isInventoryDocument(f.path, f.content))
            continue;
        // MD5 and SHA-1 uses that aren't findings are listed like the rest of the inventory: only in code that ships.
        const onUncountedHash = (item) => {
            if (!EXAMPLE_PATH.test(f.path) && (!f.onlyLines || f.onlyLines.has(item.line)))
                inventory.push(item);
        };
        const prep = prepared.get(f.path);
        if (prep) {
            prepared.delete(f.path);
            const lines = f.content.split(/\r?\n/).map((text, i) => ({ no: i + 1, text }));
            const found = scanLines(f.path, lines, { prepared: prep, project: project.get(f.path), onDerived: (d, sources) => derivedAt.push({ f: d, sources }), onUncountedHash });
            findings.push(...(f.onlyLines ? found.filter((x) => f.onlyLines.has(x.line)) : found));
        }
        else
            findings.push(...scanFile(f.path, f.content, f.onlyLines, { onUncountedHash }));
        // Post-quantum use only counts in code that ships, like the problems do.
        if (!TEST_PATH.test(f.path) && !EXAMPLE_PATH.test(f.path)) {
            pqc.push(...findPqc(f.path, f.content));
            const keep = (i) => !f.onlyLines || f.onlyLines.has(i.line);
            libraries.push(...findLibraries(f.path, f.content).filter(keep));
            inventory.push(...findInventory(f.path, f.content).filter(keep));
            protocols.push(...findProtocols(f.path, f.content).filter(keep));
            if (!EXAMPLE_FILE.test(f.path) && !DOC_FILE.test(f.path) && !f.content.includes("\u0000") && (f.content.includes("-----BEGIN ") || f.content.includes("x5c"))) {
                inventory.push(...findPem(f.path, f.content.split(/\r?\n/).map((text, i) => ({ no: i + 1, text }))).inventory.filter(keep));
            }
        }
    }
    // An old Keycloak matters most where the project also lets people in through an outside provider.
    const keycloaks = findings.filter((f) => f.algorithm === KEYCLOAK_FINDING);
    if (keycloaks.length && files.some((f) => !TEST_PATH.test(f.path) && !EXAMPLE_PATH.test(f.path) && setsOutsideProvider(f.path, f.content))) {
        for (const f of keycloaks)
            Object.assign(f, { severity: "high", fix: KEYCLOAK_FIX_OUTSIDE });
    }
    // mailcow's hole is in its webmail, so a mailcow.conf beside the compose file that turns that off closes it.
    for (const c of findings.some((f) => f.algorithm === MAILCOW_FINDING) ? files.filter((f) => webmailOff(f.path, f.content)) : []) {
        const dir = c.path.slice(0, c.path.lastIndexOf("/") + 1);
        for (let i = findings.length - 1; i >= 0; i--)
            if (findings[i].algorithm === MAILCOW_FINDING && findings[i].file.slice(0, findings[i].file.lastIndexOf("/") + 1) === dir)
                findings.splice(i, 1);
    }
    // Vite's development server opened to the network, where the project also holds a release without the fix.
    const viteFiles = files
        .filter((f) => readsVite(f.path) && shouldScan(f.path) && !TEST_PATH.test(f.path) && !EXAMPLE_PATH.test(f.path) && !EXAMPLE_FILE.test(f.path) && /vite|--host/i.test(f.path + f.content) && !f.content.includes("\u0000"))
        .map((f) => {
        const lines = f.content.split(/\r?\n/);
        return { path: f.path, code: /\.json$/i.test(f.path) ? lines : prepareLines(f.path, lines.map((text, i) => ({ no: i + 1, text }))).codeLines };
    });
    for (const v of viteFiles.length ? findOpenVite(viteFiles, files.filter((f) => readsLock(f.path))) : []) {
        const f = files.find((x) => x.path === v.path);
        if (f.onlyLines && !f.onlyLines.has(v.index + 1))
            continue;
        findings.push({
            kind: "config", ruleId: "vite-open", title: viteTitle(v), algorithm: VITE_FINDING, primitive: "setting", risk: "exposed", severity: "high",
            file: v.path, line: v.index + 1, snippet: trimSnippet(f.content.split(/\r?\n/)[v.index]), fix: viteFix(v),
        });
    }
    // Livewire locked at a release that lets a stranger run code. Paged lists in the project's own code are what it needs.
    for (const f of files) {
        if (!readsComposerLock(f.path) || SKIP_PATH.test(f.path))
            continue;
        filesScanned++;
        const got = livewireInLock(f.path, f.content);
        if (!got || !livewireLacksFix(got[1]) || (f.onlyLines && !f.onlyLines.has(got[0] + 1)))
            continue;
        const dir = f.path.slice(0, f.path.lastIndexOf("/") + 1);
        const paged = files.some((x) => x.path.startsWith(dir) && usesPaging(x.path, x.content));
        findings.push({
            kind: "config", ruleId: "livewire-old", title: livewireTitle(got[1]), algorithm: LIVEWIRE_FINDING, primitive: "setting", risk: "exposed", severity: paged ? "critical" : "high",
            file: f.path, line: got[0] + 1, snippet: trimSnippet(f.content.split(/\r?\n/)[got[0]]), fix: livewireFix(paged),
        });
    }
    // ByteDance's UI-TARS tool servers for AI programs, started so other computers can reach them.
    for (const f of files) {
        if (!readsUitars(f.path, f.content) || !shouldScan(f.path) || readsLock(f.path) || TEST_PATH.test(f.path) || EXAMPLE_PATH.test(f.path) || EXAMPLE_FILE.test(f.path) || f.content.includes("\u0000"))
            continue;
        const lines = f.content.split(/\r?\n/);
        const code = /\.json$/i.test(f.path) ? lines : prepareLines(f.path, lines.map((text, i) => ({ no: i + 1, text }))).codeLines;
        for (const h of findUitars(f.path, code)) {
            if (f.onlyLines && !f.onlyLines.has(h.index + 1))
                continue;
            findings.push({ kind: "config", ruleId: h.severity === "medium" ? "ai-tool-server-kept" : "ai-tool-server-open", title: h.title, algorithm: h.name, primitive: "setting", risk: "exposed", severity: h.severity, file: f.path, line: h.index + 1, snippet: trimSnippet(lines[h.index]), fix: h.fix });
        }
    }
    // One use counts once: a value already reported where it is set, or at the call that passes it, isn't reported again.
    if (derivedAt.length) {
        const isDerived = new Set(derivedAt.map((d) => d.f));
        const at = new Set(findings.filter((f) => f.kind === "crypto" && !isDerived.has(f)).map((f) => `${f.file}:${f.line}:${f.algorithm}`));
        const drop = new Set(derivedAt.filter((d) => d.sources.some((s) => at.has(`${s.file}:${s.line}:${d.f.algorithm}`))).map((d) => d.f));
        if (drop.size)
            return { findings: findings.filter((f) => !drop.has(f)), filesScanned, pqc, inventory, libraries, protocols };
    }
    return { findings, filesScanned, pqc, inventory, libraries, protocols };
}
// Languages the project pass reads.
const PROJECT_FILE = /\.(py|pyw|js|mjs|cjs|jsx|ts|mts|cts|tsx|go|java|kt|kts|cs|c|cc|cpp|cxx|h|hh|hpp|m|mm)$/i;
/** Parse a unified diff patch (GitHub's `patch` field) into the added lines of the new file. */
export function patchAddedLines(patch) {
    const out = [];
    if (!patch)
        return out;
    let line = 0;
    for (const l of patch.split("\n")) {
        const h = l.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
        if (h) {
            line = Number(h[1]);
            continue;
        }
        if (l.startsWith("+")) {
            out.push({ no: line, text: l.slice(1) });
            line++;
        }
        else if (l.startsWith("-")) {
            // removed line: new-file counter does not move
        }
        else if (!l.startsWith("\\")) {
            line++;
        }
    }
    return out;
}
export function addedLines(patch) {
    return new Set(patchAddedLines(patch).map((l) => l.no));
}
