// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Vite, the build tool most web projects use, started so that other computers can reach its development server, at a
// release without the fixes of November 9, 2026 (CVE-2026-140097). Such a server lets anyone who can reach it read files
// and run code, with no account. Attackers have used that since at least December 1, 2026 to take logins for AI coding
// tools and cloud accounts. By default the server answers only its own computer, so an old Vite alone says little and is
// never reported: both halves have to be in the project, the old release and the setting that opens it.
//
// Read at the accounts of StepSecurity, Censys and Corgea on December 28, 2026.
import { isLockFile, npmReleases, readsPoisoned } from "./poisoned.js";
/** The name the finding carries. On the sharing list (share.ts). */
export const VITE_FINDING = "Old Vite open to the network";
/** How far into a configuration file its settings are read. */
export const CONFIG_READ = 67_000;
/** And how many server blocks in it. */
export const BLOCKS_READ = 7;
const parse = (v) => {
    const m = v.match(/^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};
const before = (a, b) => (a[0] - b[0] || a[1] - b[1] || a[2] - b[2]) < 0;
/** Whether a Vite release has the hole. Releases before 4 aren't named by anybody, so they aren't judged. */
export function viteLacksFix(version, rolldown = []) {
    const v = parse(version);
    if (!v)
        return false;
    const [a, b, c] = v;
    if (a === 4 || a === 5)
        return true;
    if (a === 6)
        return before(v, [6, 4, 6]);
    if (a === 7)
        return before(v, [7, 3, 8]);
    if (a !== 8 || b > 3)
        return false;
    if (b === 0)
        return true;
    if (c >= [0, 7, 5, 7][b])
        return false;
    // From 8.1 the faulty part sits in rolldown, which can be newer than the Vite that asked for it.
    const parts = rolldown.map(parse).filter((r) => !!r);
    const fixed = (r) => !before(r, [1, 3, 1]) || (r[0] === 1 && ((r[1] === 1 && r[2] >= 7) || (r[1] === 2 && r[2] >= 18)));
    return !parts.length || !parts.every(fixed);
}
// ---------- which release ----------
const WANTED = new Set(["vite", "rolldown"]);
/** What a lock file installed: the Vite releases in it, and rolldown's. */
export function viteInLock(path, content) {
    if (!isLockFile(path) || !/\bvite\b/.test(content))
        return null;
    const seen = npmReleases(path, content.split(/\r?\n/), WANTED);
    const of = (n) => [...new Set(seen.filter((s) => s.name === n).map((s) => s.version))];
    const vite = of("vite");
    return vite.length ? { vite, rolldown: of("rolldown") } : null;
}
// ---------- what opens it ----------
const FIXTURE = /(?:^|\/)(?:fixtures?|testdata|test-data|__snapshots__|mocks?|\.github\/workflows|\.circleci)\//i;
const CONFIG = /(?:^|[/.])(?:vite|astro)\.config\.[cm]?[jt]s$/i;
const PROCFILE = /(?:^|\/)procfile(?:\.\w+)?$/i;
const OWN = /^(?:localhost|127(?:\.\d{1,3}){3}|::1|\[::1\]|false)$/i;
const ANY = /^(?:true|0|0\.0\.0\.0|::|\[::\]|\d{1,3}(?:\.\d{1,3}){3})$/i;
const STARTS = /(?:^|[\s;&|(=:/])(?:vite(?:\.js)?(?!\S)(?!\s+(?:build|preview|optimize|info)\b)|(?:astro|nuxt|nuxi)\s+dev(?!\S))([^;&|]*)/;
const RUNS = /(?:^|[\s;&|(=:])(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([\w:.-]+)([^;&|]*)/;
/** True when the words after a command ask for every address. A name or a variable isn't judged. */
function opens(args) {
    const m = ` ${args} `.match(/\s--host(?:=(\S+)|\s+(?!-)(\S+))?(?=\s)/);
    if (!m)
        return false;
    const to = m[1] ?? m[2];
    // "vite --host ." names a folder after a bare --host.
    return to === undefined || (!OWN.test(to) && (ANY.test(to) || /^\.{0,2}\/|^\.$/.test(to)));
}
// A command written as a list, ["vite", "--host"], reads like one written out.
const plain = (t) => t.replace(/\\?["'`,[\]{}]+/g, " ");
/** The line of `host` inside a configuration file's own `server` block, when it opens the server to every address. */
function configHost(code) {
    const text = code.join("\n").slice(0, CONFIG_READ);
    let blocks = 0;
    for (const s of text.matchAll(/(?<![\w$.-])server["']?\s*:\s*\{/g)) {
        if (++blocks > BLOCKS_READ)
            break;
        let depth = 1;
        let key = true;
        for (let i = s.index + s[0].length; i < text.length && depth > 0; i++) {
            const c = text[i];
            if (depth === 1 && key && /["'\w]/.test(c)) {
                key = false;
                const m = text.slice(i, i + 80).match(/^(["']?)host\1\s*:\s*(?:true\b|(["'`])([^"'`]{1,40})\2)/);
                if (m && (m[3] === undefined || ANY.test(m[3])))
                    return text.slice(0, i).split("\n").length - 1;
            }
            if (c === '"' || c === "'" || c === "`") {
                const end = text.indexOf(c, i + 1);
                if (end < 0)
                    break;
                i = end;
            }
            else if (c === "{" || c === "[" || c === "(")
                depth++;
            else if (c === "}" || c === "]" || c === ")")
                depth--;
            else if (c === "," && depth === 1)
                key = true;
        }
    }
    return -1;
}
/** Whether a file could say how the server is started. */
export const readsVite = (path) => !FIXTURE.test(path) && !isLockFile(path) && (CONFIG.test(path) || PROCFILE.test(path) || readsPoisoned(path));
/** The first line that opens the server, or -1. `scripts` are the package.json scripts known to start Vite. */
export function opensVite({ path, code }, scripts) {
    if (CONFIG.test(path))
        return configHost(code);
    return code.findIndex((t) => {
        if (t.length > 2000 || !t.includes("--host"))
            return false;
        const line = plain(t);
        const v = line.match(STARTS);
        if (v)
            return opens(v[1]);
        const r = line.match(RUNS);
        return !!r && scripts.has(r[1]) && opens(r[2]);
    });
}
const dirOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
/** Joins the two halves: each project whose development server is opened, at a release without the fix. */
export function findOpenVite(files, locks) {
    const range = new Map(); // folder -> the major its package.json asks for
    const known = new Map(); // folder -> what is installed
    const scripts = new Set();
    for (const f of files) {
        if (!/(?:^|\/)package\.json$/.test(f.path))
            continue;
        let p;
        try {
            p = JSON.parse(f.code.join("\n"));
        }
        catch {
            continue;
        }
        for (const [name, cmd] of Object.entries(p?.scripts ?? {}))
            if (typeof cmd === "string" && STARTS.test(plain(cmd)))
                scripts.add(name);
        const want = p?.devDependencies?.vite ?? p?.dependencies?.vite;
        const m = typeof want === "string" ? want.trim().match(/^([\^~=v]*)\s*(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/) : null;
        if (!m)
            continue;
        const dir = dirOf(f.path);
        range.set(dir, Number(m[2]));
        // Without a lock file only an exact release, or a line that never got a fix, is certain.
        const exact = !/[\^~]/.test(m[1]) && /^\d+$/.test(m[3] ?? "") && /^\d+$/.test(m[4] ?? "");
        if (exact)
            known.set(dir, { vite: [`${m[2]}.${m[3]}.${m[4]}`], rolldown: [] });
        else if (m[2] === "4" || m[2] === "5")
            known.set(dir, { vite: [`${m[2]}.0.0`], rolldown: [] });
    }
    const guessed = new Set(known.keys());
    for (const l of locks) {
        const got = viteInLock(l.path, l.content);
        if (!got)
            continue;
        known.set(dirOf(l.path), got);
        guessed.delete(dirOf(l.path));
    }
    if (!known.size)
        return [];
    const out = new Map();
    for (const f of files) {
        const index = opensVite(f, scripts);
        if (index < 0)
            continue;
        // The nearest folder upward that says which release is used. A package.json is only the word of last resort:
        // a lock file above it says what was installed.
        let major;
        let at;
        for (let d = dirOf(f.path); d !== undefined; d = d ? dirOf(d) : undefined) {
            major ??= range.get(d);
            if (known.has(d) && (at === undefined || (!guessed.has(d) && known.get(d).vite.some((v) => Number(v.split(".")[0]) === major))))
                at = d;
            if (at !== undefined && !guessed.has(at))
                break;
        }
        // Container files often sit beside the project, not inside it. With one project there is no doubt which.
        if (at === undefined && major === undefined && known.size === 1)
            at = [...known.keys()][0];
        if (at === undefined)
            continue;
        const k = known.get(at);
        const same = k.vite.filter((v) => Number(v.split(".")[0]) === major);
        const version = (same.length ? same : k.vite).find((v) => viteLacksFix(v, k.rolldown));
        if (!version)
            continue;
        const key = `${at}|${version}`;
        const was = out.get(key);
        if (was)
            was.more++;
        else
            out.set(key, { path: f.path, index, version: guessed.has(at) && /\.0\.0$/.test(version) ? version.split(".")[0] : version, more: 0 });
    }
    return [...out.values()];
}
export const viteTitle = (v) => `Vite ${v.version} is started so other computers can reach it, without the November 2026 fix`;
export const viteFix = (v) => `Update Vite: the hole (CVE-2026-140097) is closed in 6.4.6, 7.3.8, 8.1.7, 8.2.6 and 8.3.7, and versions 4, 5 and 8.0 get no fix of their own. Until then, start it without --host and without server.host, so only its own computer can reach it.${v.more ? ` ${v.more} more place${v.more === 1 ? "" : "s"} in this project open${v.more === 1 ? "s" : ""} it too.` : ""} Anyone who could reach such a server could read files and run code there with no account, and attackers have been using it since at least December 1, 2026 to take AI, cloud and SSH logins. If it ran on a server or an open network, replace every login that computer held. This file shows how it is started, not whether a stranger could reach it.`;
