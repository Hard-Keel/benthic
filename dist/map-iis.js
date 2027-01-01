// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The web server on this machine. Since December 9, 2026, attackers, some with AI tools that work on their
// own, have been breaking into Microsoft web servers (IIS with ASP.NET) with one request and no sign-in. They
// leave a script page behind, copy the database's backup into the web folder and download it like any other
// file. An outside look can't tell whether a server is patched or already entered. This look is from inside:
//   1. Are Microsoft's December 2026 fixes on this machine, and has it restarted since?
//   2. Is there a script page in a web folder that takes orders, or one that doesn't belong?
//   3. Is a database backup sitting where the web server serves files?
//   4. Are the site's machine keys written into its settings, where a break-in takes them for good?
//   5. Are the traces Microsoft and Arctic Wolf published for these break-ins here?
// Reads files and settings on this machine only. Opens no connection, runs nothing it finds, changes nothing.
//
// Version numbers were checked on December 22, 2026 against Microsoft's release list for Windows Server and,
// for the .NET Framework, against the fixed versions in Microsoft's record of CVE-2026-142748.
import { gunzipSync, constants } from "node:zlib";
import { PAGE_READ_MAX, SCRIPT_PAGE, SHELL_FIX, WEB_CONFIG, endingFix, oddEndings, takesOrders } from "./web-shell.js";
export const CHECKED_ON = "2026-12-22";
export const four = (v) => {
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] : null;
};
/** Windows versions Microsoft no longer fixes, by build: none got a fix for the December 2026 attacks. */
const NO_FIX = { 7600: "Windows Server 2008 R2", 7601: "Windows Server 2008 R2", 9200: "Windows Server 2012", 9600: "Windows Server 2012 R2" };
/**
 * Whether the .NET Framework's web part (System.Web.dll) carries the December 8, 2026 fix for
 * CVE-2026-142748. Later versions count as fixed. Null when the version isn't one this knows.
 */
export function dotnetFixed(v, osBuild) {
    const [a, b, c, d] = v;
    if (a === 2 && b === 0 && c === 50727)
        return d >= (osBuild === 14393 ? 8990 : osBuild === 17763 ? 9077 : 9192);
    if (a !== 4)
        return null;
    if (b === 8)
        return c >= 9000 ? c >= (osBuild === 26300 ? 10011 : 9366) : c >= 4813;
    if (b === 7)
        return c >= 4152;
    return b < 7 ? false : null;
}
/**
 * Whether Windows carries the December 10, 2026 update for CVE-2026-105519, from its build and revision.
 * Null when it can't be told: a version not in the table, or a revision that could be either.
 */
export function windowsFixed(build, revision, server) {
    if (build === 26100 && server) {
        if (revision >= 34034)
            return true;
        // Servers on hotpatching move through their own numbers, below the ordinary December 8 build.
        return revision >= 33922 && revision < 34029;
    }
    if (server) {
        const need = { 20348: 6019, 17763: 9625, 14393: 9784 }[build];
        return need === undefined ? null : revision >= need;
    }
    if (build === 26100 || build === 26200 || build === 26300)
        return revision >= 10251 ? true : revision >= 10187 ? null : false;
    const need = { 28000: 3782, 19044: 7943, 19045: 7943, 17763: 9625, 14393: 9784 }[build];
    return need === undefined ? null : revision >= need;
}
// Names of scheduled tasks published for these break-ins: Microsoft, December 15, 2026 (the first two), and
// Arctic Wolf (the last two). Matched as whole names.
export const INTRUDER_TASKS = ["WinDefUpd", "WinDefUpdBoot", "WinNetCacheSvc", "WinNetCacheSvcBoot"];
// One question to Windows for everything that isn't a file, asked once. Reads only.
export const FACTS_PS = [
    "$ErrorActionPreference='SilentlyContinue'",
    "$cv=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
    "$c=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\InetStp\\Components'",
    "$w=@(foreach($d in 'Framework64\\v4.0.30319','Framework\\v4.0.30319','Framework64\\v2.0.50727','Framework\\v2.0.50727'){$p=Join-Path $env:WINDIR ('Microsoft.NET\\'+$d+'\\System.Web.dll');$i=(Get-Item $p).VersionInfo;if($i){@{p=$p;v=('{0}.{1}.{2}.{3}' -f $i.FileMajorPart,$i.FileMinorPart,$i.FileBuildPart,$i.FilePrivatePart)}}})",
    "$r=(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')",
    `$t=@(Get-ScheduledTask -TaskName ${INTRUDER_TASKS.map((n) => `'${n}'`).join(",")}|ForEach-Object{$_.TaskPath+$_.TaskName})`,
    "$x=@((Get-Item 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths').Property)+@((Get-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths').Property)",
    "@{build=[string]$cv.CurrentBuildNumber;ubr=[int]$cv.UBR;type=[string]$cv.InstallationType;a45=[int]$c.ASPNET45;a35=[int]$c.ASPNET;web=$w;restart=[bool]$r;tasks=$t;skip=@($x|Where-Object{$_})}|ConvertTo-Json -Compress -Depth 4",
].join(";");
export function parseFacts(json) {
    let v;
    try {
        v = JSON.parse((json ?? "").trim());
    }
    catch {
        return null;
    }
    const build = Number(v?.build);
    if (!Number.isInteger(build) || build < 6000)
        return null;
    const list = (x) => (Array.isArray(x) ? x : x === null || x === undefined ? [] : [x]);
    return {
        build,
        revision: Number(v.ubr) || 0,
        server: /server/i.test(String(v.type ?? "")),
        aspnet4: Number(v.a45) === 1,
        aspnet2: Number(v.a35) === 1,
        web: list(v.web).flatMap((w) => {
            const version = four(String(w?.v ?? ""));
            return version ? [{ path: String(w.p ?? ""), version }] : [];
        }),
        restartDue: v.restart === true,
        tasks: list(v.tasks).map(String),
        skipped: list(v.skip).map(String),
    };
}
const base = { area: "host", algorithm: "Web server open to break-ins", primitive: "setting", risk: "exposed", internetFacing: false };
const trace = { ...base, algorithm: "Sign of a break-in" };
export const AFTER_FIX = "Updating doesn't remove an intruder. If this server was reachable from the internet before it was updated, also replace its machine keys and every password its sites could read.";
/** What the versions say about Microsoft's December 2026 fixes. */
export function updateFindings(f) {
    const out = [];
    const old = NO_FIX[f.build];
    const inUse = f.web.filter((w) => (w.version[0] === 4 ? f.aspnet4 : f.aspnet2));
    const bad = inUse.filter((w) => dotnetFixed(w.version, f.build) === false);
    if (old && inUse.length) {
        out.push({
            ...base, ruleId: "iis-no-fix", target: old, severity: "critical",
            title: `${old} runs ASP.NET sites and gets no fix for the break-ins under way since December 9, 2026`,
            fix: `Microsoft stopped fixing ${old}, and hadn't published a fix for CVE-2026-142748 on it as of ${CHECKED_ON}. Take its sites off the internet, or put them behind a VPN, until they run on a supported version of Windows Server.`,
        });
    }
    else if (bad.length) {
        const w = bad[0];
        out.push({
            ...base, ruleId: "iis-dotnet-update", target: w.path, severity: "critical",
            title: `ASP.NET on this web server is missing the fix for the break-ins under way since December 9, 2026`,
            fix: `Install Microsoft's December 2026 security update for the .NET Framework (CVE-2026-142748), then restart the whole server; restarting IIS isn't enough. It is separate from the Windows update. This server has version ${w.version.join(".")}. ${AFTER_FIX}`,
        });
    }
    if (!old && windowsFixed(f.build, f.revision, f.server) === false) {
        out.push({
            ...base, ruleId: "iis-windows-update", target: `Windows build ${f.build}.${f.revision}`, severity: "high",
            title: "This web server is missing Microsoft's December 10, 2026 emergency update for IIS",
            fix: `Install the latest Windows update and restart. It closes CVE-2026-105519, which lets a stranger past the sign-in rules of some ASP.NET sites and can give away the site's machine keys. ${AFTER_FIX}`,
        });
    }
    if (f.restartDue && !out.length) {
        out.push({
            ...base, ruleId: "iis-restart-due", target: "Windows Update", severity: "high",
            title: "This web server has updates that aren't working yet, because it hasn't restarted",
            fix: "Restart the server. Until then, sites can go on running the old code, even though the new files are installed.",
        });
    }
    return out;
}
/** Published traces of these break-ins, and web folders the antivirus was told to skip. */
export function traceFindings(f) {
    const out = f.tasks.filter((t) => INTRUDER_TASKS.includes(t.split("\\").pop() ?? "")).map((t) => ({
        ...trace, ruleId: "iis-intruder-task", target: `Scheduled task ${t}`, severity: "critical",
        title: `The scheduled task ${t.split("\\").pop()} matches one that attackers leave on web servers`,
        fix: "Treat the server as broken into. Take it off the internet, note what the task runs before you remove it, and keep the web server's logs. Then look for other changes, replace every password and key the server could read, and rebuild it if you can't tell how far they got.",
    }));
    const web = f.skipped.filter((p) => /\\inetpub(\\|$)|Temporary ASP\.NET Files|^[a-z]:\\?$|\\Windows\\Temp(\\|$)/i.test(p));
    if (web.length) {
        out.push({
            ...base, ruleId: "iis-antivirus-skips", target: web.slice(0, 5).join(", "), severity: "medium",
            title: "Microsoft Defender is told to skip folders this web server uses",
            fix: "Attackers add these exceptions so their files aren't found, and some are left over from old setup advice. Remove the ones for web folders, Temporary ASP.NET Files, Windows\\Temp and whole drives, unless a vendor whose software you run still requires one.",
        });
    }
    return out;
}
// ---------- web folders ----------
/** The folders IIS serves, from its own settings file. Shares on other machines are named, not opened. */
export function iisFolders(config, env) {
    const folders = new Set();
    const elsewhere = new Set();
    for (const m of config.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<virtualDirectory\b[^>]*\bphysicalPath\s*=\s*"([^"]{1,400})"/gi)) {
        const p = m[1].replace(/&amp;/g, "&").replace(/%([A-Za-z()0-9]+)%/g, (all, n) => env[n.toLowerCase()] ?? all).replace(/\\/g, "/").replace(/\/+$/, "");
        if (/^\/\//.test(p) || !/^[A-Za-z]:/.test(p))
            elsewhere.add(p);
        else
            folders.add(/^[A-Za-z]:$/.test(p) ? `${p}/` : p);
    }
    return { folders: outermost([...folders]), elsewhere: [...elsewhere] };
}
/** Drops a folder that sits inside another on the list, so nothing is read twice. */
export function outermost(folders) {
    const low = (s) => `${s.toLowerCase().replace(/\/+$/, "")}/`;
    return folders.filter((f, i) => !folders.some((g, j) => i !== j && low(f).startsWith(low(g)) && (low(f) !== low(g) || j < i))).sort();
}
/** The folders nginx and Apache serve on Linux, from their settings, and the usual ones. */
export function linuxFolders(io) {
    const found = new Set();
    for (const dir of ["/etc/nginx/sites-enabled", "/etc/nginx/conf.d", "/etc/apache2/sites-enabled", "/etc/httpd/conf.d", "/etc/httpd/conf", "/etc/nginx"]) {
        for (const n of io.list(dir) ?? []) {
            if (!/\.conf$/.test(n) && !/sites-enabled$/.test(dir))
                continue;
            const t = io.read(`${dir}/${n}`) ?? "";
            for (const m of t.matchAll(/^\s*(?:root|DocumentRoot)\s+["']?(\/[^\s;"']{1,300})["']?\s*;?/gim))
                found.add(m[1].replace(/\/+$/, ""));
        }
    }
    for (const d of ["/var/www", "/usr/share/nginx/html", "/srv/www", "/srv/http"])
        if (io.list(d))
            found.add(d);
    // A setting that names the whole disk or a system folder isn't a web folder worth walking.
    return outermost([...found].filter((d) => d.split("/").length > 2 && !/^\/(proc|sys|dev|etc|bin|lib|usr$)/.test(d)));
}
// Files looked at in all web folders together, and how deep. Past either, the result says so.
export const WEB_FILES_MAX = 60_013;
const DEPTH_MAX = 24;
const DAY = 86_400_000;
// A page counts as a newcomer when it is this new and arrived this long after the rest of the site.
export const NEWCOMER_DAYS = 45;
const NEWCOMER_GAP_DAYS = 14;
const NEWCOMERS_MAX = 5;
// Folders IIS refuses to serve, so a backup in one can't be downloaded.
const NOT_SERVED = /(^|\/)(app_data|app_code|bin|app_globalresources|app_localresources)\//i;
// Folders for pictures, uploads and the like, where a script page has no business.
const FILES_ONLY = /(^|\/)(uploads?|images?|img|css|fonts?|media|attachments?|aspnet_client|temp|tmp)\/[^/]*$/i;
const DUMP_NAME = /\.(sql|dump|dmp|bak|backup|pgdump|bson|archive)(\.(gz|zip|7z|bz2|xz))?$|\.(gz|tgz)$/i;
// Kinds a site serves by the thousand. Not .txt: IIS hands one out as it stands, where it refuses .bak or .sql.
// A big one is still opened, since a backup can be renamed to anything.
const COMMON = /\.(html?|js|mjs|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|xml|json|aspx|ashx|asmx|ascx|php\d?|jsp|dll|exe|pdb|config|cs|vb|resx|master)$/i;
const BIG = 5_000_000;
/** A name no one would type: letters and digits taking turns, like z213807ede9. A date or a version isn't one. */
export function randomName(name) {
    const stem = name.replace(/\.[a-z0-9]+$/i, "").replace(/(?:19|20)\d\d(?:\d{4})?$/, "");
    return /^[a-z0-9]{7,40}$/i.test(stem) && (stem.match(/\d/g) ?? []).length >= 5 && (stem.match(/[a-z]+|\d+/gi) ?? []).length >= 4;
}
/** What a file is, from its first bytes: a database backup by name, or null. */
export function databaseBackup(head) {
    const t = head.toString("latin1");
    if (t.startsWith("PGDMP"))
        return "a PostgreSQL backup";
    if (t.startsWith("TAPE"))
        return "a SQL Server backup";
    if (head.length >= 4 && head.readUInt32LE(0) === 0x8199e26d)
        return "a MongoDB backup";
    const top = t.slice(0, 600);
    if (/^--\s*PostgreSQL database (?:cluster )?dump/m.test(top))
        return "a PostgreSQL backup";
    if (/^--\s*(?:MySQL|MariaDB) dump/m.test(top))
        return "a MySQL backup";
    if (head[0] === 0x1f && head[1] === 0x8b) {
        try {
            const inner = gunzipSync(head, { finishFlush: constants.Z_SYNC_FLUSH });
            return inner[0] === 0x1f && inner[1] === 0x8b ? null : databaseBackup(inner.subarray(0, 4096));
        }
        catch {
            return null;
        }
    }
    // A zip names its first file right after a 30-byte header.
    if (t.startsWith("PK\u0003\u0004") && head.length > 30) {
        const name = t.slice(30, 30 + Math.min(300, head.readUInt16LE(26)));
        if (/\.(sql|bak|dump|dmp|backup)$/i.test(name))
            return `an archive that begins with the database backup ${name.split(/[\\/]/).pop()}`;
    }
    return null;
}
const size = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${Math.round(n / 1e6)} MB` : `${Math.max(1, Math.round(n / 1000))} KB`);
const day = (ms) => new Date(ms).toISOString().slice(0, 10);
/** Looks through one web folder. Returns how many files it saw. */
export function webFolderFindings(io, root, res, budget, now = Date.now()) {
    const stat = io.stat;
    const head = io.head;
    let seen = 0;
    const pages = [];
    const reported = new Set();
    const add = (f) => {
        reported.add(f.target);
        res.findings.push(f);
    };
    const visit = (dir, rel, depth) => {
        for (const name of io.list(dir) ?? []) {
            if (seen >= budget)
                return;
            const path = `${dir.replace(/\/$/, "")}/${name}`;
            const r = rel ? `${rel}/${name}` : name;
            const s = stat(path); // links aren't followed
            if (!s)
                continue;
            if (s.dir) {
                if (depth < DEPTH_MAX && name !== "node_modules" && name !== ".git")
                    visit(path, r, depth + 1);
                continue;
            }
            if (!s.file)
                continue;
            seen++;
            if (SCRIPT_PAGE.test(name)) {
                const text = head(path, PAGE_READ_MAX)?.toString("utf8") ?? "";
                const page = takesOrders(name, text);
                if (page) {
                    add({ ...trace, ruleId: "web-shell", target: path, severity: "critical", title: `The page ${name} ${page.what}`, fix: `It appeared on ${day(s.born)}. ${SHELL_FIX}` });
                    continue;
                }
                // WordPress and others keep an empty index.php in upload folders to stop them being listed.
                if (text.replace(/<\?php|\?>|\/\/[^\n]*|\/\*[\s\S]*?\*\/|\s/g, "").length > 0)
                    pages.push({ path, rel: r, born: s.born });
                continue;
            }
            if (WEB_CONFIG.test(name)) {
                const text = io.read(path) ?? "";
                res.findings.push(...settingsFindings(path, text));
                continue;
            }
            if (NOT_SERVED.test(r))
                continue;
            if (DUMP_NAME.test(name) || !COMMON.test(name) || s.size >= BIG) {
                const what = databaseBackup(head(path, 4096) ?? Buffer.alloc(0));
                if (what)
                    add({ ...base, algorithm: "Database backup in a web folder", ruleId: "web-db-backup", target: path, severity: "high", title: `${what[0].toUpperCase()}${what.slice(1)} sits in a web folder (${name}, ${size(s.size)})`, fix: `Move it out of the web folder today: anyone who learns its address may be able to download it. If nobody on your team put it there (it appeared on ${day(s.born)}), treat the server as broken into, because attackers copy backups into web folders to collect them. Check the web server's logs for downloads of it, and replace the passwords it holds.` });
            }
        }
    };
    visit(root, "", 0);
    // Script pages that don't belong, by where they are, what they're called and when they came.
    const odd = new Map();
    for (const p of pages) {
        const name = p.rel.split("/").pop();
        if (FILES_ONLY.test(p.rel))
            odd.set(p.path, "is in a folder meant for pictures or uploads");
        else if (/^\d{4,}\.[a-z0-9]+$/i.test(name))
            odd.set(p.path, "has only numbers for a name, as the ones left in these break-ins do");
        else if (randomName(name))
            odd.set(p.path, "has a name that looks made up by a program, as the ones left in these break-ins do");
    }
    const births = pages.map((p) => p.born).sort((a, b) => a - b);
    if (births.length > NEWCOMERS_MAX) {
        const late = pages.filter((p) => now - p.born < NEWCOMER_DAYS * DAY);
        const restNewest = births.filter((b) => now - b >= NEWCOMER_DAYS * DAY).pop() ?? null;
        const first = Math.min(...late.map((p) => p.born));
        // A deployment replaces many pages at once. A few that came alone, well after the rest, are worth a look.
        if (late.length && late.length <= NEWCOMERS_MAX && restNewest !== null && first - restNewest > NEWCOMER_GAP_DAYS * DAY)
            for (const p of late)
                if (!odd.has(p.path))
                    odd.set(p.path, `appeared on ${day(p.born)}, long after the rest of the site`);
    }
    for (const [path, why] of [...odd].slice(0, 25)) {
        if (reported.has(path))
            continue;
        res.findings.push({ ...base, algorithm: "Script page to check", ruleId: "web-odd-page", target: path, severity: "low", title: `The page ${path.split("/").pop()} ${why}`, fix: "Find out who put it there. If someone on your team did, there is nothing to do. If nobody did, keep a copy and treat the server as broken into." });
    }
    if (odd.size > 25)
        res.skipped.push({ target: root, reason: `${odd.size - 25} more script pages look out of place; the first 25 are listed` });
    return seen;
}
const KEY = /\b(?:validationKey|decryptionKey)\s*=\s*["'][0-9A-Fa-f]{32,256}["']/;
/** A settings file: machine keys written into it, and odd files it makes ASP.NET run. */
export function settingsFindings(path, text) {
    const out = [];
    const live = text.replace(/<!--[\s\S]*?-->/g, "");
    if (KEY.test(live)) {
        out.push({
            ...base, algorithm: "ASP.NET machine key", ruleId: "aspnet-key-in-settings", target: path, severity: "medium",
            title: "This site's machine keys are written into its settings",
            fix: "Sites that run on several servers need this, and it's fine on a server nobody has entered. But whoever reads these keys can forge sign-ins, and on many sites run code, even after the server is updated. If the server was reachable from the internet before it had the December 2026 updates, replace both keys (the same new pair on every server of the site). People will have to sign in again.",
        });
    }
    for (const o of oddEndings(text))
        out.push({ ...base, algorithm: "Unusual page ending", ruleId: "aspnet-odd-ending", target: path, severity: "medium", title: `Files ending in ${o.ending} are run as ASP.NET pages`, fix: endingFix(o.ending) });
    return out;
}
// ---------- everything together ----------
const IIS_KEY = "HKLM\\SOFTWARE\\Microsoft\\InetStp";
const IIS_CONFIG = "C:/Windows/System32/inetsrv/config/applicationHost.config";
export function checkWebServer(io, log, res, now = Date.now()) {
    if (!io.stat || !io.head)
        return; // a container image: its files go through the folder scan
    let folders = [];
    let updated = false; // known to have the fixes, so keys in the settings matter less
    if (io.platform === "win32") {
        const iis = io.run("reg", ["query", IIS_KEY, "/v", "MajorVersion"]);
        if (!iis || !/MajorVersion\s+REG_DWORD/i.test(iis))
            return; // no IIS here
        log.record("host", IIS_KEY, "found Microsoft's web server (IIS)");
        const facts = parseFacts(io.run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", FACTS_PS]));
        log.record("host", "Windows and .NET Framework versions", "read whether Microsoft's December 2026 web server fixes are here");
        if (facts) {
            res.checked.push("Microsoft web server updates");
            const missing = updateFindings(facts);
            res.findings.push(...missing, ...traceFindings(facts));
            updated = !missing.length && facts.web.length > 0;
            if (!NO_FIX[facts.build] && windowsFixed(facts.build, facts.revision, facts.server) === null)
                res.skipped.push({ target: "Windows update for CVE-2026-105519", reason: `couldn't tell from Windows build ${facts.build}.${facts.revision}` });
        }
        else
            res.skipped.push({ target: "Microsoft web server updates", reason: "Windows didn't answer with its versions" });
        const config = io.read(IIS_CONFIG);
        log.record("host", IIS_CONFIG, "read which folders IIS serves");
        if (config === null) {
            folders = io.list("C:/inetpub/wwwroot") ? ["C:/inetpub/wwwroot"] : [];
            res.skipped.push({ target: "IIS settings", reason: "couldn't be read without administrator rights, so only C:/inetpub/wwwroot was looked at. Run as administrator to check every site, and every folder Microsoft Defender is told to skip" });
        }
        else {
            const f = iisFolders(config, { systemdrive: "C:", windir: "C:/Windows", systemroot: "C:/Windows", programfiles: "C:/Program Files", "programfiles(x86)": "C:/Program Files (x86)", programdata: "C:/ProgramData" });
            folders = f.folders;
            for (const e of f.elsewhere)
                res.skipped.push({ target: e, reason: "this web folder is on another machine; check it there" });
        }
        for (const p of ["C:/Windows/Microsoft.NET/Framework64/v4.0.30319/Config", "C:/Windows/Microsoft.NET/Framework/v4.0.30319/Config"])
            for (const n of ["machine.config", "web.config"]) {
                const t = io.read(`${p}/${n}`);
                if (t)
                    res.findings.push(...settingsFindings(`${p}/${n}`, t));
            }
    }
    else
        folders = linuxFolders(io);
    let left = WEB_FILES_MAX;
    for (const root of folders) {
        if (left <= 0) {
            res.skipped.push({ target: root, reason: `not looked at: the other web folders already hold ${WEB_FILES_MAX.toLocaleString("en-US")} files` });
            continue;
        }
        if (io.list(root) === null) {
            res.skipped.push({ target: root, reason: "this web folder couldn't be opened" });
            continue;
        }
        log.record("host", root, "looked for script pages that take orders and for database backups");
        const n = webFolderFindings(io, root, res, left, now);
        if (n >= left)
            res.skipped.push({ target: root, reason: `only its first ${n.toLocaleString("en-US")} files were looked at` });
        left -= n;
        res.checked.push(`${root} (${n.toLocaleString("en-US")} files)`);
    }
    if (updated)
        for (const f of res.findings)
            if (f.ruleId === "aspnet-key-in-settings")
                f.severity = "low";
}
