// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Movable Type, a website publishing system, in the files of a site: its own code says which release it is, and its
// setup page is a file that shouldn't be there once the site is set up. Two sets of holes, both attacked:
//
// CVE-2026-125615 (December 1, 2026): a stranger can run commands through mt-wizard.cgi, in every release from 3.3.
// Fixed in 9.3.2, 9.0.12 and 8.8.8. Its maker, Six Apart, says to delete that file.
// CVE-2026-139968, CVE-2026-144980 and two more (December 22, 2026). Fixed in 9.3.3, 9.0.13 and 8.8.9, and in Movable
// Type Premium 2.21. Release 8.0 and older get no fix.
//
// Read on December 26, 2026 at Six Apart's own notices and JPCERT/CC. PowerCMS, built on Movable Type, numbers its own
// releases and patches single files, so only its setup page is reported.
/** The first fixed release on each line that got one. */
export const MT_FIXED = ["8.8.9", "9.0.13", "9.3.3"];
export const MT_PREMIUM_FIXED = "2.21.0";
/** Names the findings carry. On the sharing list (share.ts). */
export const MT_FINDING = "Movable Type without the December 2026 fixes";
export const MT_WIZARD_FINDING = "Movable Type setup page left on the site";
/** How far into lib/MT.pm its release is looked for. */
export const MT_HEAD = 71;
const nums = (v) => v.replace(/^v/i, "").split(".").map(Number);
function before(a, b) {
    const [x, y] = [nums(a), nums(b)];
    for (let i = 0; i < 3; i++)
        if ((x[i] ?? 0) !== (y[i] ?? 0))
            return (x[i] ?? 0) < (y[i] ?? 0);
    return false;
}
/** Whether a release is certain to lack the fixes. "9.3" could be any release of its line, so it isn't. */
export function movableTypeLacksFix(v, premium = false) {
    const [major, minor, patch] = nums(v);
    if (premium && major < 8)
        return minor !== undefined && before(v, MT_PREMIUM_FIXED);
    if (major < 8)
        return true;
    if (minor === undefined)
        return false;
    const line = major === 8 ? MT_FIXED[0] : major === 9 && minor === 0 ? MT_FIXED[1] : MT_FIXED[2];
    if (patch === undefined && line.startsWith(`${major}.${minor}.`))
        return false;
    return before(v, line);
}
const DO = "Update to 9.3.3, 9.0.13 or 8.8.9, or Premium 2.21. Release 8.0 and older get no fix. Until then, delete mt-wizard.cgi, delete mt-data-api.cgi if nothing uses it, and let only your own addresses reach mt.cgi. Attackers are breaking in through these holes (CVE-2026-125615, CVE-2026-139968, CVE-2026-144980), and updating doesn't remove an intruder, so look for files and administrators nobody recognizes. Files can't show whether a stranger can reach the site.";
const old = (index, v, premium = false, note = "") => ({
    index, name: MT_FINDING, severity: "high", title: `Movable Type ${premium ? "Premium " : ""}${v.replace(/^v/i, "")} doesn't have the December 22, 2026 fixes`, fix: DO + note,
});
/** The release Movable Type's own code gives, in lib/MT.pm or mt-check.cgi. Null in anybody else's files. */
export function movableTypeCopy(path, lines) {
    if (/(?:^|[\\/])mt-check(?:-unsafe)?\.f?cgi$/i.test(path)) {
        for (let i = 0; i < lines.length; i++) {
            const m = lines[i].match(/^\s*\$version\s*\|\|=\s*['"](\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)['"]\s*;/);
            if (m)
                return movableTypeLacksFix(m[1]) ? old(i, m[1]) : null;
        }
        return null;
    }
    if (!/(?:^|[\\/])lib[\\/]MT\.pm$/.test(path) || !lines.slice(0, MT_HEAD).some((t) => /^\s*package\s+MT\s*;/.test(t)))
        return null;
    const head = lines.slice(0, MT_HEAD);
    for (let i = 0; i < head.length; i++) {
        // The release as people know it, next to the program's own short name.
        const m = head[i].match(/['"]MT['"]\s*,\s*['"](\d{1,2}\.\d{1,3}\.\d{1,3})['"]/) ?? head[i].match(/^\s*(?:our\s+)?\$PRODUCT_VERSION\s*=\s*['"](\d{1,2}\.\d{1,3}\.\d{1,3})['"]/);
        if (m)
            return movableTypeLacksFix(m[1]) ? old(i, m[1]) : null;
    }
    // Only the number of its database layout: 9.003002 goes with 9.3.2. A later release may keep an earlier number, so
    // only one from a line that is old whatever its last figure is judged.
    for (let i = 0; i < head.length; i++) {
        if (!/SCHEMA_VERSION/.test(head[i]) && !/SCHEMA_VERSION/.test(head[i - 1] ?? ""))
            continue;
        const m = head[i].match(/['"](\d{1,2})\.(\d{3})(\d{3})['"]/) ?? head[i].match(/['"]([4-7])\.(\d{1,4})()['"]/);
        if (!m)
            continue;
        const v = m[3] ? `${Number(m[1])}.${Number(m[2])}` : m[1];
        return movableTypeLacksFix(v) ? old(i, v, false, " This release was read from the number of its database layout, so confirm it on the System Information page.") : null;
    }
    return null;
}
/** The setup page itself. Every update puts it back, and nobody needs it once the site is set up. */
export function movableTypeWizard(path, lines) {
    if (!/(?:^|[\\/])mt-wizard\.f?cgi$/i.test(path))
        return null;
    const index = lines.findIndex((t) => /\bMT::(?:App::Wizard|Bootstrap)\b/.test(t));
    if (index < 0)
        return null;
    return {
        index, name: MT_WIZARD_FINDING, severity: "medium", title: "Movable Type's setup page is still among the site's files",
        fix: "Delete mt-wizard.cgi. It is only needed the day the program is installed, and every update puts it back. In releases before 9.3.2, 9.0.12 and 8.8.8, and in PowerCMS without its own patch, a stranger who can reach it can run commands on the server (CVE-2026-125615), and attackers are doing it. On a server that runs Movable Type under PSGI, deleting the file may not close the page, so ask its maker. If this folder is only a copy of the program and no site runs from it, nothing is open here.",
    };
}
const SET = /(?:^|[\s"'{,;])(?:MOVABLE_?TYPE|MTOS)_(?:VERSION|VER|TAG)["']?\s*[:=\s]\s*["']?(v?\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)(?=["'\s,;}]|$)/i;
const IMAGE = /(?:^|[\s"'=/])movable-?type:(v?\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)(?=["'\s@]|$)/i;
/** Setup files that name an old release. Comments must already be gone. */
export function movableTypeSet(lines) {
    const out = [];
    lines.forEach((t, i) => {
        if (t.length > 2000 || !/movable|mtos/i.test(t))
            return;
        const m = t.match(SET) ?? t.match(IMAGE);
        if (m && movableTypeLacksFix(m[1]))
            out.push(old(i, m[1]));
    });
    return out;
}
