// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Reads the files in a folder that the scanner looks at.
// A folder or file that can't be read (no permission, removed mid-scan) is noted and skipped,
// so one locked folder can't stop the whole scan.
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { livewireInLock, readsComposerLock } from "./livewire.js";
import { findPoisoned, LOCK_READ_MAX } from "./poisoned.js";
import { readsLock, shouldScan } from "./scan.js";
import { viteInLock } from "./vite.js";
function reasonOf(e) {
    const code = String(e?.code ?? "");
    if (code === "EACCES" || code === "EPERM")
        return "permission denied";
    if (code === "ENOENT")
        return "removed during the scan";
    return code || (e instanceof Error ? e.message : String(e));
}
/**
 * File bytes as text. UTF-16 files with a byte-order mark (common for files saved by Windows tools
 * and PowerShell) are decoded as UTF-16, so they are scanned instead of being taken for binary.
 */
export function decodeText(buf) {
    if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe)
        return new TextDecoder("utf-16le").decode(buf.subarray(2));
    if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff)
        return new TextDecoder("utf-16be").decode(buf.subarray(2));
    if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf)
        return new TextDecoder("utf-8").decode(buf.subarray(3));
    return new TextDecoder("utf-8").decode(buf);
}
/** Throws a plain-English error when the folder itself is missing or isn't a folder. */
export function walkFolder(root) {
    if (!existsSync(root))
        throw new Error(`Can't scan ${root}: that folder doesn't exist.`);
    if (!statSync(root).isDirectory())
        throw new Error(`Can't scan ${root}: that's a file, not a folder.`);
    const res = { files: [], unreadable: [] };
    const visit = (dir) => {
        let names;
        try {
            names = readdirSync(dir);
        }
        catch (e) {
            if (dir === root)
                throw new Error(`Can't scan ${root}: ${reasonOf(e)}.`);
            res.unreadable.push({ path: relative(root, dir).split("\\").join("/") + "/", reason: reasonOf(e) });
            return;
        }
        for (const name of names) {
            const full = join(dir, name);
            const rel = relative(root, full).split("\\").join("/");
            // lstat: symbolic links are skipped, so a broken or looping link can't stop the scan.
            let st;
            try {
                st = lstatSync(full);
            }
            catch (e) {
                res.unreadable.push({ path: rel, reason: reasonOf(e) });
                continue;
            }
            if (st.isDirectory()) {
                if (name !== ".git" && shouldScan(`${rel}/x`))
                    visit(full);
            }
            else if (st.isFile() && st.size <= 1_000_000 && shouldScan(rel)) {
                try {
                    res.files.push({ path: rel, content: decodeText(readFileSync(full)) });
                }
                catch (e) {
                    res.unreadable.push({ path: rel, reason: reasonOf(e) });
                }
            }
            else if (st.isFile() && st.size <= LOCK_READ_MAX && (readsLock(rel) || readsComposerLock(rel))) {
                // A lock file is only kept when it names a poisoned release, or installs Vite or Livewire: nothing else here reads one, and they are large.
                try {
                    const content = decodeText(readFileSync(full));
                    if (livewireInLock(rel, content) || (readsLock(rel) && (findPoisoned(rel, content.split(/\r?\n/)).length || viteInLock(rel, content))))
                        res.files.push({ path: rel, content });
                }
                catch (e) {
                    res.unreadable.push({ path: rel, reason: reasonOf(e) });
                }
            }
        }
    };
    visit(root);
    return res;
}
/** True when a file sits at a path the walk skipped (the path itself, or inside a skipped folder). */
export function inSkipped(file, skipped) {
    return skipped.some((u) => (u.path.endsWith("/") ? file.startsWith(u.path) : file === u.path));
}
/** One line saying how many paths couldn't be read, naming the first few. Empty when nothing was skipped. */
export function skippedLine(skipped, max = 5) {
    if (!skipped.length)
        return "";
    const list = skipped.slice(0, max).map((u) => `${u.path} (${u.reason})`).join(", ");
    return `Skipped ${skipped.length} path${skipped.length === 1 ? "" : "s"} that couldn't be read: ${list}${skipped.length > max ? `, and ${skipped.length - max} more` : ""}. Everything else was scanned.`;
}
export function walk(root) {
    return walkFolder(root).files;
}
