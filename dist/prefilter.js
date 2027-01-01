// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Speed only: works out which rules could match somewhere in a run of lines, so the rest aren't tried on each one.
// A rule is left out only when no line of the run can match it, so what a scan finds doesn't change.
/** A run ends after this many lines or characters, whichever comes first. Short runs keep a slow pattern from crawling. */
const RUN_LINES = 50;
const RUN_CHARS = 4000;
/** The index after the group that opens at `from`, or -1 when it can't be told. */
function groupEnd(source, from) {
    let depth = 0;
    let inClass = false;
    for (let i = from; i < source.length; i++) {
        const c = source[i];
        if (c === "\\")
            i++;
        else if (inClass)
            inClass = c !== "]";
        else if (c === "[")
            inClass = true;
        else if (c === "(")
            depth++;
        else if (c === ")" && --depth === 0)
            return i + 1;
    }
    return -1;
}
/**
 * A pattern that matches a run of lines wherever the original matches one of them: "not followed by"
 * and "not preceded by" conditions are dropped, since the next line could trip them, and ^ and $ count
 * at every line. It can match more than the original, never less. Null when that can't be promised.
 */
export function loosen(pattern) {
    const { source, flags } = pattern;
    // A back reference counts groups, and dropping a condition could renumber them.
    if (/\\[1-9]|\\k</.test(source) || /[yv]/.test(flags))
        return null;
    let out = "";
    let inClass = false;
    for (let i = 0; i < source.length; i++) {
        const c = source[i];
        if (c === "\\") {
            out += c + (source[++i] ?? "");
            continue;
        }
        if (inClass)
            inClass = c !== "]";
        else if (c === "[")
            inClass = true;
        else if (source.startsWith("(?!", i) || source.startsWith("(?<!", i)) {
            const end = groupEnd(source, i);
            // A condition that is itself repeated leaves its count behind.
            if (end < 0 || /[*+?{]/.test(source[end] ?? ""))
                return null;
            out += "(?:)";
            i = end - 1;
            continue;
        }
        out += c;
    }
    return new RegExp(out, flags.replace(/[gm]/g, "") + "m");
}
const LOOSE = new WeakMap();
/** The rules that could match a line of this text. */
export function couldMatch(rules, text) {
    return rules.filter((r) => {
        if (r.needs && !r.needs.some((n) => text.includes(n)))
            return false;
        let loose = LOOSE.get(r.pattern);
        if (loose === undefined)
            LOOSE.set(r.pattern, (loose = loosen(r.pattern)));
        return !loose || loose.test(text);
    });
}
/** Where the run that starts at `from` ends (the index after its last line). */
export function runEnd(lines, from) {
    let chars = 0;
    let i = from;
    for (; i < lines.length && i - from < RUN_LINES; i++) {
        chars += lines[i].length + 1;
        if (chars > RUN_CHARS && i > from)
            break;
    }
    return Math.max(i, from + 1);
}
