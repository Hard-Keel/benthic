// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A small YAML reader for settings files: maps, lists, strings, numbers, true/false and null, with
// comments, quoted strings and short [a, b] lists. Enough for .quantum-scan.yml, with no dependency.
// Anchors, tags, multi-document files and block strings (| and >) are not read; they get a clear error.
export class YamlError extends Error {
    line;
    constructor(message, line) {
        super(`line ${line}: ${message}`);
        this.line = line;
    }
}
function stripComment(raw) {
    let quote = null;
    for (let i = 0; i < raw.length; i++) {
        const c = raw[i];
        if (quote) {
            if (c === "\\" && quote === '"')
                i++;
            else if (c === quote)
                quote = null;
            continue;
        }
        // A quote opens a string only where a value starts: It's stays plain text.
        if ((c === '"' || c === "'") && (i === 0 || /[\s:\-[,]/.test(raw[i - 1])))
            quote = c;
        else if (c === "#" && (i === 0 || /\s/.test(raw[i - 1])))
            return raw.slice(0, i);
    }
    return raw;
}
function scalar(text, no) {
    const t = text.trim();
    if (t === "" || t === "~" || t === "null")
        return null;
    if (t === "true")
        return true;
    if (t === "false")
        return false;
    if (/^-?\d+(\.\d+)?$/.test(t))
        return Number(t);
    if (t.startsWith('"')) {
        if (!/^"(?:[^"\\]|\\.)*"$/.test(t))
            throw new YamlError("a quoted string isn't closed", no);
        return JSON.parse(t);
    }
    if (t.startsWith("'")) {
        if (!/^'(?:[^']|'')*'$/.test(t))
            throw new YamlError("a quoted string isn't closed", no);
        return t.slice(1, -1).replace(/''/g, "'");
    }
    if (t.startsWith("[")) {
        if (!t.endsWith("]"))
            throw new YamlError("a [ list isn't closed on its line", no);
        const inner = t.slice(1, -1).trim();
        return inner ? splitFlow(inner).map((p) => scalar(p, no)) : [];
    }
    if (t.startsWith("{"))
        throw new YamlError("write a map on its own lines, not as { }", no);
    if (/^[&*!|>]/.test(t))
        throw new YamlError(`"${t[0]}" (anchors, tags and block strings) isn't supported here`, no);
    return t;
}
function splitFlow(text) {
    const out = [];
    let quote = null;
    let cur = "";
    for (const c of text) {
        if (quote) {
            cur += c;
            if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'")
            quote = c;
        if (c === ",") {
            out.push(cur.trim());
            cur = "";
            continue;
        }
        cur += c;
    }
    out.push(cur.trim());
    return out;
}
const KEY = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#:][^:#]*?)\s*:(?:\s+(.*)|\s*)$/;
export function parseYaml(text) {
    const lines = [];
    text.split(/\r?\n/).forEach((raw, i) => {
        if (/^\s*(---|\.\.\.)\s*$/.test(raw)) {
            if (lines.length)
                throw new YamlError("only one document per file", i + 1);
            return;
        }
        if (/^\s*\t/.test(raw))
            throw new YamlError("indent with spaces, not tabs", i + 1);
        const t = stripComment(raw).replace(/\s+$/, "");
        if (!t.trim())
            return;
        lines.push({ indent: t.length - t.trimStart().length, text: t.trim(), no: i + 1 });
    });
    if (!lines.length)
        return null;
    const [value, next] = block(lines, 0, lines[0].indent);
    if (next < lines.length)
        throw new YamlError("this line's indentation doesn't fit the lines above it", lines[next].no);
    return value;
}
function block(lines, i, indent) {
    return lines[i].text === "-" || lines[i].text.startsWith("- ") ? list(lines, i, indent) : map(lines, i, indent);
}
function list(lines, i, indent) {
    const out = [];
    while (i < lines.length && lines[i].indent === indent && (lines[i].text === "-" || lines[i].text.startsWith("- "))) {
        const l = lines[i];
        const rest = l.text.slice(1).trim();
        if (!rest) {
            if (i + 1 < lines.length && lines[i + 1].indent > indent) {
                const [v, n] = block(lines, i + 1, lines[i + 1].indent);
                out.push(v);
                i = n;
            }
            else {
                out.push(null);
                i++;
            }
            continue;
        }
        if (KEY.test(rest) && !/^["'[]/.test(rest)) {
            // - key: value, with more keys on the lines below at the same depth as "key".
            const at = indent + l.text.indexOf(rest);
            const copy = lines.slice();
            copy[i] = { indent: at, text: rest, no: l.no };
            const [v, n] = map(copy, i, at);
            out.push(v);
            i = n;
            continue;
        }
        out.push(scalar(rest, l.no));
        i++;
    }
    return [out, i];
}
function map(lines, i, indent) {
    const out = {};
    while (i < lines.length && lines[i].indent === indent) {
        const l = lines[i];
        if (l.text.startsWith("- "))
            throw new YamlError("a list item where a key was expected", l.no);
        const m = l.text.match(KEY);
        if (!m)
            throw new YamlError(`expected "key: value", found "${l.text}"`, l.no);
        const key = String(scalar(m[1], l.no));
        if (key in out)
            throw new YamlError(`"${key}" is given twice`, l.no);
        i++;
        if (m[2] !== undefined && m[2].trim() !== "") {
            out[key] = scalar(m[2], l.no);
            continue;
        }
        if (i < lines.length && (lines[i].indent > indent || (lines[i].indent === indent && lines[i].text.startsWith("- ")))) {
            const [v, n] = block(lines, i, lines[i].indent);
            out[key] = v;
            i = n;
        }
        else
            out[key] = null;
    }
    if (i < lines.length && lines[i].indent > indent)
        throw new YamlError("this line is indented more than the lines above it", lines[i].no);
    return [out, i];
}
