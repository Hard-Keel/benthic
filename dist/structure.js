// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A little code structure, without a parser per language: constants defined in a file, and calls that
// run over several lines. Both are common in real code and invisible to a line-by-line match:
//
//   KEY_BITS = 1024                                   const TRANSFORM = "RSA/ECB/PKCS1Padding";
//   key = rsa.generate_private_key(                   Cipher c = Cipher.getInstance(TRANSFORM);
//       public_exponent=65537, key_size=KEY_BITS)
//
// Constants: names given one literal (a string or a whole number) exactly once in the file, by a
// plain assignment, are replaced by that literal where they are used. Calls: a line that opens more
// brackets than it closes is joined with the lines after it until they balance (up to 12 lines).
// Both work on code with comments and regular expression literals already blanked out.
const NAME = "[A-Za-z_$][A-Za-z0-9_$]*";
const LIT = `("(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*'|\`[^\`$\\n]*\`|-?\\d+)`;
const LIT_ONLY = new RegExp(`^${LIT}$`);
/** Whether a piece of code is one literal: a string or a whole number. */
export function isLiteral(text) {
    return text.length < 400 && LIT_ONLY.test(text.trim());
}
// One pattern per language family; group 1 is the name and group 2 the literal.
const DEFS = [
    // JavaScript and TypeScript: const/let/var, class fields (static readonly X = ...).
    { files: /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i, re: new RegExp(`^\\s*(?:export\\s+)?(?:(?:const|let|var)\\s+|(?:(?:public|private|protected|static|readonly)\\s+)+)(${NAME})\\s*(?::\\s*[A-Za-z_][\\w<>\\[\\]|. ]*)?=\\s*${LIT}\\s*(?:as\\s+const\\s*)?;?\\s*$`) },
    // Python and Ruby: NAME = literal (module, class or function level).
    { files: /\.(py|pyw|rb)$/i, re: new RegExp(`^\\s*(${NAME})\\s*(?::\\s*[A-Za-z_][\\w\\[\\], .]*)?=\\s*${LIT}\\s*$`) },
    // Go: const X = ..., var X = ..., X := ..., and X = ... inside a const ( ... ) block.
    { files: /\.go$/i, re: new RegExp(`^\\s*(?:(?:const|var)\\s+)?(${NAME})\\s*(?:[A-Za-z_][\\w.]*\\s*)?:?=\\s*${LIT}\\s*$`) },
    // Java, Kotlin, Scala, C#: typed fields and locals, val/var, const.
    { files: /\.(java|kt|kts|scala|cs)$/i, re: new RegExp(`^\\s*(?:(?:public|private|protected|internal|static|final|const|readonly|override)\\s+)*(?:val|var|[A-Za-z_][\\w<>\\[\\].]*)\\s+(${NAME})\\s*(?::\\s*[A-Za-z_][\\w<>?]*)?=\\s*${LIT}\\s*;?\\s*$`) },
    // C and C++: #define X literal, and const char * / int X = literal.
    { files: /\.(c|cc|cpp|cxx|h|hh|hpp|m|mm)$/i, re: new RegExp(`^\\s*(?:#\\s*define\\s+(${NAME})\\s+${LIT}|(?:static\\s+)?(?:const\\s+)?(?:char\\s*\\*\\s*(?:const\\s+)?|int\\s+|unsigned\\s+|size_t\\s+|long\\s+)(${NAME})(?:\\[\\])?\\s*=\\s*${LIT}\\s*;)\\s*$`) },
    // Rust: const/static X: T = literal; let X = literal;
    { files: /\.rs$/i, re: new RegExp(`^\\s*(?:pub(?:\\([^)]*\\))?\\s+)?(?:const|static|let)\\s+(?:mut\\s+)?(${NAME})\\s*(?::\\s*[^=]+)?=\\s*${LIT}\\s*;\\s*$`) },
    // PHP: const X = ...; define('X', ...); $x = ...;
    { files: /\.php$/i, re: new RegExp(`^\\s*(?:(?:public|private|protected|static|final)\\s+)*(?:const\\s+(${NAME})|\\$(${NAME}))\\s*=\\s*${LIT}\\s*;\\s*$`) },
];
/** Names given one literal exactly once in the file. A name assigned twice is left out, since its value depends on the path taken. */
export function fileConstants(path, code) {
    const def = DEFS.find((d) => d.files.test(path));
    const out = new Map();
    if (!def)
        return out;
    const seen = new Map();
    code.forEach((text, i) => {
        if (text.length > 400)
            return;
        const m = text.match(def.re);
        if (!m)
            return;
        const groups = m.slice(1).filter((g) => g !== undefined);
        let [name, value] = groups.length >= 2 ? [groups[0], groups[groups.length - 1]] : [undefined, undefined];
        // PHP variables keep their $, which is how they are used.
        if (name && /\.php$/i.test(path) && m[2] === name)
            name = "$" + name;
        if (!name || value === undefined)
            return;
        seen.set(name, (seen.get(name) ?? 0) + 1);
        out.set(name, { value, line: i + 1, name });
    });
    // Any other assignment to the same name also makes it ambiguous: X = something_else().
    if (!out.size)
        return out;
    const reassigned = new RegExp(`(?:^|[^\\w$.])(${NAME})\\s*(?:[-+*/|&]?=)(?!=)`, "g");
    for (const text of code)
        for (const m of text.matchAll(reassigned))
            if (out.has(m[1]))
                seen.set(m[1], (seen.get(m[1]) ?? 0) + (def.re.test(text) ? 0 : 1));
    for (const [name, n] of seen)
        if (n !== 1)
            out.delete(name);
    return out;
}
/**
 * The line with each known constant replaced by its literal. Only plain uses are replaced: not a
 * property (obj.X), not a call (X(...)), not the left side of an assignment, and not inside a string.
 * Returns null when nothing changed.
 */
export function substitute(line, consts) {
    if (!consts.size)
        return null;
    const used = [];
    let out = "";
    let i = 0;
    let quote = null;
    while (i < line.length) {
        const c = line[i];
        if (quote) {
            out += c;
            if (c === "\\") {
                out += line[i + 1] ?? "";
                i += 2;
                continue;
            }
            if (c === quote)
                quote = null;
            i++;
            continue;
        }
        if (c === '"' || c === "'" || c === "`") {
            quote = c;
            out += c;
            i++;
            continue;
        }
        const m = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*){0,3}/.exec(line.slice(i));
        if (m && !/[A-Za-z0-9_$.]/.test(line[i - 1] ?? "")) {
            // A dotted name (module.NAME, Class.CONST) when it is known as a whole, else its first part.
            let name = m[0];
            while (name.includes(".") && !consts.has(name))
                name = name.slice(0, name.lastIndexOf("."));
            const after = line.slice(i + name.length);
            const k = consts.get(name);
            if (k && !/^\s*\(/.test(after) && !/^\s*(?:[-+*/|&]?=)(?!=)/.test(after) && !/^\s*:\s*[A-Za-z_]/.test(after.replace(/^\s*:\s*=/, ""))) {
                out += k.value;
                used.push(k);
            }
            else
                out += name;
            i += name.length;
            continue;
        }
        out += c;
        i++;
    }
    return used.length ? { text: out, used } : null;
}
/** Bracket depth change on a line, ignoring brackets inside strings. */
export function depth(code) {
    let d = 0;
    let quote = null;
    for (let i = 0; i < code.length; i++) {
        const c = code[i];
        if (quote) {
            if (c === "\\")
                i++;
            else if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'" || c === "`")
            quote = c;
        else if (c === "(" || c === "[" || c === "{")
            d++;
        else if (c === ")" || c === "]" || c === "}")
            d--;
    }
    return d;
}
/**
 * The statement that starts at code[idx] and runs on over the next lines: joined while brackets stay
 * open, up to 12 lines. Null when the line closes what it opens.
 */
export function statementAt(code, idx) {
    let d = depth(code[idx]);
    if (d <= 0)
        return null;
    // Only a call, a list or an object value left open, not a block body: if (x) {  class A {
    if (!opensValue(code[idx]))
        return null;
    let text = code[idx];
    let j = idx;
    while (d > 0 && j < idx + 11 && j + 1 < code.length) {
        j++;
        text += " " + code[j].trim();
        d += depth(code[j]);
        if (text.length > 2000)
            return null;
    }
    return d <= 0 ? { text, lastIdx: j } : null;
}
/** Whether what a line leaves open is a call's arguments, a list, or an object given as a value. */
function opensValue(code) {
    const stack = [];
    let quote = null;
    for (let i = 0; i < code.length; i++) {
        const c = code[i];
        if (quote) {
            if (c === "\\")
                i++;
            else if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'" || c === "`")
            quote = c;
        else if (c === "(" || c === "[" || c === "{")
            stack.push({ c, at: i });
        else if (c === ")" || c === "]" || c === "}")
            stack.pop();
    }
    if (stack.some((b) => b.c !== "{"))
        return true;
    // Only braces open: an object after = : ( , or return is a value; anything else opens a block.
    const first = stack[0];
    return !!first && /(?:[=:(,]|\breturn)\s*$/.test(code.slice(0, first.at));
}
// ---------- Python import aliases ----------
/**
 * `from Crypto.PublicKey import RSA as PyRSA` lets the code say PyRSA.generate(2048). Rewrites each
 * use of an alias to the name it stands for, so the rules see RSA.generate(2048). Import lines are
 * left as they are.
 */
export function unaliasPython(code) {
    const aliases = new Map();
    for (const line of code) {
        const m = line.match(/^\s*from\s+[\w.]+\s+import\s+\(?([^)#]+)\)?\s*$/) ?? line.match(/^\s*import\s+([\w.]+\s+as\s+\w+(?:\s*,\s*[\w.]+\s+as\s+\w+)*)\s*$/);
        if (!m)
            continue;
        for (const part of m[1].split(",")) {
            const a = part.trim().match(/^([\w.]+)\s+as\s+(\w+)$/);
            if (a && a[2] !== a[1] && /^[A-Za-z_]\w*$/.test(a[1].split(".").pop()))
                aliases.set(a[2], a[1].split(".").pop());
        }
    }
    // `from hashlib import md5` lets the code call md5(data); the rules look for hashlib.md5(data).
    const hashes = new Map();
    for (const line of code) {
        const m = line.match(/^\s*from\s+hashlib\s+import\s+\(?([^)#]+)\)?\s*$/);
        if (!m)
            continue;
        for (const part of m[1].split(",")) {
            const a = part.trim().match(/^(md5|sha1)(?:\s+as\s+(\w+))?$/);
            if (a)
                hashes.set(a[2] ?? a[1], a[1]);
        }
    }
    if (!aliases.size && !hashes.size)
        return code;
    const names = aliases.size ? new RegExp(`(?<![\\w.])(${[...aliases.keys()].join("|")})(?=\\s*\\.)`, "g") : null;
    const calls = hashes.size ? new RegExp(`(?<![\\w.])(${[...hashes.keys()].join("|")})(?=\\s*\\()`, "g") : null;
    return code.map((line) => {
        if (/^\s*(?:from|import)\s/.test(line))
            return line;
        let out = names ? line.replace(names, (n) => aliases.get(n)) : line;
        if (calls && !/^\s*(?:async\s+)?def\s/.test(out))
            out = out.replace(calls, (n) => `hashlib.${hashes.get(n)}`);
        return out;
    });
}
