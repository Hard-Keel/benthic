// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The project pass: what one file can't see on its own.
//
// Constants imported from other files. A value set in one file is often used in another:
//
//   settings.py   KEY_BITS = 1024                      Crypto.java   public static final String T = "DES/ECB/PKCS5Padding";
//   keys.py       from settings import KEY_BITS        Store.java    Cipher.getInstance(Crypto.T)
//                 rsa.generate_private_key(..., key_size=KEY_BITS)
//
// Values passed into functions. A function that takes the algorithm or key size as a parameter is
// only as safe as what its callers pass:
//
//   def make_key(bits):                                 make_key(1024)   # in another file
//       return rsa.generate_private_key(65537, bits)
//
// For each file this works out the constants it can see from other files (by the name it uses for
// them) and, for each function body, the literal values its parameters receive from calls across the
// project (through up to three functions that pass a parameter on, and from default values when a call
// leaves the argument out). The scanner then reads those lines with the values filled in. It is careful
// rather than complete: a call is followed only when it can name exactly one function (a unique name,
// an imported name, self./this. in the same file, or module.function / Class.method / package.Func),
// and calls from tests and examples don't count, since they often pass weak values on purpose.
//
// Languages: Python, JavaScript and TypeScript, Go, Java, Kotlin and C# for both; C and C++ headers
// for constants.
import { depth, isLiteral } from "./structure.js";
export function familyOf(path) {
    if (/\.(py|pyw)$/i.test(path))
        return "python";
    if (/\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i.test(path) && !/\.d\.[cm]?ts$/i.test(path))
        return "js";
    if (/\.go$/i.test(path))
        return "go";
    if (/\.(java|kt|kts)$/i.test(path))
        return "jvm";
    if (/\.cs$/i.test(path))
        return "cs";
    if (/\.(c|cc|cpp|cxx|h|hh|hpp|m|mm)$/i.test(path))
        return "c";
    return null;
}
const MAX_VALUES = 8;
const ROUNDS = 3;
// A parameter only matters on a line that does something with encryption.
const HINT = /rsa|ecdsa|ecdh|\bdsa|\bdh\b|cipher|getinstance|key_?size|keysize|keylength|key_?bits|modulus|bits\b|curve|md5|sha-?1\b|sha1|\bdes\b|3des|tripledes|rc4|rc2|blowfish|jwt|jws|jose|algorithm|\balgo?\b|\balg\b|sign|generate|crypto|hashlib|digest|hash|ssl|tls|elliptic|secp|prime256|p-?256|p-?384|ed25519|x25519|pkcs/i;
const HINT_FILE = /rsa|ecdsa|ecdh|cipher|getinstance|key_?size|keysize|modulus|curve|md5|sha1|\bdes\b|rc4|jwt|algorithm|crypto|hashlib|digest|elliptic|secp|signing|signature|ssl|tls/i;
function dirOf(p) {
    const i = p.lastIndexOf("/");
    return i < 0 ? "" : p.slice(0, i);
}
function joinPath(dir, rel) {
    const parts = (dir ? dir.split("/") : []).concat(rel.split("/"));
    const out = [];
    for (const p of parts) {
        if (p === "" || p === ".")
            continue;
        if (p === "..") {
            if (!out.length)
                return "\u0000"; // outside the project
            out.pop();
        }
        else
            out.push(p);
    }
    return out.join("/");
}
function baseName(p) {
    return p.slice(p.lastIndexOf("/") + 1).replace(/\.[^.]+$/, "");
}
/** Split a call's or a signature's text on its top-level commas. */
export function splitArgs(text) {
    const out = [];
    let d = 0;
    let quote = null;
    let cur = "";
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (quote) {
            cur += c;
            if (c === "\\")
                cur += text[++i] ?? "";
            else if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'" || c === "`")
            quote = c;
        else if (c === "(" || c === "[" || c === "{" || c === "<")
            d++;
        else if (c === ")" || c === "]" || c === "}" || c === ">")
            d = Math.max(0, d - 1);
        if (c === "," && d === 0) {
            out.push(cur.trim());
            cur = "";
            continue;
        }
        cur += c;
    }
    if (cur.trim())
        out.push(cur.trim());
    return out;
}
/** The text between the bracket at code[idx][col] and its partner, over up to 12 lines. */
function bracketText(code, idx, col) {
    let d = 0;
    let quote = null;
    let text = "";
    for (let j = idx; j < code.length && j < idx + 12; j++) {
        const line = code[j];
        for (let i = j === idx ? col : 0; i < line.length; i++) {
            const c = line[i];
            if (quote) {
                if (c === "\\") {
                    text += c + (line[i + 1] ?? "");
                    i++;
                    continue;
                }
                if (c === quote)
                    quote = null;
                text += c;
                continue;
            }
            if (c === '"' || c === "'" || c === "`")
                quote = c;
            if (c === "(" || c === "[" || c === "{")
                d++;
            else if (c === ")" || c === "]" || c === "}") {
                d--;
                if (d === 0)
                    return { text: text.slice(1), endIdx: j, endCol: i };
            }
            text += c;
            if (text.length > 3000)
                return null;
        }
        quote = null; // strings don't run on over lines here
        text += " ";
    }
    return null;
}
const CONTROL = new Set(["if", "for", "while", "switch", "catch", "return", "new", "else", "throw", "function", "await", "typeof", "do", "try", "using", "lock", "foreach", "when", "sizeof", "with", "elif", "super", "this", "synchronized"]);
function paramList(family, text) {
    const params = [];
    let kwOnly = false;
    for (let part of splitArgs(text)) {
        part = part.replace(/^@\w+(?:\([^)]*\))?\s*/, "").trim();
        if (!part)
            continue;
        if (family === "python") {
            if (part === "*") {
                kwOnly = true;
                continue;
            }
            if (part === "/")
                continue;
            if (part.startsWith("*")) {
                kwOnly = true;
                continue;
            }
            const m = part.match(/^([A-Za-z_]\w*)\s*(?::[^=]+)?(?:=\s*(.+))?$/);
            if (!m)
                return { params, ok: false };
            params.push({ name: m[1], ...(m[2] && isLiteral(m[2]) ? { default: m[2].trim() } : {}), ...(kwOnly ? { kwOnly } : {}) });
        }
        else if (family === "js") {
            if (part.startsWith("..."))
                break;
            const m = part.match(/^(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)\??\s*(?::[^=]+)?(?:=\s*(.+))?$/);
            if (!m)
                return { params, ok: false }; // destructuring: { a, b }
            params.push({ name: m[1], ...(m[2] && isLiteral(m[2]) ? { default: m[2].trim() } : {}) });
        }
        else if (family === "go") {
            // a, b int  →  a and b; bits int; opts ...Option
            const m = part.match(/^([A-Za-z_]\w*)(?:\s+(.+))?$/);
            if (!m)
                return { params, ok: false };
            if (m[2]?.startsWith("..."))
                break;
            params.push({ name: m[1] });
        }
        else if (family === "jvm" && /:/.test(part)) {
            // Kotlin: bits: Int = 2048
            const m = part.match(/^(?:vararg\s+)?(?:va[lr]\s+)?([A-Za-z_]\w*)\s*:[^=]+(?:=\s*(.+))?$/);
            if (!m)
                return { params, ok: false };
            params.push({ name: m[1], ...(m[2] && isLiteral(m[2]) ? { default: m[2].trim() } : {}) });
        }
        else {
            // Java and C#: final int bits; String... xs; int bits = 2048 (C#); ref/out/in/params
            if (/\.\.\.|^params\s/.test(part))
                break;
            const m = part.match(/^(?:(?:final|ref|out|in|this|scoped)\s+)*[A-Za-z_][\w<>\[\],.?\s]*?\s+([A-Za-z_]\w*)\s*(?:=\s*(.+))?$/);
            if (!m)
                return { params, ok: false };
            params.push({ name: m[1], ...(m[2] && isLiteral(m[2]) ? { default: m[2].trim() } : {}) });
        }
    }
    return { params, ok: true };
}
/** The body of a brace language function whose parameters end at code[idx][col]. */
function braceBody(code, idx, col) {
    // The opening brace on this line or the next two, before any ; (an interface or abstract method).
    for (let j = idx; j < code.length && j <= idx + 2; j++) {
        const from = j === idx ? col + 1 : 0;
        const rest = code[j].slice(from);
        const semi = rest.search(/;/);
        const brace = rest.indexOf("{");
        const arrow = rest.search(/=>/);
        if (brace < 0 || (semi >= 0 && semi < brace)) {
            if (semi >= 0)
                return null;
            // JS arrow with an expression body, Kotlin "= expr": the rest of the statement.
            if (arrow >= 0 || /^\s*=(?!=)/.test(rest))
                return { start: j, end: Math.min(code.length - 1, j + 3) };
            continue;
        }
        let d = depth(code[j].slice(from + brace));
        if (d <= 0)
            return { start: j, end: j };
        let k = j;
        while (d > 0 && k + 1 < code.length && k < j + 600) {
            k++;
            d += depth(code[k]);
        }
        return d <= 0 ? { start: j, end: k } : null;
    }
    return null;
}
function pythonBody(code, defIdx, sigEnd) {
    const indent = code[defIdx].match(/^\s*/)[0].length;
    // def f(x): return g(x)  — the body is on the same line.
    if (/:\s*\S/.test(code[sigEnd].slice(code[sigEnd].lastIndexOf(")"))))
        return { start: sigEnd, end: sigEnd };
    let end = sigEnd;
    for (let j = sigEnd + 1; j < code.length && j < sigEnd + 600; j++) {
        if (!code[j].trim())
            continue;
        if (code[j].match(/^\s*/)[0].length <= indent)
            break;
        end = j;
    }
    return end > sigEnd ? { start: sigEnd + 1, end } : null;
}
const DEF_PATTERNS = {
    python: [/^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/],
    js: [
        /(?:^|[^\w$.])(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>)?\s*\(/,
        /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\s*\*?\s*[\w$]*\s*)?\(/,
        /^\s*(?:(?:public|private|protected|static|async|override|readonly|get|set)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>)?\s*\((?=.*\)\s*(?::\s*[^{;=]+)?\{\s*$)/,
    ],
    go: [/^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/],
    jvm: [
        /^\s*(?:(?:public|private|protected|internal|override|open|suspend|inline|operator|infix|tailrec|abstract|final)\s+)*fun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\(/,
        /^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default|strictfp)\s+)*(?:<[^>]+>\s+)?[A-Za-z_][\w<>\[\],.?]*(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*\(/,
    ],
    cs: [/^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|async|override|virtual|sealed|abstract|extern|unsafe|new|partial)\s+)*(?:<[^>]+>\s+)?[A-Za-z_][\w<>\[\],.?]*(?:\s*\[\s*\])*\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(/],
};
function classAt(code, idx, family) {
    const re = family === "python" ? /^\s*class\s+([A-Za-z_]\w*)/ : /\b(?:class|object|interface|struct|record|enum)\s+([A-Za-z_]\w*)/;
    for (let j = idx; j >= 0 && j > idx - 2000; j--) {
        const m = code[j].match(re);
        if (m) {
            if (family === "python" && code[j].match(/^\s*/)[0].length >= code[idx].match(/^\s*/)[0].length)
                continue;
            return m[1];
        }
    }
    return undefined;
}
/** Lines inside Python triple-quoted strings (docstrings), which hold examples, not code. */
const DOC_CACHE = new WeakMap();
export function docstringLines(path, code) {
    let out = DOC_CACHE.get(code);
    if (out)
        return out;
    out = new Set();
    DOC_CACHE.set(code, out);
    if (familyOf(path) !== "python")
        return out;
    let open = null;
    code.forEach((l, i) => {
        let at = 0;
        if (open)
            out.add(i);
        for (;;) {
            if (open) {
                const end = l.indexOf(open, at);
                if (end < 0)
                    break;
                open = null;
                at = end + 3;
            }
            else {
                const m = /"{3}|'{3}/.exec(l.slice(at));
                if (!m)
                    break;
                open = m[0];
                at += m.index + 3;
                out.add(i);
            }
        }
    });
    return out;
}
export function functionDefs(f) {
    const family = familyOf(f.path);
    if (!family || family === "c")
        return [];
    const out = [];
    const code = f.code;
    const patterns = DEF_PATTERNS[family];
    for (let idx = 0; idx < code.length; idx++) {
        const line = code[idx];
        if (line.length > 600 || !line.includes("("))
            continue;
        for (const re of patterns) {
            const m = line.match(re);
            if (!m || CONTROL.has(m[1]))
                continue;
            if (family !== "python" && /;\s*$/.test(line))
                continue; // a call or a declaration with no body
            if (family === "jvm" && /^\s*(?:return|new|throw|else)\b/.test(line))
                continue;
            const open = (m.index ?? 0) + m[0].length - 1;
            const sig = bracketText(code, idx, open);
            if (!sig)
                continue;
            const { params, ok } = paramList(family, sig.text);
            if (!ok || !params.length)
                continue;
            const body = family === "python" ? pythonBody(code, idx, sig.endIdx) : braceBody(code, sig.endIdx, sig.endCol);
            if (!body)
                continue;
            const self = family === "python" && /^(self|cls)$/.test(params[0].name);
            out.push({ file: f.path, family, name: m[1], owner: classAt(code, idx, family), params: self ? params.slice(1) : params, self, defIdx: idx, start: body.start, end: body.end });
            break;
        }
    }
    return out;
}
function buildIndex(files, goMods) {
    const pyModules = new Map();
    const goPackages = new Map();
    const classes = new Map();
    const add = (m, k, v) => {
        const l = m.get(k);
        if (l)
            l.push(v);
        else
            m.set(k, [v]);
    };
    for (const f of files) {
        const fam = familyOf(f.path);
        if (fam === "python") {
            const parts = f.path.replace(/\.pyw?$/i, "").split("/");
            if (parts[parts.length - 1] === "__init__")
                parts.pop();
            for (let i = 0; i < parts.length; i++)
                add(pyModules, parts.slice(i).join("."), f.path);
        }
        else if (fam === "go") {
            const pkg = f.code.slice(0, 60).map((l) => l.match(/^\s*package\s+([A-Za-z_]\w*)/)).find(Boolean);
            if (pkg && pkg[1] !== "main" && !goPackages.has(dirOf(f.path)))
                goPackages.set(dirOf(f.path), pkg[1]);
            else if (pkg && !goPackages.has(dirOf(f.path)))
                goPackages.set(dirOf(f.path), pkg[1]);
        }
        else if (fam === "jvm" || fam === "cs") {
            const names = new Set([baseName(f.path)]);
            for (const l of f.code) {
                const m = l.match(/^\s*(?:(?:public|internal|static|final|abstract|sealed|partial|data|open)\s+)*(?:class|interface|object|enum|record|struct)\s+([A-Za-z_]\w*)/);
                if (m)
                    names.add(m[1]);
            }
            for (const n of names)
                add(classes, `${fam}:${n}`, f.path);
        }
    }
    return { files: new Map(files.map((f) => [f.path, f])), pyModules, goMods, goPackages, classes };
}
function pyResolve(ix, from, mod) {
    if (mod.startsWith(".")) {
        const dots = mod.match(/^\.+/)[0].length;
        let dir = dirOf(from);
        for (let i = 1; i < dots; i++)
            dir = dirOf(dir);
        const rest = mod.slice(dots).split(".").filter(Boolean).join("/");
        const base = rest ? joinPath(dir, rest) : dir;
        for (const c of [`${base}.py`, `${base}/__init__.py`])
            if (ix.files.has(c))
                return c;
        return null;
    }
    const hit = ix.pyModules.get(mod);
    return hit && hit.length === 1 ? hit[0] : null;
}
function jsResolve(ix, from, spec) {
    if (!spec.startsWith("."))
        return null;
    const base = joinPath(dirOf(from), spec);
    const stems = [base, base.replace(/\.(m|c)?js$/, (_, x) => `.${x ?? ""}ts`), base.replace(/\.jsx$/, ".tsx")];
    for (const s of stems) {
        for (const ext of ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", "/index.ts", "/index.tsx", "/index.js", "/index.mjs"]) {
            if (ix.files.has(s + ext))
                return s + ext;
        }
    }
    return null;
}
function goPackageFiles(ix, dir) {
    const out = [];
    for (const p of ix.files.keys())
        if (dirOf(p) === dir && /\.go$/.test(p) && !/_test\.go$/.test(p))
            out.push(p);
    return out;
}
function importsOf(ix, f) {
    const imp = { names: new Map(), qualifiers: new Map(), star: [] };
    const fam = familyOf(f.path);
    const code = f.code;
    const joinFrom = (idx, stop) => {
        let t = code[idx];
        for (let j = idx + 1; j < code.length && j < idx + 40 && !stop.test(t); j++)
            t += " " + code[j].trim();
        return t;
    };
    if (fam === "python") {
        for (let i = 0; i < code.length; i++) {
            const l = code[i];
            if (!/^\s*(from|import)\s/.test(l))
                continue;
            let m = l.match(/^\s*from\s+([\w.]+)\s+import\s+(.+)$/);
            if (m) {
                const text = m[2].includes("(") && !m[2].includes(")") ? joinFrom(i, /\)/).replace(/^.*?import\s+/, "") : m[2];
                const target = pyResolve(ix, f.path, m[1]);
                for (const part of text.replace(/[()]/g, "").split(",")) {
                    const a = part.trim().match(/^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
                    if (part.trim() === "*" && target)
                        imp.star.push(target);
                    if (!a)
                        continue;
                    const local = a[2] ?? a[1];
                    // from pkg import submodule
                    const sub = pyResolve(ix, f.path, m[1].endsWith(".") ? m[1] + a[1] : `${m[1]}.${a[1]}`);
                    if (sub)
                        imp.qualifiers.set(local, [sub]);
                    else if (target)
                        imp.names.set(local, { file: target, name: a[1] });
                }
                continue;
            }
            m = l.match(/^\s*import\s+(.+)$/);
            if (m) {
                for (const part of m[1].split(",")) {
                    const a = part.trim().match(/^([\w.]+)(?:\s+as\s+([A-Za-z_]\w*))?$/);
                    if (!a)
                        continue;
                    const target = pyResolve(ix, f.path, a[1]);
                    if (target)
                        imp.qualifiers.set(a[2] ?? a[1], [target]);
                }
            }
        }
    }
    else if (fam === "js") {
        for (let i = 0; i < code.length; i++) {
            const l = code[i];
            if (/^\s*import\s/.test(l) && !/^\s*import\s+type\s/.test(l)) {
                const t = joinFrom(i, /\bfrom\s*["']|^\s*import\s*["']/);
                const spec = t.match(/\bfrom\s*["']([^"']+)["']/)?.[1];
                const target = spec ? jsResolve(ix, f.path, spec) : null;
                if (!target)
                    continue;
                const ns = t.match(/\*\s+as\s+([A-Za-z_$][\w$]*)/);
                if (ns)
                    imp.qualifiers.set(ns[1], [target]);
                const named = t.match(/\{([^}]*)\}/);
                if (named) {
                    for (const part of named[1].split(",")) {
                        const a = part.trim().replace(/^type\s+/, "").match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
                        if (a)
                            imp.names.set(a[2] ?? a[1], { file: target, name: a[1] });
                    }
                }
                continue;
            }
            const r = l.match(/^\s*(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\(\s*["']([^"']+)["']\s*\)/);
            if (r) {
                const target = jsResolve(ix, f.path, r[2]);
                if (!target)
                    continue;
                if (r[1].startsWith("{")) {
                    for (const part of r[1].slice(1, -1).split(",")) {
                        const a = part.trim().match(/^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/);
                        if (a)
                            imp.names.set(a[2] ?? a[1], { file: target, name: a[1] });
                    }
                }
                else
                    imp.qualifiers.set(r[1], [target]);
            }
        }
    }
    else if (fam === "go") {
        const dir = dirOf(f.path);
        // The same package: the other files in the folder.
        imp.star.push(...goPackageFiles(ix, dir).filter((p) => p !== f.path));
        const paths = [];
        for (let i = 0; i < code.length && i < 400; i++) {
            const one = code[i].match(/^\s*import\s+(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"/);
            if (one)
                paths.push({ alias: one[1], path: one[2] });
            if (/^\s*import\s*\(\s*$/.test(code[i])) {
                for (let j = i + 1; j < code.length && !/^\s*\)/.test(code[j]); j++) {
                    const m = code[j].match(/^\s*(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"/);
                    if (m)
                        paths.push({ alias: m[1], path: m[2] });
                }
            }
        }
        for (const p of paths) {
            const mod = ix.goMods.filter((g) => p.path === g.module || p.path.startsWith(g.module + "/")).sort((a, b) => b.module.length - a.module.length)[0];
            if (!mod)
                continue;
            const target = joinPath(mod.dir, p.path.slice(mod.module.length).replace(/^\//, ""));
            const pkgFiles = goPackageFiles(ix, target);
            if (!pkgFiles.length)
                continue;
            if (p.alias === ".")
                imp.star.push(...pkgFiles);
            else if (p.alias !== "_")
                imp.qualifiers.set(p.alias ?? ix.goPackages.get(target) ?? p.path.split("/").pop(), pkgFiles);
        }
    }
    else if (fam === "jvm" || fam === "cs") {
        for (const l of code.slice(0, 400)) {
            const s = fam === "jvm" ? l.match(/^\s*import\s+static\s+([\w.]+)\.([A-Za-z_]\w*|\*)\s*;?\s*$/) : l.match(/^\s*using\s+static\s+([\w.]+)\s*;/);
            if (!s)
                continue;
            const cls = fam === "jvm" ? s[1] : s[1];
            const simple = cls.split(".").pop();
            const byPath = [...ix.files.keys()].find((p) => p.endsWith(`/${cls.split(".").join("/")}.java`) || p.endsWith(`/${cls.split(".").join("/")}.kt`));
            const hits = byPath ? [byPath] : (ix.classes.get(`${fam}:${simple}`) ?? []);
            if (hits.length !== 1)
                continue;
            if (fam === "cs" || s[2] === "*")
                imp.star.push(hits[0]);
            else
                imp.names.set(s[2], { file: hits[0], name: s[2] });
        }
    }
    else if (fam === "c") {
        for (const l of code.slice(0, 400)) {
            const m = l.match(/^\s*#\s*include\s+"([^"]+)"/);
            if (!m)
                continue;
            const near = joinPath(dirOf(f.path), m[1]);
            if (ix.files.has(near))
                imp.star.push(near);
        }
    }
    return imp;
}
// ---------- constants other files can see ----------
function braceDepths(code) {
    const out = [];
    let d = 0;
    for (const l of code) {
        out.push(d);
        let quote = null;
        for (let i = 0; i < l.length; i++) {
            const c = l[i];
            if (quote) {
                if (c === "\\")
                    i++;
                else if (c === quote)
                    quote = null;
                continue;
            }
            if (c === '"' || c === "'" || c === "`")
                quote = c;
            else if (c === "{")
                d++;
            else if (c === "}")
                d = Math.max(0, d - 1);
        }
    }
    return out;
}
/** The constants a file offers to the others: module level, exported, public static final. */
function exportsOf(f, cache) {
    const hit = cache.get(f.path);
    if (hit)
        return hit;
    const out = new Map();
    cache.set(f.path, out);
    if (f.sideline)
        return out;
    const fam = familyOf(f.path);
    const depths = fam === "go" || fam === "c" ? braceDepths(f.code) : [];
    const exportList = new Set();
    if (fam === "js") {
        // export { A, B as C }; module.exports = { A, B }; exports.A = A; module.exports.A = A
        for (const l of f.code) {
            const m = l.match(/^\s*(?:export|module\.exports\s*=)\s*\{([^}]*)\}\s*;?\s*$/);
            if (m)
                for (const n of m[1].split(","))
                    exportList.add(n.trim().split(/\s+as\s+|\s*:/)[0]);
            const e = l.match(/^\s*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$/);
            if (e && e[1] === e[2])
                exportList.add(e[1]);
        }
    }
    for (const [name, k] of f.consts) {
        const text = f.code[k.line - 1] ?? "";
        let ok = false;
        if (fam === "python")
            ok = /^\S/.test(text) && !docstringLines(f.path, f.code).has(k.line - 1);
        else if (fam === "js")
            ok = /^export\s/.test(text) || (/^(?:const|let|var)\s/.test(text) && exportList.has(name));
        else if (fam === "go")
            ok = depths[k.line - 1] === 0 && !/:=/.test(text);
        else if (fam === "jvm")
            ok = !/\bprivate\b/.test(text) && ((/\bstatic\b/.test(text) && /\bfinal\b/.test(text)) || /\bconst\s+val\b/.test(text) || (/^\S/.test(text) && /^\s*(?:val|const)\b/.test(text)));
        else if (fam === "cs")
            ok = !/\bprivate\b/.test(text) && (/\bconst\b/.test(text) || (/\bstatic\b/.test(text) && /\breadonly\b/.test(text))) && /\b(public|internal)\b/.test(text);
        else if (fam === "c")
            ok = depths[k.line - 1] === 0;
        if (ok)
            out.set(name, { ...k, name, file: f.path, via: [{ file: f.path, line: k.line, note: `${name} = ${k.value}` }] });
    }
    return out;
}
function argValue(arg, f, ctx) {
    const v = arg.trim();
    if (isLiteral(v))
        return { value: v, line: 0 };
    const k = f.consts.get(v) ?? ctx.imported.get(v);
    if (k)
        return k;
    return /^[A-Za-z_$][\w$]*$/.test(v) ? "param" : null;
}
/** Each argument bound to a parameter: positional, then Python and Kotlin keyword, C# named. */
function bindArgs(def, args) {
    const bound = new Map();
    let pos = 0;
    for (const a of args) {
        if (/^\*|^\.\.\./.test(a))
            return { bound, ok: false }; // *args, ...spread
        const kw = def.family === "cs" ? a.match(/^([A-Za-z_]\w*)\s*:(?!:)\s*(.+)$/) : def.family === "python" || def.family === "jvm" ? a.match(/^([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$/) : null;
        if (kw && def.params.some((p) => p.name === kw[1])) {
            bound.set(kw[1], kw[2]);
            continue;
        }
        const p = def.params[pos++];
        if (!p || p.kwOnly)
            return { bound, ok: bound.size > 0 };
        bound.set(p.name, a);
    }
    return { bound, ok: true };
}
export function projectContext(files, goMods = []) {
    const ix = buildIndex(files, goMods);
    const exportCache = new Map();
    const out = new Map();
    const importsCache = new Map();
    // Constants each file can see from the others.
    for (const f of files) {
        const fam = familyOf(f.path);
        const ctx = { imported: new Map(), params: [] };
        out.set(f.path, ctx);
        if (!fam)
            continue;
        const imp = importsOf(ix, f);
        importsCache.set(f.path, imp);
        const set = (name, k) => {
            if (!f.consts.has(name) && !ctx.imported.has(name))
                ctx.imported.set(name, k);
        };
        for (const [local, from] of imp.names) {
            const k = exportsOf(ix.files.get(from.file), exportCache).get(from.name);
            if (k)
                set(local, k);
        }
        for (const file of imp.star)
            for (const [n, k] of exportsOf(ix.files.get(file), exportCache))
                set(n, k);
        for (const [q, targets] of imp.qualifiers)
            for (const t of targets)
                for (const [n, k] of exportsOf(ix.files.get(t), exportCache))
                    set(`${q}.${n}`, k);
        if (fam === "jvm" || fam === "cs") {
            // Class.CONST: only the names this file uses.
            for (const l of f.code) {
                if (!l.includes("."))
                    continue;
                for (const m of l.matchAll(/(?<![\w$.])([A-Z][\w]*)\.([A-Za-z_]\w*)\b(?!\s*\()/g)) {
                    const key = `${m[1]}.${m[2]}`;
                    if (ctx.imported.has(key))
                        continue;
                    const hits = ix.classes.get(`${fam}:${m[1]}`) ?? [];
                    if (hits.length !== 1 || hits[0] === f.path)
                        continue;
                    const k = exportsOf(ix.files.get(hits[0]), exportCache).get(m[2]);
                    if (k)
                        set(key, k);
                }
            }
        }
    }
    // Functions whose body does something with encryption using a parameter.
    const defsCache = new Map();
    const defsOf = (path) => {
        let d = defsCache.get(path);
        if (!d)
            defsCache.set(path, (d = functionDefs(ix.files.get(path))));
        return d;
    };
    const uses = new Map(); // the parameters used on encryption lines
    for (const f of files) {
        if (f.sideline || !familyOf(f.path) || familyOf(f.path) === "c")
            continue;
        if (!f.code.some((l) => HINT_FILE.test(l)))
            continue;
        for (const def of defsOf(f.path)) {
            const names = new RegExp(`(?<![\\w$.])(${def.params.map((p) => p.name.replace(/\$/g, "\\$")).join("|")})(?![\\w$])`, "g");
            for (let i = def.start; i <= def.end; i++) {
                const l = f.code[i];
                if (!l || !HINT.test(l))
                    continue;
                for (const m of l.matchAll(names))
                    (uses.get(def) ?? uses.set(def, new Set()).get(def)).add(m[1]);
            }
        }
    }
    if (!uses.size)
        return out;
    const byName = new Map(); // family:name → defs
    const register = (d) => {
        const k = `${d.family}:${d.name}`;
        const l = byName.get(k);
        if (!l)
            byName.set(k, [d]);
        else if (!l.includes(d))
            l.push(d);
    };
    for (const d of uses.keys())
        register(d);
    /** The one function a call names, or null. */
    const resolve = (f, fam, qual, name) => {
        const imp = importsCache.get(f.path);
        const inFile = (file, owner) => {
            const ds = defsOf(file).filter((d) => d.name === name && (owner === undefined || d.owner === owner));
            return ds.length === 1 ? ds[0] : null;
        };
        if (!qual) {
            const from = imp?.names.get(name);
            if (from)
                return inFile(from.file);
            const local = defsOf(f.path).filter((d) => d.name === name && !d.self);
            if (local.length)
                return local.length === 1 ? local[0] : null;
            const all = (byName.get(`${fam}:${name}`) ?? []).filter((d) => !d.self);
            if (all.length !== 1)
                return null;
            // Go: a plain call reaches only the same package.
            if (fam === "go" && dirOf(all[0].file) !== dirOf(f.path))
                return null;
            // Python and JS: a function from another file needs an import (checked above).
            if ((fam === "python" || fam === "js") && all[0].file !== f.path)
                return null;
            return all[0];
        }
        if (qual === "self" || qual === "this" || qual === "cls") {
            const d = inFile(f.path);
            return d && (fam !== "python" || d.self) ? d : null;
        }
        const targets = imp?.qualifiers.get(qual);
        if (targets) {
            const ds = targets.flatMap((t) => defsOf(t).filter((d) => d.name === name && !d.self));
            return ds.length === 1 ? ds[0] : null;
        }
        if (fam === "jvm" || fam === "cs" || fam === "python") {
            // Class.method: a static method on a class the project defines once. In Python the class
            // has to be defined in this file or imported by name, since another package may have a
            // class of the same name.
            const pyFrom = fam === "python" ? imp?.names.get(qual) : undefined;
            const files2 = fam === "python" ? (pyFrom ? [pyFrom.file] : [f.path]) : (ix.classes.get(`${fam}:${qual}`) ?? []);
            const ds = files2.flatMap((t) => defsOf(t).filter((d) => d.name === name && d.owner === qual));
            return ds.length === 1 ? ds[0] : null;
        }
        return null;
    };
    // Call sites, in rounds: a function that passes its own parameter on is followed back to its callers.
    const calls = [];
    let wanted = new Set(byName.keys());
    const scannedFor = new Set();
    const forwards = new Map();
    for (let round = 0; round < ROUNDS && wanted.size; round++) {
        const next = new Set();
        const names = new Set([...wanted].map((k) => k.slice(k.indexOf(":") + 1)));
        for (const k of wanted)
            scannedFor.add(k);
        for (const f of files) {
            const fam = familyOf(f.path);
            if (!fam || fam === "c" || f.sideline)
                continue;
            const code = f.code;
            const docs = docstringLines(f.path, code);
            for (let idx = 0; idx < code.length; idx++) {
                const l = code[idx];
                if (l.length > 1000 || !l.includes("(") || docs.has(idx))
                    continue;
                for (const m of l.matchAll(/(?<![\w$.])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g)) {
                    const name = m[2];
                    if (!names.has(name) || !wanted.has(`${fam}:${name}`))
                        continue;
                    const def = resolve(f, fam, m[1], name);
                    if (!def || (def.file === f.path && def.defIdx === idx))
                        continue;
                    if (def.self && !m[1])
                        continue;
                    const args = bracketText(code, idx, (m.index ?? 0) + m[0].length - 1);
                    if (!args)
                        continue;
                    calls.push({ file: f.path, idx, def, args: splitArgs(args.text) });
                    // An argument that is the calling function's own parameter: follow that function too.
                    const enclosing = defsOf(f.path).filter((d) => d.start <= idx && idx <= d.end).sort((a, b) => a.end - a.start - (b.end - b.start))[0];
                    if (enclosing && splitArgs(args.text).some((a) => enclosing.params.some((p) => a.replace(/^\w+\s*[=:]\s*/, "") === p.name))) {
                        (forwards.get(enclosing) ?? forwards.set(enclosing, new Set()).get(enclosing)).add(def);
                        const k = `${enclosing.family}:${enclosing.name}`;
                        register(enclosing);
                        if (!scannedFor.has(k))
                            next.add(k);
                    }
                }
            }
        }
        wanted = next;
    }
    // Values for each parameter, starting from literals and constants, then passed along.
    const values = new Map();
    const addValue = (def, param, k) => {
        let m = values.get(def);
        if (!m)
            values.set(def, (m = new Map()));
        const list = m.get(param) ?? [];
        if (list.length >= MAX_VALUES || list.some((x) => x.value === k.value))
            return false;
        list.push(k);
        m.set(param, list);
        return true;
    };
    const callsTo = new Map();
    for (const c of calls)
        (callsTo.get(c.def) ?? callsTo.set(c.def, []).get(c.def)).push(c);
    const fnLabel = (d) => `${d.owner && d.family !== "go" ? `${d.owner}.` : ""}${d.name}()`;
    // Defaults: when a call leaves the argument out, or no call to the function was found.
    for (const [def, cs] of callsTo) {
        for (const p of def.params) {
            if (!p.default)
                continue;
            if (cs.some((c) => !bindArgs(def, c.args).bound.has(p.name)))
                addValue(def, p.name, { value: p.default, line: def.defIdx + 1, file: def.file, via: [{ file: def.file, line: def.defIdx + 1, note: `${p.name} defaults to ${p.default}` }] });
        }
    }
    for (const def of new Set([...byName.values()].flat())) {
        if (callsTo.has(def))
            continue;
        for (const p of def.params)
            if (p.default)
                addValue(def, p.name, { value: p.default, line: def.defIdx + 1, file: def.file, via: [{ file: def.file, line: def.defIdx + 1, note: `${p.name} defaults to ${p.default}` }] });
    }
    for (let pass = 0; pass <= ROUNDS; pass++) {
        let changed = false;
        for (const c of calls) {
            const f = ix.files.get(c.file);
            const ctx = out.get(c.file);
            const { bound, ok } = bindArgs(c.def, c.args);
            if (!ok)
                continue;
            const enclosing = defsOf(c.file).filter((d) => d.start <= c.idx && c.idx <= d.end).sort((a, b) => a.end - a.start - (b.end - b.start))[0];
            for (const [param, arg] of bound) {
                const v = argValue(arg, f, ctx);
                if (!v)
                    continue;
                const callVia = { file: c.file, line: c.idx + 1, note: `${fnLabel(c.def)} is called with ${param} = ${v === "param" ? arg.trim() : v.value}` };
                if (v === "param") {
                    const from = enclosing && values.get(enclosing)?.get(arg.trim());
                    if (!from)
                        continue;
                    for (const k of from) {
                        const via = [...(k.via ?? []), { ...callVia, note: `${fnLabel(c.def)} is called with ${param} = ${arg.trim()} (${k.value})` }];
                        if (via.length <= ROUNDS + 2 && addValue(c.def, param, { value: k.value, line: c.idx + 1, file: c.file, via }))
                            changed = true;
                    }
                }
                else if (addValue(c.def, param, { value: v.value, line: c.idx + 1, file: c.file, via: [...(v.via ?? (v.line && v.name ? [{ file: c.file, line: v.line, note: `${v.name} = ${v.value}` }] : [])), callVia] }))
                    changed = true;
            }
        }
        if (!changed)
            break;
    }
    for (const [def, m] of values) {
        if (!uses.has(def))
            continue;
        const used = uses.get(def);
        const vals = new Map([...m].filter(([p]) => used.has(p)));
        if (vals.size)
            out.get(def.file)?.params.push({ start: def.start, end: def.end, values: vals });
    }
    return out;
}
/** The module path of each go.mod in the project, and the folder it covers. */
export function goModules(files) {
    const out = [];
    for (const f of files) {
        if (!/(^|\/)go\.mod$/.test(f.path))
            continue;
        const m = f.content.match(/^\s*module\s+(\S+)/m);
        if (m)
            out.push({ module: m[1].replace(/^"|"$/g, ""), dir: dirOf(f.path) });
    }
    return out;
}
