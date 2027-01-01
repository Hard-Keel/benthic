// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Trailing comments: `x = rsa_sign(m)  # TODO move off RSA` uses RSA once, and the comment must not
// count a second time; `timeout = 30  # was RSA-1024 before` uses nothing. Strings are left alone.
const HASH_COMMENT = /\.(py|pyw|rb|sh|bash|zsh|ya?ml|toml|ini|conf|cfg|cnf|tf|tfvars|hcl|pl|pm|r|ex|exs|nim|ps1|properties|env|mk)$|(^|\/)(dockerfile|containerfile|makefile|caddyfile|nginx[^/]*|httpd[^/]*|\.env[^/]*)$/i;
const SLASH_COMMENT = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|go|java|kt|kts|scala|groovy|gradle|c|h|cc|cpp|cxx|hpp|hh|cs|rs|swift|m|mm|sol|dart|zig|php|tf|hcl|jsonc|json5|proto)$/i;
/** A line that is only a comment: //, /*, a * continuation, or # (not a shebang, Rust attribute or C preprocessor line). */
export const COMMENT_LINE = /^\s*(?:\/\/|\/\*|\*(?:\s|\/|$)|#(?![!\[]|include|define|if|else|endif|pragma|import|undef|error))/;
let stylePath;
let styleHere = { hash: false, slash: false };
/** Which comment markers a file's language uses after code on the same line. */
export function commentStyle(path) {
    // Worked out once per file, not once per line.
    if (path !== stylePath) {
        stylePath = path;
        styleHere = { hash: HASH_COMMENT.test(path) || /\.php$/i.test(path), slash: SLASH_COMMENT.test(path) };
    }
    return styleHere;
}
/**
 * The line without any comment that follows code on it, and without inline block comments.
 * Quotes are tracked so that "#fff", "http://x" and '// not a comment' stay. A # only starts a
 * comment at the line start or after whitespace (YAML, shell and TOML rules); a // never directly
 * after a colon, so URLs outside quotes survive.
 */
export function stripTrailingComment(line, path) {
    const style = commentStyle(path);
    if (!style.hash && !style.slash)
        return line;
    if (!(style.hash && line.includes("#")) && !(style.slash && line.includes("/")))
        return line;
    let out = "";
    let quote = null;
    for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (quote) {
            out += c;
            if (c === "\\") {
                out += line[i + 1] ?? "";
                i++;
            }
            else if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'" || c === "`") {
            // An apostrophe inside a word (don't, it's) in a shell or YAML comment-free value isn't a quote.
            if (c === "'" && /[A-Za-z]/.test(line[i - 1] ?? "") && /[A-Za-z]/.test(line[i + 1] ?? "") && style.hash && !style.slash) {
                out += c;
                continue;
            }
            quote = c;
            out += c;
            continue;
        }
        if (style.hash && c === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
            // Not a Rust attribute (#[...]) or a C-style preprocessor line, which never reach here as hash files.
            if (line[i + 1] === "[" || line[i + 1] === "!") {
                out += c;
                continue;
            }
            return out.trimEnd();
        }
        if (style.slash && c === "/" && line[i + 1] === "/" && line[i - 1] !== ":")
            return out.trimEnd();
        if (style.slash && c === "/" && line[i + 1] === "*") {
            const end = line.indexOf("*/", i + 2);
            if (end < 0)
                return out.trimEnd();
            out += " ";
            i = end + 1;
            continue;
        }
        out += c;
    }
    return out;
}
const JS_FILE = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;
// Characters and words after which a / starts a regular expression rather than a division.
const REGEX_BEFORE = /[(,=:[!&|?{};+\-*%<>~^]$/;
const REGEX_WORD = /(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|yield|await)$/;
/**
 * JavaScript and TypeScript regular expression literals with their insides blanked: a pattern that
 * looks for "RSA" names the algorithm, it doesn't use it. The slashes and flags stay, so the line
 * keeps its shape and its length.
 */
export function blankRegexLiterals(line, path) {
    if (!JS_FILE.test(path) || !line.includes("/"))
        return line;
    let out = "";
    let quote = null;
    // Once a literal runs to the end of the line unclosed, no later slash can close one either,
    // so stop looking. Keeps a line of many slashes linear rather than quadratic.
    let unclosed = false;
    for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (quote) {
            out += c;
            if (c === "\\") {
                out += line[i + 1] ?? "";
                i++;
            }
            else if (c === quote)
                quote = null;
            continue;
        }
        if (c === '"' || c === "'" || c === "`") {
            quote = c;
            out += c;
            continue;
        }
        if (!unclosed && c === "/" && line[i + 1] !== "/" && line[i + 1] !== "*") {
            const before = out.trimEnd();
            if (before === "" || REGEX_BEFORE.test(before) || REGEX_WORD.test(before)) {
                // Find the closing slash: not escaped, not inside a [...] class.
                let j = i + 1;
                let inClass = false;
                for (; j < line.length; j++) {
                    const d = line[j];
                    if (d === "\\") {
                        j++;
                        continue;
                    }
                    if (inClass) {
                        if (d === "]")
                            inClass = false;
                    }
                    else if (d === "[")
                        inClass = true;
                    else if (d === "/")
                        break;
                }
                if (j < line.length && j > i + 1) {
                    out += "/" + " ".repeat(j - i - 1) + "/";
                    i = j;
                    continue;
                }
                if (j >= line.length)
                    unclosed = true;
            }
        }
        out += c;
    }
    return out;
}
