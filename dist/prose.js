// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Text that names an algorithm without using it: sentences in strings, translation catalogs, and the
// rows of a detection table (a scanner's own list of what to look for, or a list of findings).
// "Your files are protected with ML-KEM-768" is a label shown to people; { name: "ECDH", severity: "high" }
// is a rule that looks for ECDH. Neither runs any encryption.
// Translation folders and catalog formats.
export const LOCALE_PATH = /(^|\/)(locales?|i18n|l10n|translations?|nls)\/|\.(po|pot|xliff|xlf|ftl|strings|arb|resx)$/i;
// Catalogs named for their language: en.json, de-DE.json, pt_BR.yml, messages.fr.json, strings-es.properties.
const LANGS = "ar|bg|bn|ca|cs|da|de|el|en|es|et|fa|fi|fr|he|hi|hr|hu|id|it|ja|ko|lt|lv|ms|nb|nl|nn|no|pl|pt|ro|ru|sk|sl|sr|sv|sw|ta|th|tr|uk|ur|vi|zh";
const LANG_FILE = new RegExp(`(^|/)(?:(?:messages|strings|translations?|lang|locale|i18n)[._-])?(?:${LANGS})(?:[-_][A-Za-z]{2,4})?\\.(json|ya?ml|properties|toml)$`, "i");
const DATA_FILE = /\.(json|ya?ml|properties|toml)$/i;
/** A word of a sentence: letters, perhaps with the punctuation that ends a word. */
const WORD = /^[A-Za-z][a-z]+[.,;:!?)"']*$/;
/**
 * Whether a file is a translation catalog: by its folder or name, or a data file whose values are
 * mostly sentences.
 */
export function isTranslationFile(path, lines) {
    if (LOCALE_PATH.test(path) || LANG_FILE.test(path))
        return true;
    if (!DATA_FILE.test(path))
        return false;
    let values = 0;
    let sentences = 0;
    for (const line of lines.slice(0, 400)) {
        const m = line.match(/^\s*["']?[\w.$-]+["']?\s*[:=]\s*["']?(.+?)["']?\s*,?\s*$/);
        if (!m || /^[[{]$/.test(m[1]))
            continue;
        values++;
        if (m[1].split(/\s+/).filter((w) => WORD.test(w)).length >= 3)
            sentences++;
    }
    return values >= 8 && sentences / values >= 0.6;
}
/** The string literals on a line, as [start, end) of their contents. */
function stringsOn(text) {
    const out = [];
    let quote = null;
    let from = 0;
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (quote) {
            if (c === "\\")
                i++;
            else if (c === quote) {
                out.push([from, i]);
                quote = null;
            }
        }
        else if (c === '"' || c === "`" || (c === "'" && !/[A-Za-z]/.test(text[i - 1] ?? ""))) {
            quote = c;
            from = i + 1;
        }
    }
    return out;
}
/**
 * A sentence: three words or more. Not a command line (openssl genrsa -out key.pem 2048), and not
 * fields inside one string, like a Go struct tag (json:"alg" jsonschema:"enum=ES256,...").
 */
function isSentence(s) {
    if (/(^|\s)--?[A-Za-z]/.test(s) || /\w[:=]"/.test(s))
        return false;
    return s.split(/\s+/).filter((w) => WORD.test(w)).length >= 3;
}
const PLAIN_VALUE = /\.(ya?ml|properties|toml|ini|cfg|conf)$/i;
/**
 * Whether the text at [start, end) on a line sits in a sentence: inside a string whose contents read
 * as prose, or in a settings file, an unquoted value that does.
 */
export function inProse(text, start, end, path = "") {
    for (const [s, e] of stringsOn(text)) {
        if (e <= start || s >= end)
            continue;
        return isSentence(text.slice(s, e));
    }
    if (PLAIN_VALUE.test(path)) {
        const m = text.match(/^\s*[\w.-]+\s*[:=]\s*/);
        if (m && start >= m[0].length)
            return isSentence(text.slice(m[0].length));
    }
    return false;
}
// A rating, as a detection rule or a finding carries one.
const RATING = /["']?\b(?:severity|risk[_-]?level|confidence|cwe(?:[_-]?id)?)\b["']?\s*[:=]\s*["']?(?:critical|high|medium|moderate|low|info|informational|warning|error|cwe-\d+|\d+)\b/i;
// A rating in a row of values: ("ECDH", re.compile(r"..."), "high").
const ROW_RATING = /,\s*["'](?:critical|high|medium|low)["']\s*[,)\]}]/i;
// What a rule looks for.
const DETECT = /["']?\b(?:pattern|patterns|regex|regexp|match|matcher|detect|detector|example|examples|needle|query)\b["']?\s*[:=]/i;
const REGEX_CTOR = /\bre\.compile\s*\(|\bnew\s+RegExp\s*\(|\bPattern\.compile\s*\(|\bregexp\.MustCompile\s*\(|\bRegex(?:::new)?\s*\(/;
// What names a rule or a finding.
const ID_KEY = /["']?\b(?:id|rule[_-]?id|ruleId|check[_-]?id)\b["']?\s*[:=]\s*["'][\w.:/-]+["']/i;
const TEXT_KEY = /["']?\b(?:description|message|remediation|title|summary)\b["']?\s*[:=]/i;
/**
 * The record a line belongs to: the line itself, or the { ... } it sits in when that is a value in a
 * list or a field (not a function body or a block of code), at most a dozen lines each way.
 */
function recordAround(lines, idx) {
    let start = idx;
    let depth = 0;
    for (let j = idx - 1; j >= Math.max(0, idx - 12); j--) {
        const l = lines[j];
        for (let k = l.length - 1; k >= 0; k--) {
            if (l[k] === "}")
                depth--;
            else if (l[k] === "{")
                depth++;
            if (depth > 0) {
                // A record opens after [ , ( = : or at the start of its line; a block opens after ) or => or a keyword.
                const before = l.slice(0, k).trimEnd();
                if (before === "" || /[[,(=:]$/.test(before))
                    start = j;
                j = -1;
                break;
            }
        }
    }
    if (start === idx)
        return lines[idx];
    let end = idx;
    depth = 0;
    for (let j = start; j <= Math.min(lines.length - 1, idx + 12); j++) {
        for (const c of lines[j])
            depth += c === "{" ? 1 : c === "}" ? -1 : 0;
        end = j;
        if (j >= idx && depth <= 0)
            break;
    }
    return lines.slice(start, end + 1).join("\n");
}
// A record is some of a file's lines joined with "\n", so it can only rate or look for something where
// the whole file, joined the same way, does. Most files do neither, and then no line needs a record.
const TABLE_HINT = new WeakMap();
function mayHoldTable(lines) {
    let hint = TABLE_HINT.get(lines);
    if (hint === undefined) {
        const all = lines.join("\n");
        hint = RATING.test(all) || ROW_RATING.test(all) || DETECT.test(all) || REGEX_CTOR.test(all);
        TABLE_HINT.set(lines, hint);
    }
    return hint;
}
/**
 * Whether a line is part of a detection rule or a finding: a record that rates something and says
 * what it looks for or what it is, or one that says what to look for and names the rule.
 */
export function inDetectionTable(lines, idx) {
    const line = lines[idx];
    if (!line || !line.trim())
        return false;
    if (!mayHoldTable(lines))
        return false;
    const rec = recordAround(lines, idx);
    const rated = RATING.test(rec) || ROW_RATING.test(rec);
    const looks = DETECT.test(rec) || REGEX_CTOR.test(rec);
    const named = ID_KEY.test(rec);
    return (rated && (looks || named || TEXT_KEY.test(rec))) || (looks && named);
}
