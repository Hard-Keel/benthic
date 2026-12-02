// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Leaked-credential detection. A bonus check that rides along with the crypto scan.
// Files where settings are written unquoted, one per line: .env files, shell scripts, ini and properties files.
// Dockerfile ENV and ARG lines are checked with the rest of the Dockerfile settings.
export const ENV_STYLE_FILE = /(^|\/)\.env(\.[A-Za-z0-9_-]+)?$|(^|\/)\.envrc$|\.(sh|bash|zsh|ksh|ini|cfg|conf|cnf|properties|env)$/i;
export const SECRET_RULES = [
    { id: "private-key", name: "Private key", pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/ },
    { id: "aws-access-key-id", name: "AWS access key", pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/, group: 1 },
    { id: "aws-secret-access-key", name: "AWS secret access key", pattern: /\b[A-Za-z0-9_]*(?:aws[A-Za-z0-9_]*secret|secret[_-]?access[_-]?key)[A-Za-z0-9_]*["']?\s*[:=]\s*["']?([A-Za-z0-9\/+]{40})(?![A-Za-z0-9\/+=])/i, group: 1, minEntropy: 4 },
    { id: "github-token", name: "GitHub token", pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/, group: 1 },
    { id: "github-fine-grained-pat", name: "GitHub token", pattern: /\b(github_pat_[A-Za-z0-9_]{60,255})\b/, group: 1 },
    { id: "gitlab-pat", name: "GitLab token", pattern: /\b(glpat-[A-Za-z0-9_-]{20,})\b/, group: 1 },
    { id: "slack-token", name: "Slack token", pattern: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/, group: 1 },
    { id: "slack-webhook", name: "Slack webhook", pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/, group: 1 },
    { id: "stripe-secret", name: "Stripe secret key", pattern: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/, group: 1 },
    { id: "google-api-key", name: "Google API key", pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/, group: 1 },
    { id: "anthropic-key", name: "Anthropic API key", pattern: /\b(sk-ant-[A-Za-z0-9_-]{32,})\b/, group: 1 },
    { id: "openai-key", name: "OpenAI API key", pattern: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,})\b/, group: 1 },
    { id: "sendgrid-key", name: "SendGrid key", pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/, group: 1 },
    { id: "npm-token", name: "npm token", pattern: /\b(npm_[A-Za-z0-9]{36})\b/, group: 1 },
    { id: "db-url-password", name: "Database password in URL", pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/'"]+:([^@\s'"]{6,})@/, group: 1, minEntropy: 2.5 },
    {
        id: "generic-assignment",
        name: "Hardcoded secret",
        pattern: /\b[A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)[A-Za-z0-9_]*["']?\s*[:=]\s*["']([^"'\s]{12,})["']/i,
        group: 1,
        minEntropy: 3.5,
    },
    {
        // Unquoted values in settings files and scripts: DB_PASSWORD=Sup3rS3cret99, export API_TOKEN=...
        id: "env-assignment",
        name: "Hardcoded secret",
        pattern: /^\s*(?:export\s+)?([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)[A-Za-z0-9_.-]*)\s*=\s*([^\s"'`$#;|&<>(){}\[\]]{12,})\s*(?:[#;].*)?$/i,
        group: 2,
        minEntropy: 3,
        files: ENV_STYLE_FILE,
    },
];
const PLACEHOLDER = /(example|sample|dummy|changeme|change_me|placeholder|your[_-]|^your|xxxx|\*\*\*\*|<[^>]+>|\$\{|\{\{|process\.env|os\.environ|getenv|redacted|test)/i;
// Documentation tokens like "xoxb-1234567890-abcdefghij".
const FAKE_SEQUENCE = /1234567890|0123456789|abcdefghij|zyxwvutsrq/;
// Names that hold something about a secret, not the secret itself (SECRET_KEY_PREFIX, password_template).
// These words count only as the last word of the name, so DEPLOY_REPO_TOKEN is still a token.
const NOT_A_SECRET_LAST_WORD = new Set(["template", "prefix", "suffix", "header", "headers", "name", "field", "path", "url", "label", "message", "msg", "type", "format", "pattern", "regex", "uid", "class", "checksum", "param", "params", "repo"]);
const NOT_A_SECRET_ANYWHERE = /(tokeniz|hashed|token_?(?:roles_?)?key|invalid|not_?found|expir|permission|^\W*has_|req_?(?:query|body)|_type_|_name_|_path_|_url_)/i;
/** Whether a variable or setting name is about a secret (its name, where it lives) rather than holding one. */
export function notASecretName(name) {
    const clean = name.replace(/^\W+|\W+$/g, "");
    if (NOT_A_SECRET_ANYWHERE.test(clean) || NOT_A_SECRET_ANYWHERE.test(clean.replace(/([a-z0-9])([A-Z])/g, "$1_$2")))
        return true;
    const words = clean.replace(/([a-z0-9])([A-Z])/g, "$1_$2").split(/[^A-Za-z0-9]+/).filter(Boolean);
    return words.length > 1 && NOT_A_SECRET_LAST_WORD.has(words[words.length - 1].toLowerCase());
}
/** The generic "name = value" rule is noisy; drop the shapes that are almost never real secrets. */
function looksLikeSecretAssignment(match, value, line) {
    const name = match.split(/["']?\s*[:=]/)[0].replace(/^\s*export\s+/, "");
    if (notASecretName(name))
        return false;
    if (/^\s*(>>>|\.\.\.)\s/.test(line))
        return false; // doctest example
    if (/^[a-z_-]+$/.test(value))
        return false; // an identifier, like "userauth-gssapi-token"
    if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$/.test(value))
        return false; // a snake_case name, like the table "oauth2_access_token_session"
    if (/\b(?:nosec|nolint:gosec|gitleaks:allow|pragma: allowlist secret|NOSONAR)\b/.test(line))
        return false; // the author marked it as not a secret
    if (value.toLowerCase().startsWith(name.replace(/^\W+/, "").replace(/_/g, "-").toLowerCase()))
        return false; // a constant named for its own value, like a header name
    if (!/^[\x21-\x7e]+$/.test(value))
        return false; // text in another script, like a translated "Password" label
    if (!/\d/.test(value) && value.length < 32)
        return false;
    if (!/\d/.test(value) && /^[A-Za-z]+(?:[:._/-]+[A-Za-z]+)+$/.test(value))
        return false; // a long name made of words, like "urn:ietf:params:oauth:grant-type:token-exchange" or a scope // words, like "excludedRequestDomains:", not a random value
    if (/^\$?[a-z0-9_]+\$/.test(value))
        return false; // a stored password hash, like "pbkdf2_sha256$..." or "$argon2id$..."
    if (/\$\{?[A-Za-z_]|\$\(|\{\}|%[sd]|^var\(/.test(value))
        return false; // interpolation or a format string, like "$user:$password" or "$(Build.Secret)"
    if (/^(bao|vault|secret|op|sm|ref\+[a-z]+|arn):/i.test(value))
        return false; // a reference to a secret store, not the secret
    if (/^(phc_|pk_(live|test)_)/.test(value))
        return false; // a public client key (PostHog, Stripe publishable), safe to ship
    if (/^[([^]/.test(value))
        return false; // a regular expression
    if (/\\(x[0-9a-f]{2}|u[0-9a-f]{4}|0)/i.test(value))
        return false; // a binary magic string, like "openssh-key-v1\x00"
    if (/^[a-z]+(?:[A-Z][a-z]*)+$/.test(value))
        return false; // a camelCase identifier, like "challengePassword"
    if (/\{\{/.test(line))
        return false; // a Helm or Go template line
    if (/^[a-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$/.test(value))
        return false; // a settings key, like "webhook.github.secret"
    if (/^[A-Z][A-Z0-9_]{5,}$/.test(value))
        return false; // the name of an environment variable, like "ARGOCD_AUTH_TOKEN"
    if (/^(\/|\.{1,2}\/|~\/|[A-Za-z]:\\)/.test(value))
        return false; // a file path, like "/var/run/secrets/token"
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value))
        return false; // a URL, like "https://oauth2.googleapis.com/token"
    if (/^0x[0-9a-fA-F]{40}$/.test(value))
        return false; // a blockchain address, like a token contract's: public by design
    return true;
}
export function entropy(s) {
    const counts = new Map();
    for (const ch of s)
        counts.set(ch, (counts.get(ch) ?? 0) + 1);
    let h = 0;
    for (const c of counts.values()) {
        const p = c / s.length;
        h -= p * Math.log2(p);
    }
    return h;
}
// Token prefixes that are public (they only say which service issued the token), so a masked value can keep them.
const PUBLIC_PREFIX = /^(AKIA|ASIA|AGPA|AIDA|AROA|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|(?:sk|rk)_live_|AIza|sk-ant-|sk-(?:proj|svcacct|admin)-|SG\.|npm_|https:\/\/hooks\.slack\.com\/services\/)/;
/** A secret with nothing of its own left: only a public prefix like AKIA or ghp_ stays, so a short password gives away nothing. */
export function mask(value) {
    const prefix = value.match(PUBLIC_PREFIX)?.[0] ?? "";
    return `${prefix}${"*".repeat(12)}`;
}
const PEM_PRIVATE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/;
const GLOBAL_RULES = new Map();
function globalPattern(rule) {
    let g = GLOBAL_RULES.get(rule);
    if (!g)
        GLOBAL_RULES.set(rule, (g = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : rule.pattern.flags + "g")));
    g.lastIndex = 0;
    return g;
}
/**
 * A line with every secret on it masked, for any output that shows source text. Every match of every rule is
 * masked, whatever the filters decided, and everything after a private key header is cut, since the key's
 * body often follows it on the same line ("-----BEGIN PRIVATE KEY-----\nMIIE...").
 */
export function redactSecrets(line) {
    let out = line;
    const pem = out.match(PEM_PRIVATE);
    if (pem)
        out = `${out.slice(0, (pem.index ?? 0) + pem[0].length)} [key material removed]`;
    for (const rule of SECRET_RULES) {
        if (rule.id === "private-key")
            continue;
        const values = new Set();
        for (const m of out.matchAll(globalPattern(rule))) {
            const v = m[rule.group ?? 0];
            if (v && v.length >= 6)
                values.add(v);
        }
        for (const v of [...values].sort((a, b) => b.length - a.length))
            out = out.split(v).join(mask(v));
    }
    return out;
}
/** Rules that are a service's own token format: they count anywhere, test code included. */
export const PROVIDER_RULES = new Set(SECRET_RULES.filter((r) => !["private-key", "generic-assignment", "env-assignment", "db-url-password"].includes(r.id)).map((r) => r.id));
export function findSecrets(line, path = "", only) {
    const hits = [];
    for (const rule of SECRET_RULES) {
        if (only && !only.has(rule.id))
            continue;
        if (rule.files && !rule.files.test(path))
            continue;
        if (!rule.pattern.test(line))
            continue;
        const matches = rule.id === "private-key" ? [line.match(rule.pattern)] : [...line.matchAll(globalPattern(rule))];
        const seen = new Set();
        for (const m of matches) {
            const value = m[rule.group ?? 0] ?? m[0];
            if (seen.has(value))
                continue;
            seen.add(value);
            // A placeholder next to a real key on the same line doesn't hide the real one, so each value is checked on its own.
            if (rule.id !== "private-key" && (PLACEHOLDER.test(value) || FAKE_SEQUENCE.test(value)))
                continue;
            if (rule.minEntropy !== undefined && entropy(value) < rule.minEntropy)
                continue;
            if ((rule.id === "generic-assignment" || rule.id === "env-assignment") && !looksLikeSecretAssignment(m[0], value, line))
                continue;
            if (rule.id === "db-url-password" && /^(pass(word)?|passwd|pwd|secret)$/i.test(value))
                continue;
            // A database on this machine (CI services, local dev) has a throwaway password.
            if (rule.id === "db-url-password" && /@(localhost|127\.0\.0\.1|\[::1\])[:/]/.test(m[0] + line.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 12)))
                continue;
            hits.push({ rule, value });
        }
    }
    // The generic rules only count when nothing specific matched the line.
    const generic = (h) => h.rule.id === "generic-assignment" || h.rule.id === "env-assignment";
    const specific = hits.filter((h) => !generic(h));
    return specific.length ? specific : hits;
}
