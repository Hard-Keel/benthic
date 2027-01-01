// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Leaked-credential detection. A bonus check that rides along with the crypto scan.
// Files where settings are written unquoted, one per line: .env files, shell scripts, ini and properties files.
// Dockerfile ENV and ARG lines are checked with the rest of the Dockerfile settings.
export const ENV_STYLE_FILE = /(^|\/)\.env(\.[A-Za-z0-9_-]+)?$|(^|\/)\.envrc$|\.(sh|bash|zsh|ksh|ini|cfg|conf|cnf|properties|env)$/i;
// Files that exist to hold a deployment's settings: .env, .env.production, .envrc, app.env.
export const DOTENV_FILE = /(^|\/)\.env(\.[A-Za-z0-9_-]+)?$|(^|\/)\.envrc$|\.env$/i;
// ...except the ones written for a developer's own machine or a test run, where passwords are throwaway.
const DOTENV_THROWAWAY = /(^|\/)\.env\.(?:test(?:ing)?|ci|e2e|dev|development|local|docker)(?:\.[A-Za-z0-9_-]+)?$/i;
const YAML_FILE = /\.ya?ml$/i;
// What an unquoted value may hold: no spaces, quotes or shell and YAML punctuation.
const BARE = "[^\\s\"'`$#;|&<>(){}\\[\\],]";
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
    { id: "openrouter-key", name: "OpenRouter API key", pattern: /\b(sk-or-v1-[0-9a-f]{64})\b/, group: 1 },
    { id: "huggingface-token", name: "Hugging Face token", pattern: /\b(hf_[A-Za-z]{34})\b/, group: 1 },
    { id: "replicate-token", name: "Replicate token", pattern: /\b(r8_[0-9A-Za-z_-]{37})(?![0-9A-Za-z_-])/, group: 1 },
    { id: "groq-key", name: "Groq API key", pattern: /\b(gsk_[0-9A-Za-z]{52})\b/, group: 1 },
    { id: "xai-key", name: "xAI API key", pattern: /\b(xai-[0-9A-Za-z_]{80})\b/, group: 1 },
    { id: "perplexity-key", name: "Perplexity API key", pattern: /\b(pplx-[0-9A-Za-z]{48})\b/, group: 1 },
    { id: "sendgrid-key", name: "SendGrid key", pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/, group: 1 },
    { id: "npm-token", name: "npm token", pattern: /\b(npm_[A-Za-z0-9]{36})\b/, group: 1 },
    // An Azure Storage account key inside its connection string.
    { id: "azure-storage-key", name: "Azure storage key", pattern: /\bAccountKey=([A-Za-z0-9\/+]{86}==)/, group: 1, minEntropy: 4 },
    // The two keys ASP.NET signs and encrypts sign-in cookies and page state with. Whoever holds them can forge
    // a sign-in, and on many sites run code, long after the server is patched. "AutoGenerate" isn't one.
    { id: "aspnet-machine-key", name: "ASP.NET machine key", pattern: /\b(?:validationKey|decryptionKey)\s*=\s*["']([0-9A-Fa-f]{32,256})["']/, group: 1, minEntropy: 2.5, files: /\.(config|xml|transform)$|\.config\.[A-Za-z0-9_-]+$/i },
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
    {
        // key=value connection strings: "Server=db;User Id=app;Password=...", "host=db user=app password=...", jdbc:...?user=app&password=...
        id: "connection-string-password",
        name: "Password in a connection string",
        pattern: /(?:^|[;"'\s?&])(?:password|pwd)\s*=\s*([^;&"'\s]{6,})/i,
        group: 1,
        minEntropy: 2.5,
    },
    {
        // A password is shorter than a token: "password": "Qw3rtyUi0p", PASSWORD = 'M4ilPass!x', password="...".
        id: "password-assignment",
        name: "Hardcoded secret",
        pattern: /(?<![A-Za-z0-9_$.-])([A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|pwd|pw)\d*)["']?\s*[:=]\s*(?:"([^"\s]{8,})"|'([^'\s]{8,})')/i,
        group: [2, 3],
        minEntropy: 2.5,
    },
    {
        // The same in a .env file, where every line is a live setting: DB_PASSWORD=hunter2, SMTP_PASS="Winter2024!"
        id: "env-password",
        name: "Hardcoded secret",
        pattern: new RegExp(`^\\s*(?:export\\s+)?([A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|pwd|pw)\\d*)\\s*=\\s*(?:"([^"\\s]{6,})"|'([^'\\s]{6,})'|(${BARE}{6,}))\\s*(?:[#;].*)?$`, "i"),
        group: [2, 3, 4],
        minEntropy: 2.5,
        files: DOTENV_FILE,
    },
    {
        // Unquoted in other settings files: spring.datasource.password=Qw3rtyUi0p
        id: "settings-password",
        name: "Hardcoded secret",
        pattern: new RegExp(`^\\s*(?:export\\s+)?([A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|pwd|pw)\\d*)\\s*=\\s*(${BARE}{8,})\\s*(?:[#;].*)?$`, "i"),
        group: 2,
        minEntropy: 2.5,
        files: ENV_STYLE_FILE,
    },
    {
        // Unquoted in YAML: a compose file's POSTGRES_PASSWORD: ..., a config file's password: ...
        id: "yaml-password",
        name: "Hardcoded secret",
        pattern: new RegExp(`^\\s*(?:-\\s+)?["']?([A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|pwd|pw)\\d*)["']?\\s*:\\s+(${BARE}{8,})\\s*(?:#.*)?$`, "i"),
        group: 2,
        minEntropy: 2.5,
        files: YAML_FILE,
    },
];
/** The name-and-value rules, which guess from a name; a service's own token format outranks them on the same line. */
export const GENERIC_RULES = new Set(["generic-assignment", "env-assignment", "password-assignment", "env-password", "settings-password", "yaml-password"]);
const PASSWORD_RULES = new Set(["password-assignment", "env-password", "settings-password", "yaml-password"]);
const PLACEHOLDER = /(example|sample|dummy|changeme|change_me|placeholder|your[_-]|^your|xxxx|\*\*\*\*|<[^>]+>|\$\{|\{\{|process\.env|os\.environ|getenv|redacted|test)/i;
// Documentation tokens like "xoxb-1234567890-abcdefghij".
const FAKE_SEQUENCE = /1234567890|0123456789|abcdefghij|zyxwvutsrq/;
// Names that hold something about a secret, not the secret itself (SECRET_KEY_PREFIX, password_template).
// These words count only as the last word of the name, so DEPLOY_REPO_TOKEN is still a token.
const NOT_A_SECRET_LAST_WORD = new Set(["template", "prefix", "suffix", "header", "headers", "name", "field", "path", "url", "label", "message", "msg", "type", "format", "pattern", "regex", "uid", "class", "checksum", "param", "params", "repo"]);
const NOT_A_SECRET_ANYWHERE = /(tokeniz|hashed|(?:^|_)salt(?:_|$)|token_?(?:roles_?)?key|invalid|not_?found|expir|permission|^\W*has_|req_?(?:query|body)|_type_|_name_|_path_|_url_)/i;
/** Whether a variable or setting name is about a secret (its name, where it lives) rather than holding one. */
export function notASecretName(name) {
    const clean = name.replace(/^\W+|\W+$/g, "");
    if (NOT_A_SECRET_ANYWHERE.test(clean) || NOT_A_SECRET_ANYWHERE.test(clean.replace(/([a-z0-9])([A-Z])/g, "$1_$2")))
        return true;
    const words = clean.replace(/([a-z0-9])([A-Z])/g, "$1_$2").split(/[^A-Za-z0-9]+/).filter(Boolean);
    return words.length > 1 && NOT_A_SECRET_LAST_WORD.has(words[words.length - 1].toLowerCase());
}
/** Shapes a value takes when it is a name, a reference, a template or a pattern, never the secret itself. */
function notASecretValue(value, line) {
    if (/^\s*(>>>|\.\.\.)\s/.test(line))
        return true; // doctest example
    if (/^[a-z_-]+$/.test(value))
        return true; // an identifier, like "userauth-gssapi-token"
    if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$/.test(value))
        return true; // a snake_case name, like the table "oauth2_access_token_session"
    if (/\b(?:nosec|nolint:gosec|gitleaks:allow|pragma: allowlist secret|NOSONAR)\b/.test(line))
        return true; // the author marked it as not a secret
    if (!/^[\x21-\x7e]+$/.test(value))
        return true; // text in another script, like a translated "Password" label
    if (/^\$?[a-z0-9_]+\$/.test(value))
        return true; // a stored password hash, like "pbkdf2_sha256$..." or "$argon2id$..."
    if (/\$\{?[A-Za-z_]|\$\(|\{\}|%[sd]|^var\(/.test(value))
        return true; // interpolation or a format string, like "$user:$password" or "$(Build.Secret)"
    if (/^(bao|vault|secret|op|sm|ref\+[a-z]+|arn):/i.test(value))
        return true; // a reference to a secret store, not the secret
    if (/^(phc_|pk_(live|test)_)/.test(value))
        return true; // a public client key (PostHog, Stripe publishable), safe to ship
    if (/^[([^]/.test(value))
        return true; // a regular expression
    if (/\\(x[0-9a-f]{2}|u[0-9a-f]{4}|0)/i.test(value))
        return true; // a binary magic string, like "openssh-key-v1\x00"
    if (/^[a-z]+(?:[A-Z][a-z]*)+$/.test(value))
        return true; // a camelCase identifier, like "challengePassword"
    if (/\{\{/.test(line))
        return true; // a Helm or Go template line
    if (/^[a-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$/.test(value))
        return true; // a settings key, like "webhook.github.secret"
    if (/^[A-Z][A-Z0-9_]{5,}$/.test(value))
        return true; // the name of an environment variable, like "ARGOCD_AUTH_TOKEN"
    if (/^(\/|\.{1,2}\/|~\/|[A-Za-z]:\\)/.test(value))
        return true; // a file path, like "/var/run/secrets/token"
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value))
        return true; // a URL, like "https://oauth2.googleapis.com/token"
    if (/^0x[0-9a-fA-F]{40}$/.test(value))
        return true; // a blockchain address, like a token contract's: public by design
    if (/^[a-z][a-z0-9-]*(?::[a-z0-9-]+)+:?$/.test(value))
        return true; // a namespaced key or prefix, like "app:session:csrf-token:v1:"
    return false;
}
/** The generic "name = value" rule is noisy; drop the shapes that are almost never real secrets. */
function looksLikeSecretAssignment(match, value, line) {
    const name = match.split(/["']?\s*[:=]/)[0].replace(/^\s*export\s+/, "");
    if (notASecretName(name))
        return false;
    if (notASecretValue(value, line))
        return false;
    if (value.toLowerCase().startsWith(name.replace(/^\W+/, "").replace(/_/g, "-").toLowerCase()))
        return false; // a constant named for its own value, like a header name
    if (!/\d/.test(value) && value.length < 32)
        return false;
    if (!/\d/.test(value) && /^[A-Za-z]+(?:[:._/-]+[A-Za-z]+)+$/.test(value))
        return false; // a long name made of words, like "urn:ietf:params:oauth:grant-type:token-exchange" or a scope // words, like "excludedRequestDomains:", not a random value
    return true;
}
// A value made only of words like these is a default or a stand-in, not a password anyone relies on: "admin123", "Passw0rd!", "rootpw1".
const THROWAWAY_PASSWORD = /^(?:[\s_.!@#*-]*(?:test(?:ing)?|password|passwd|passw0rd|p@ssw0rd|p@ssword|pass|pw|pwd|secret|todo|tbd|fixme|replace|change|me|my|the|here|value|key|token|default|dev|local|admin|root|user|guest|demo|postgres|mysql|mariadb|mongo|redis|rabbit|rabbitmq|qwerty|letmein|welcome|abc|foo|bar|baz|changeit|temp|tmp|quaysend|docker|app|db|null|none|true|false|0))+[\s_.!@#*-]*$/i;
/**
 * Whether a value is only stand-in words and short numbers. Each run of digits is read as one unit
 * first, so a long number can't be split up a million ways while the pattern is tried.
 */
export function standInPassword(value) {
    if (value.length > 48 || /\d{7}/.test(value))
        return false;
    return THROWAWAY_PASSWORD.test(value.replace(/\d+/g, "0"));
}
/** The last word of a setting's name, lower case: DB_PASSWORD2 -> "password", smtpPass -> "pass". */
function lastWord(name) {
    const words = name.replace(/^\W+|\W+$/g, "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").split(/[^A-Za-z0-9]+/).filter(Boolean);
    const last = (words[words.length - 1] ?? "").toLowerCase().replace(/\d+$/, "");
    return last || (words[words.length - 2] ?? "").toLowerCase();
}
/** Whether a name holds a password: its last word is password, passwd, pass, pwd or pw, alone or after a service's name. */
export function passwordName(name) {
    return /^(?:[a-z0-9]*(?:password|passwd|passphrase)|(?:db|pg|my|sql|mysql|smtp|mail|ftp|ssh|ldap|redis|mongo|admin|root|user|proxy|keystore|truststore)?(?:pass|pwd|pw))$/.test(lastWord(name));
}
/** Whether a value under a password name reads like a real password: not a stand-in, a default, a name or a template. */
function plausiblePassword(value, line) {
    if (notASecretValue(value, line))
        return false;
    if (standInPassword(value))
        return false;
    // Letters with at least one digit or symbol. A bare word or a bare number is more often a default or a setting.
    if (!/[A-Za-z]/.test(value) || !/[^A-Za-z]/.test(value))
        return false;
    if (/[{}<>*]|%[sd]/.test(value))
        return false; // a template slot or a masked value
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
const PUBLIC_PREFIX = /^(AKIA|ASIA|AGPA|AIDA|AROA|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|(?:sk|rk)_live_|AIza|sk-ant-|sk-(?:proj|svcacct|admin)-|sk-or-v1-|hf_|r8_|gsk_|xai-|pplx-|SG\.|npm_|https:\/\/hooks\.slack\.com\/services\/)/;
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
            const v = valueOf(rule, m);
            if (v && v.length >= 6)
                values.add(v);
        }
        for (const v of [...values].sort((a, b) => b.length - a.length))
            out = out.split(v).join(mask(v));
    }
    return out;
}
/** The secret in a match: the rule's group, or the first of its groups that matched. */
function valueOf(rule, m) {
    if (Array.isArray(rule.group)) {
        for (const g of rule.group)
            if (m[g] !== undefined)
                return m[g];
        return undefined;
    }
    return m[rule.group ?? 0];
}
// A connection string names where it connects to, next to the password.
const CONNECTION_STRING = /\b(?:Server|Data Source|Host|Hostname|Hostaddr|User ?Id|Uid|Username|User|Database|Initial Catalog|dbname|AccountName|Driver)\s*=|\bjdbc:/i;
/** Rules that are a service's own token format: they count anywhere, test code included. */
export const PROVIDER_RULES = new Set(SECRET_RULES.filter((r) => !["private-key", "db-url-password", "connection-string-password", ...GENERIC_RULES].includes(r.id)).map((r) => r.id));
// Azurite's storage emulator ships one account key that everyone knows.
const AZURITE_KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
/**
 * A container's environment entry splits the name and the value over two lines:
 *   - name: DB_PASSWORD
 *     value: "..."
 * Read as one setting, by the same rules as a line in a .env file.
 */
export function findEnvPairSecret(nameLine, valueLine) {
    const name = nameLine.match(/^\s*-\s+name:\s*["']?([A-Za-z0-9_.-]+)["']?\s*$/)?.[1];
    const value = valueLine.match(/^\s*value:\s*(?:"([^"\s]+)"|'([^'\s]+)'|([^\s"'#]+))\s*(?:#.*)?$/);
    if (!name || !value)
        return [];
    return findSecrets(`${name}="${value[1] ?? value[2] ?? value[3]}"`, ".env", GENERIC_RULES);
}
// The rules that apply to a file are worked out once per file, not once per line.
let rulesPath;
let rulesHere = [];
export function rulesForPath(path) {
    if (path !== rulesPath) {
        rulesPath = path;
        rulesHere = SECRET_RULES.filter((r) => !r.files || r.files.test(path));
    }
    return rulesHere;
}
/** @param among the file's rules that could match here, when the caller has worked that out (prefilter.ts). */
export function findSecrets(line, path = "", only, among = rulesForPath(path)) {
    if (!among.length)
        return [];
    const hits = [];
    // Most lines name no password, so the password rules are skipped for them without running their patterns.
    const namesPassword = /p(?:ass|wd|w)/i.test(line);
    for (const rule of among) {
        if (only && !only.has(rule.id))
            continue;
        if (!namesPassword && (PASSWORD_RULES.has(rule.id) || rule.id === "connection-string-password"))
            continue;
        if (rule.id === "azure-storage-key" && !line.includes("AccountKey="))
            continue;
        if (!rule.pattern.test(line))
            continue;
        const matches = rule.id === "private-key" ? [line.match(rule.pattern)] : [...line.matchAll(globalPattern(rule))];
        const seen = new Set();
        for (const m of matches) {
            const value = valueOf(rule, m) ?? m[0];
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
            if (PASSWORD_RULES.has(rule.id)) {
                // The name must end in a password word (PASSWORD_MIN_LENGTH and passwordHint are about one), and the value must read like one.
                if (!passwordName(m[1]) || notASecretName(m[1]) || !plausiblePassword(value, line))
                    continue;
                if (rule.id === "env-password" && DOTENV_THROWAWAY.test(path))
                    continue;
            }
            if (rule.id === "connection-string-password" && (!CONNECTION_STRING.test(line.replace(m[0], "")) || standInPassword(value) || /[{}<>*$%]/.test(value) || notASecretValue(value, line)))
                continue;
            if (rule.id === "azure-storage-key" && value === AZURITE_KEY)
                continue;
            if (rule.id === "db-url-password" && /^(pass(word)?|passwd|pwd|secret)$/i.test(value))
                continue;
            // A default made of stand-in words, like postgres:postgrespassword@, is nobody's real password.
            if (rule.id === "db-url-password" && standInPassword(value))
                continue;
            // A database on this machine (CI services, local dev) has a throwaway password.
            if (rule.id === "db-url-password" && /@(localhost|127\.0\.0\.1|\[::1\])[:/]/.test(m[0] + line.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 12)))
                continue;
            hits.push({ rule, value });
        }
    }
    // The generic rules only count when nothing specific matched the line, and one value counts once.
    const specific = hits.filter((h) => !GENERIC_RULES.has(h.rule.id));
    if (specific.length)
        return specific;
    const values = new Set();
    return hits.filter((h) => !values.has(h.value) && values.add(h.value));
}
