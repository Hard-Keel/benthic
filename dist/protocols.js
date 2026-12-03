// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Every protocol version, cipher suite and SSH algorithm a config file turns on, strong or weak.
// Findings name only what to fix; this lists everything in use, for an inventory a reviewer can sign
// (PCI DSS 12.3.3 asks for all of it). Cipher strings are expanded and named cloud policies looked up,
// so "HIGH:!aNULL" and "ELBSecurityPolicy-2016-08" become the suites they actually enable.
import { expandCipherString, namedPolicy, protocolVerdict, sshVerdict, suiteByName, suiteVerdict, TLS13_DEFAULT } from "./suites.js";
import { stripTrailingComment } from "./comments.js";
const VERSIONS = ["1.0", "1.1", "1.2", "1.3"];
/** A TLS or SSL version in any of the spellings configs use, as "1.2", "SSLv3", or null. */
export function tlsVersion(raw) {
    const v = raw.trim().replace(/^["']|["']$/g, "");
    if (/^SSLv?2$/i.test(v))
        return "SSLv2";
    if (/^SSLv?3$/i.test(v))
        return "SSLv3";
    // VersionTLS12 (Go), TLSv1_2 (Python, CloudFront), TLS1_2 (Azure), TLSv1.2, TLS-1-2, Tls12 (.NET), 1.2
    const m = v.match(/(?:TLS|Tls)[-_ v.]?(?:Version)?[-_ ]?1(?:[-._]?([0-3])(?!\d))?/i) ?? v.match(/^(?:Version)?TLS1([0-3])$/i) ?? v.match(/^1[._]([0-3])$/);
    if (m)
        return `1.${m[1] ?? 0}`;
    return null;
}
const fromMin = (min) => (min.startsWith("SSL") ? ["SSLv3", ...VERSIONS] : VERSIONS.filter((v) => v >= min));
const trimSetting = (s) => {
    const t = s.trim().replace(/\s+/g, " ");
    return t.length > 120 ? `${t.slice(0, 117)}...` : t;
};
function versionUse(v, file, line, setting) {
    return { protocol: "tls", kind: "tls-version", name: v.startsWith("SSL") ? v : `TLS ${v}`, seen: "config", file, line, setting, ...protocolVerdict(v) };
}
function suiteUse(name, file, line, setting) {
    const s = suiteByName(name);
    if (!s)
        return null;
    return {
        protocol: "tls",
        kind: "tls-suite",
        name: s.iana,
        ...(s.openssl !== s.iana ? { alias: s.openssl } : {}),
        code: `0x${s.code.toString(16).toUpperCase().padStart(4, "0")}`,
        seen: "config",
        file,
        line,
        setting,
        ...suiteVerdict(s),
    };
}
/** Apache/nginx/HAProxy protocol lists, with "all", "+" and "-" read the way Apache reads them. */
function protocolList(list) {
    const on = new Set();
    for (const t of list.split(/[\s,]+/).filter(Boolean)) {
        const word = t.replace(/^[+!-]/, "");
        const v = /^all$/i.test(word) ? null : tlsVersion(word);
        const set = /^all$/i.test(word) ? ["SSLv3", ...VERSIONS] : v ? [v] : [];
        for (const x of set)
            (t.startsWith("-") || t.startsWith("!") ? on.delete(x) : on.add(x));
    }
    return [...on];
}
const PROTOCOL_LIST = /(?:^|[\s"'/])(ssl_protocols|SSLProtocol|ssl-protocols|ssl_protocol_list)["']?\s*[:=\s]\s*["']?([^;"'#\n]+)/i;
const CIPHER_LIST = /(?:^|[\s"'/])(ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers|ssl-ciphers|ssl_cipher_list)["']?\s*[:=\s]\s*["']?([^;"'#\n]+)/i;
const TLS13_LIST = /(?:Ciphersuites\s+|ssl-default-(?:bind|server)-ciphersuites\s+|SSLCipherSuite\s+TLSv1\.3\s+|ciphersuites\s*[:=]\s*["']?)([A-Z0-9_:]+)/i;
const MIN_KEY = /(?:^|[\s"'{,.(])(min_?tls_?version|minimum_tls_version|tls_min_version|min_tls|minimum_protocol_version|MinimumProtocolVersion|MinTlsVersion|MinimumTlsVersion|minimalTlsVersion|minTlsVersion|minVersion|MinVersion|minimum_version|ssl_minimum_version|ssl_min_protocol_version|ssl-min-ver|TLSMinimumVersion)["']?\s*[:=\s]\s*["']?(?:ssl\.TLSVersion\.|tls\.|TlsVersion\.|SslProtocols\.)?([A-Za-z0-9._-]+)/;
const POLICY_KEY = /(?:^|[\s"'{,/])(?:ssl_policy|ssl-policy|SslPolicy|security_policy|SecurityPolicy|policy_name|policyName|PolicyName|predefined_policy_name|tls_security_policy|TLSSecurityPolicy)["']?\s*[:=]\s*["']?((?:ELBSecurityPolicy-|AppGwSslPolicy)[A-Za-z0-9-]+)/;
const GCP_PROFILE = /^\s*["']?profile["']?\s*[:=]\s*["']?(COMPATIBLE|MODERN|RESTRICTED|FIPS_202205)\b/;
// Node: ciphers: "..."; Python: set_ciphers("..."); Java: setEnabledCipherSuites(...); Go: tls.TLS_ECDHE_...
const CODE_CIPHERS = /(?:\bciphers\s*:\s*|set_ciphers\(\s*)["'`]([^"'`]+)["'`]/;
const JAVA_SUITES = /setEnabledCipherSuites\(([^)]*)/;
const JAVA_PROTOCOLS = /setEnabledProtocols\(([^)]*)/;
const GO_SUITE = /\btls\.(TLS_[A-Z0-9_]+)\b/g;
const SSH_KEYS = { kexalgorithms: "kex", ciphers: "cipher", macs: "mac", hostkeyalgorithms: "hostkey" };
const SSH_KIND = { kex: "ssh-kex", cipher: "ssh-cipher", mac: "ssh-mac", hostkey: "ssh-hostkey" };
const isSshConfig = (path) => /(^|[\\/])(sshd?_config)(\.d[\\/][^\\/]+)?$|(^|[\\/])sshd?_config[^\\/]*\.conf$/i.test(path);
const isCode = (path) => /\.(js|mjs|cjs|ts|tsx|go|java|kt|py|cs)$/i.test(path);
const isConfig = (path) => /\.(conf|cfg|cnf|ini|toml|properties|tf|tfvars|hcl|ya?ml|json|template|env)$/i.test(path) || /(^|[\\/])(nginx|apache2?|httpd|haproxy)[^\\/]*$|(^|[\\/])sites-(available|enabled)[\\/]|(^|[\\/])\.htaccess$/i.test(path);
/** Everything a file turns on: TLS versions, TLS suites and SSH algorithms. */
export function findProtocols(path, content) {
    if (content.includes("\u0000") || !(isSshConfig(path) || isCode(path) || isConfig(path)))
        return [];
    const out = [];
    const seen = new Set();
    const push = (u) => {
        if (!u)
            return;
        const k = `${u.kind}|${u.name}|${u.line}`;
        if (seen.has(k))
            return;
        seen.add(k);
        out.push(u);
    };
    const lines = content.split(/\r?\n/);
    const ssh = isSshConfig(path);
    const code = isCode(path);
    for (let i = 0; i < lines.length; i++) {
        const raw = lines[i];
        if (raw.length > 2000)
            continue;
        const t = stripTrailingComment(raw, path);
        if (/^\s*(#|\/\/|;|\*)/.test(t))
            continue;
        const no = i + 1;
        if (ssh) {
            const m = t.match(/^\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms)\s+(\S+)/i);
            if (m) {
                const list = SSH_KEYS[m[1].toLowerCase()];
                // "+" adds to the OpenSSH defaults, "-" removes, "^" puts first: the names given are the ones to record.
                const removing = m[2].startsWith("-");
                if (removing)
                    continue;
                for (const name of m[2].replace(/^[+^]/, "").split(",").filter(Boolean)) {
                    push({ protocol: "ssh", kind: SSH_KIND[list], name, seen: "config", file: path, line: no, setting: trimSetting(t), ...sshVerdict(list, name) });
                }
            }
            continue;
        }
        const pl = t.match(PROTOCOL_LIST);
        if (pl)
            for (const v of protocolList(pl[2]))
                push(versionUse(v, path, no, trimSetting(t)));
        const mk = t.match(MIN_KEY);
        if (mk && !(code && /^min_?tls$/i.test(mk[1]))) {
            const v = tlsVersion(mk[2]);
            if (v)
                for (const x of fromMin(v))
                    push(versionUse(x, path, no, trimSetting(t)));
        }
        const cl = t.match(CIPHER_LIST);
        const cc = code ? t.match(CODE_CIPHERS) : null;
        const str = cl?.[2] ?? cc?.[1];
        if (str && !/^\$|\{\{|\$\{/.test(str.trim())) {
            // Apache lets SSLCipherSuite name a protocol first; that form is the TLS 1.3 list, read below.
            if (!/^\s*TLSv1\.3\b/i.test(str))
                for (const s of expandCipherString(str).suites)
                    push(suiteUse(s.openssl, path, no, trimSetting(t)));
        }
        const t13 = t.match(TLS13_LIST);
        if (t13)
            for (const n of t13[1].split(":").filter(Boolean))
                push(suiteUse(n, path, no, trimSetting(t)));
        const pol = t.match(POLICY_KEY);
        if (pol)
            addPolicy(pol[1], path, no, push);
        const gp = /\.(tf|hcl|ya?ml|json)$/i.test(path) ? t.match(GCP_PROFILE) : null;
        if (gp)
            addPolicy(gp[1], path, no, push);
        if (code) {
            const js = t.match(JAVA_SUITES);
            if (js)
                for (const q of js[1].matchAll(/"([A-Z0-9_]+)"/g))
                    push(suiteUse(q[1], path, no, trimSetting(t)));
            const jp = t.match(JAVA_PROTOCOLS);
            if (jp)
                for (const q of jp[1].matchAll(/"([A-Za-z0-9.]+)"/g)) {
                    const v = tlsVersion(q[1]);
                    if (v)
                        push(versionUse(v, path, no, trimSetting(t)));
                }
            if (/\.go$/i.test(path) && /CipherSuites/.test(lines.slice(Math.max(0, i - 3), i + 1).join("\n"))) {
                for (const q of t.matchAll(GO_SUITE))
                    push(suiteUse(q[1], path, no, trimSetting(t)));
            }
        }
    }
    // TLS 1.3 turned on with no TLS 1.3 suites named: the library's defaults are in use, so list them.
    const t13 = out.find((u) => u.kind === "tls-version" && u.name === "TLS 1.3" && u.seen === "config");
    if (t13 && !out.some((u) => u.kind === "tls-suite" && /^TLS_(AES|CHACHA20)_/.test(u.name))) {
        for (const u of tls13Defaults(path, t13.line, "TLS 1.3 default suites (none named in this file)"))
            push(u);
    }
    return out;
}
function addPolicy(name, file, line, push) {
    const p = namedPolicy(name);
    if (!p)
        return;
    const setting = `${p.provider} policy ${name}`;
    push({
        protocol: "tls",
        kind: "tls-policy",
        name,
        seen: "config",
        file,
        line,
        setting,
        strength: p.protocols.some((v) => v < "1.2") ? "weak" : "strong",
        quantum: p.pq ? "safe" : "breakable",
        why: p.suites.length
            ? `${p.protocols.length} protocol version${p.protocols.length === 1 ? "" : "s"} and ${p.suites.length} suites, listed below.${p.pq ? " Adds hybrid ML-KEM key exchange." : ""}`
            : "The provider sets the suite list from the profile and the minimum TLS version; read it from the account with quantum-scan cloud, or check the server live.",
        source: p.source,
    });
    for (const v of p.protocols)
        push(versionUse(v, file, line, setting));
    for (const s of p.suites)
        push(suiteUse(s, file, line, setting));
}
/** Suites a server negotiates by TLS 1.3 default when nothing names them. */
export function tls13Defaults(file, line, setting) {
    return TLS13_DEFAULT.map((n) => suiteUse(n, file, line, setting)).filter((u) => !!u);
}
export function protocolUse(kind, name, where) {
    if (kind === "tls-version")
        return versionUse(name, where.file, where.line, where.setting);
    if (kind === "tls-suite")
        return suiteUse(name, where.file, where.line, where.setting);
    return { protocol: "ssh", kind: SSH_KIND[kind], name, seen: "config", file: where.file, line: where.line, setting: where.setting, ...sshVerdict(kind, name) };
}
