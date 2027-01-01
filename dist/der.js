// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Reads certificates, certificate requests, public keys and DH parameters committed as PEM, so the
// inventory shows what a key really is (RSA-2048, P-256, ML-DSA-65) instead of guessing from a label.
// PEM blocks are found in .pem and .crt files and inside JSON, YAML, code and config, including
// blocks written as one string with "\n" escapes. Private keys are left to the secret checks.
// Plain JavaScript only (atob, Uint8Array): this also runs in the Cloudflare Worker.
import { ALGORITHMS } from "./rules.js";
import { latticeLevelCaution } from "./agility.js";
function tlv(b, off) {
    if (off + 2 > b.length)
        return null;
    const tag = b[off];
    if ((tag & 0x1f) === 0x1f)
        return null; // multi-byte tags never appear in what we read
    let len = b[off + 1];
    let p = off + 2;
    if (len & 0x80) {
        const n = len & 0x7f;
        if (n === 0 || n > 4 || p + n > b.length)
            return null;
        len = 0;
        for (let i = 0; i < n; i++)
            len = len * 256 + b[p++];
    }
    if (p + len > b.length)
        return null;
    return { tag, start: p, end: p + len };
}
function kids(b, t) {
    const out = [];
    let p = t.start;
    while (p < t.end) {
        const c = tlv(b, p);
        if (!c || c.end > t.end)
            return [];
        out.push(c);
        p = c.end;
    }
    return out;
}
function oidOf(b, t) {
    if (!t || t.tag !== 0x06 || t.end <= t.start)
        return null;
    const first = b[t.start];
    const parts = [Math.min(2, Math.floor(first / 40)), first - 40 * Math.min(2, Math.floor(first / 40))];
    let v = 0;
    for (let i = t.start + 1; i < t.end; i++) {
        v = v * 128 + (b[i] & 0x7f);
        if (!(b[i] & 0x80)) {
            parts.push(v);
            v = 0;
        }
    }
    return parts.join(".");
}
/** Bit length of a DER INTEGER (a modulus or a prime). */
function intBits(b, t) {
    if (!t || t.tag !== 0x02)
        return undefined;
    let i = t.start;
    while (i < t.end && b[i] === 0)
        i++;
    if (i >= t.end)
        return 0;
    return (t.end - i - 1) * 8 + (32 - Math.clz32(b[i]));
}
function text(b, t) {
    const bytes = b.subarray(t.start, t.end);
    if (t.tag === 0x1e) {
        let s = "";
        for (let i = 0; i + 1 < bytes.length; i += 2)
            s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
        return s;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}
const NAME_PARTS = { "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C" };
/** "CN=api.example.com, O=Example" from an X.501 Name. */
function nameOf(b, t) {
    if (!t || t.tag !== 0x30)
        return undefined;
    const out = [];
    for (const set of kids(b, t)) {
        for (const atv of kids(b, set)) {
            const [o, v] = kids(b, atv);
            const key = NAME_PARTS[oidOf(b, o) ?? ""];
            if (key && v)
                out.push(`${key}=${text(b, v).slice(0, 120)}`);
        }
    }
    return out.length ? out.join(", ") : undefined;
}
function timeOf(b, t) {
    if (!t || (t.tag !== 0x17 && t.tag !== 0x18))
        return undefined;
    const s = text(b, t);
    const m = t.tag === 0x17 ? s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/) : s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/);
    if (!m)
        return undefined;
    const year = t.tag === 0x17 ? (Number(m[1]) >= 50 ? 1900 : 2000) + Number(m[1]) : Number(m[1]);
    return `${String(year).padStart(4, "0")}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? "00"}Z`;
}
// ---------- what an OID means ----------
const CURVES = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
    "1.2.156.10197.1.301": "SM2",
};
/** Classical security in bits (NIST SP 800-57 Part 1, table 2), for the CBOM. */
export function classicalBits(algorithm, keySize, curve) {
    if (curve) {
        const c = { "P-192": 96, "P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256, secp256k1: 128, brainpoolP256r1: 128, brainpoolP384r1: 192, brainpoolP512r1: 256, SM2: 128 };
        if (c[curve] !== undefined)
            return c[curve];
    }
    if (/^(Ed25519|X25519)$/.test(algorithm))
        return 128;
    if (/^(Ed448|X448)$/.test(algorithm))
        return 224;
    if (keySize && /^(RSA|DH|DSA)/.test(algorithm)) {
        if (keySize >= 15360)
            return 256;
        if (keySize >= 7680)
            return 192;
        if (keySize >= 3072)
            return 128;
        if (keySize >= 2048)
            return 112;
        if (keySize >= 1024)
            return 80;
        return 0;
    }
    return undefined;
}
const PQ_SIG = {
    "2.16.840.1.101.3.4.3.17": ["ML-DSA-44", 2],
    "2.16.840.1.101.3.4.3.18": ["ML-DSA-65", 3],
    "2.16.840.1.101.3.4.3.19": ["ML-DSA-87", 5],
};
const SLH = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"];
for (let i = 0; i < SLH.length; i++)
    PQ_SIG[`2.16.840.1.101.3.4.3.${20 + i}`] = [`SLH-DSA-${SLH[i]}`, { 128: 1, 192: 3, 256: 5 }[Number(SLH[i].match(/\d{3}/)[0])]];
const PQ_KEM = {
    "2.16.840.1.101.3.4.4.1": ["ML-KEM-512", 1],
    "2.16.840.1.101.3.4.4.2": ["ML-KEM-768", 3],
    "2.16.840.1.101.3.4.4.3": ["ML-KEM-1024", 5],
};
const STATEFUL = {
    "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
    "1.3.6.1.5.5.7.6.34": "XMSS",
    "1.3.6.1.5.5.7.6.35": "XMSS^MT",
};
export const SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    ...Object.fromEntries(Object.entries(PQ_SIG).map(([o, [n]]) => [o, n])),
    ...STATEFUL,
};
function keyInfo(b, spki) {
    const [alg, bits] = kids(b, spki);
    if (!alg || alg.tag !== 0x30 || !bits || bits.tag !== 0x03)
        return null;
    const [o, params] = kids(b, alg);
    const keyOid = oidOf(b, o);
    if (!keyOid)
        return null;
    if (/^1\.2\.840\.113549\.1\.1\.(1|7|10)$/.test(keyOid)) {
        const inner = tlv(b, bits.start + 1);
        const [n] = inner && inner.tag === 0x30 ? kids(b, inner) : [];
        return { algorithm: "RSA", keySize: intBits(b, n), keyOid };
    }
    if (keyOid === "1.2.840.10045.2.1" || keyOid === "1.3.132.1.12") {
        const curve = params?.tag === 0x06 ? (CURVES[oidOf(b, params) ?? ""] ?? oidOf(b, params) ?? undefined) : "explicit parameters";
        return { algorithm: keyOid === "1.3.132.1.12" ? "ECDH" : "EC", curve, keyOid };
    }
    const direct = { "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448" };
    if (direct[keyOid])
        return { algorithm: direct[keyOid], keyOid };
    if (keyOid === "1.2.840.10040.4.1" || keyOid === "1.2.840.10046.2.1" || keyOid === "1.2.840.113549.1.3.1") {
        const [p] = params?.tag === 0x30 ? kids(b, params) : [];
        return { algorithm: keyOid === "1.2.840.10040.4.1" ? "DSA" : "DH", keySize: intBits(b, p), keyOid };
    }
    if (PQ_SIG[keyOid]) {
        const [name, level] = PQ_SIG[keyOid];
        return { algorithm: null, keyOid, pqc: { algorithm: name, family: name.startsWith("ML") ? "ML-DSA" : "SLH-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: level, note: "Public key read from a PEM block.", ...latticeLevelCaution(name) } };
    }
    if (PQ_KEM[keyOid]) {
        const [name, level] = PQ_KEM[keyOid];
        return { algorithm: null, keyOid, pqc: { algorithm: name, family: "ML-KEM", primitive: "kem", functions: ["encapsulate", "decapsulate"], nistQuantumLevel: level, note: "Public key read from a PEM block.", ...latticeLevelCaution(name) } };
    }
    if (STATEFUL[keyOid]) {
        const name = STATEFUL[keyOid];
        return { algorithm: null, keyOid, pqc: { algorithm: name, family: name.startsWith("XMSS") ? "XMSS" : "LMS", primitive: "signature", functions: ["sign", "verify"], note: "Stateful hash-based signature key read from a PEM block. Each one-time key may sign only once." } };
    }
    return null;
}
const PEM = /-----BEGIN ([A-Z0-9. ]{3,40})-----([\s\S]{0,60000}?)-----END \1-----/g;
const SKIP_LABEL = /PRIVATE KEY|ENCRYPTED|PGP|SSH2|OPENSSH|ATTRIBUTE|PKCS7|CMS|CRL/;
function blocks(lines) {
    if (!lines.some((l) => l.text.includes("-----BEGIN ") || l.text.includes("x5c")))
        return [];
    const starts = [];
    let off = 0;
    for (const l of lines) {
        starts.push(off);
        off += l.text.length + 1;
    }
    const all = lines.map((l) => l.text).join("\n");
    const indexOf = (at) => {
        let lo = 0;
        let hi = starts.length - 1;
        while (lo < hi) {
            const mid = (lo + hi + 1) >> 1;
            if (starts[mid] <= at)
                lo = mid;
            else
                hi = mid - 1;
        }
        return lo;
    };
    const out = [];
    for (const m of all.matchAll(PEM)) {
        if (SKIP_LABEL.test(m[1]))
            continue;
        // Undo the ways a block is written inside a string: "\n" escapes, and "..." + "..." concatenation.
        const body = m[2]
            .replace(/\\[nrt]/g, "\n")
            .replace(/["'`]\s*\+?\s*\n\s*\+?\s*["'`]/g, "")
            .replace(/^[^\n]*:[^\n]*$/gm, "") // PEM headers (Proc-Type: ...)
            .replace(/[^A-Za-z0-9+/=]/g, "");
        if (body.length < 40)
            continue;
        let der;
        try {
            const raw = atob(body);
            der = Uint8Array.from(raw, (c) => c.charCodeAt(0));
        }
        catch {
            continue;
        }
        out.push({ label: m[1], der, index: indexOf(m.index ?? 0) });
    }
    // A JWKS carries each key's certificate chain in x5c as plain base64 DER, with no PEM armor.
    for (const m of all.matchAll(/["']x5c["']\s*:\s*\[([^\]]{0,60000})\]/g)) {
        for (const c of m[1].matchAll(/["']([A-Za-z0-9+/\s\\n]{200,}={0,2})["']/g)) {
            try {
                const raw = atob(c[1].replace(/\\n|\s/g, ""));
                out.push({ label: "CERTIFICATE", der: Uint8Array.from(raw, (ch) => ch.charCodeAt(0)), index: indexOf((m.index ?? 0) + m[0].indexOf(c[0])) });
            }
            catch {
                // not base64 after all
            }
        }
    }
    return out;
}
function parse(block) {
    const b = block.der;
    const top = tlv(b, 0);
    if (!top || top.tag !== 0x30)
        return null;
    const label = block.label;
    if (/CERTIFICATE REQUEST/.test(label)) {
        const [info, sigAlg] = kids(b, top);
        if (!info)
            return null;
        const [, subject, spki] = kids(b, info);
        const sigOid = sigAlg ? oidOf(b, kids(b, sigAlg)[0]) : null;
        const key = spki ? keyInfo(b, spki) : null;
        return { key, material: { type: "certificate-request", subject: nameOf(b, subject), ...(sigOid ? { signatureOid: sigOid, signatureAlgorithm: SIGNATURE_OIDS[sigOid] ?? sigOid } : {}), ...(key ? { keyOid: key.keyOid } : {}) } };
    }
    if (/CERTIFICATE/.test(label)) {
        const [tbs, sigAlg] = kids(b, top);
        if (!tbs || tbs.tag !== 0x30)
            return null;
        let f = kids(b, tbs);
        if (f[0]?.tag === 0xa0)
            f = f.slice(1); // explicit version
        const [, , issuer, validity, subject, spki] = f;
        const [nb, na] = validity ? kids(b, validity) : [];
        const sigOid = sigAlg ? oidOf(b, kids(b, sigAlg)[0]) : null;
        const key = spki ? keyInfo(b, spki) : null;
        return {
            key,
            material: {
                type: "certificate",
                subject: nameOf(b, subject),
                issuer: nameOf(b, issuer),
                notBefore: timeOf(b, nb),
                notAfter: timeOf(b, na),
                ...(sigOid ? { signatureOid: sigOid, signatureAlgorithm: SIGNATURE_OIDS[sigOid] ?? sigOid } : {}),
                ...(key ? { keyOid: key.keyOid } : {}),
            },
        };
    }
    if (label === "RSA PUBLIC KEY") {
        const [n] = kids(b, top);
        return { key: { algorithm: "RSA", keySize: intBits(b, n), keyOid: "1.2.840.113549.1.1.1" }, material: { type: "public-key", keyOid: "1.2.840.113549.1.1.1" } };
    }
    if (/PUBLIC KEY/.test(label)) {
        const key = keyInfo(b, top);
        return key ? { key, material: { type: "public-key", keyOid: key.keyOid } } : null;
    }
    if (/DH PARAMETERS|DSA PARAMETERS/.test(label)) {
        const [p] = kids(b, top);
        const alg = /DSA/.test(label) ? "DSA" : "DH";
        return { key: { algorithm: alg, keySize: intBits(b, p), keyOid: alg === "DSA" ? "1.2.840.10040.4.1" : "1.2.840.10046.2.1" }, material: { type: "parameters" } };
    }
    return null;
}
/** A short name for a certificate: its CN, or its whole subject. */
function shortName(subject) {
    if (!subject)
        return "unnamed";
    return subject.match(/CN=([^,]+)/)?.[1] ?? subject;
}
const CERT_FIX = "Plan to reissue it with an ML-DSA (FIPS 204) key once the certificate authority and the clients that check it support one.";
/**
 * Every certificate, public key and parameter block in the given lines. Vulnerable keys become findings;
 * post-quantum and hash-based keys go to the inventory. A certificate past its end date is a finding too.
 */
export function findPem(path, lines, now = Date.now()) {
    const findings = [];
    const inventory = [];
    const all = blocks(lines);
    // A file with this many is a list of who to trust, where old entries stay on purpose and not every one is a root.
    const trustList = all.filter((b) => /CERTIFICATE$/.test(b.label)).length >= TRUST_LIST;
    for (const block of all) {
        const p = parse(block);
        if (!p)
            continue;
        const r = materialFindings(path, lines[block.index].no, block.label, p);
        findings.push(...r.findings);
        inventory.push(...r.inventory);
        const ex = trustList ? null : expiredFinding(path, lines[block.index].no, p, now);
        if (ex)
            findings.push(ex);
    }
    return { findings, inventory };
}
/** From how many certificates a file is a list of trusted ones. A chain a server sends holds two to four. */
const TRUST_LIST = 9;
/**
 * A certificate in code or config that is past its end date: clients refuse it, or someone turned the check off
 * to keep it working. Roots (self-signed) are left out: bundles of trusted roots carry retired ones on purpose.
 */
export function expiredFinding(path, line, p, now = Date.now()) {
    const m = p.material;
    if (m.type !== "certificate" || !m.notAfter || m.subject === m.issuer)
        return null;
    const end = Date.parse(m.notAfter);
    if (!Number.isFinite(end) || end >= now)
        return null;
    return {
        kind: "crypto",
        ruleId: "pem-certificate-expired",
        title: `Certificate (${shortName(m.subject)}) expired on ${m.notAfter.slice(0, 10)}`,
        algorithm: "Expired certificate",
        primitive: "protocol",
        risk: "weak-now",
        severity: "medium",
        file: path,
        line,
        snippet: `-----BEGIN CERTIFICATE----- ${m.subject ?? ""}, valid until ${m.notAfter.slice(0, 10)}`.slice(0, 160),
        fix: "Renew it, or remove it if nothing uses it. If something still works with it, check that it isn't skipping certificate checks to do so.",
        material: m,
    };
}
/** Findings and inventory for one parsed certificate, request, key or parameter block. */
export function materialFindings(path, line, label, p) {
    const findings = [];
    const inventory = [];
    const { material, key } = p;
    const what = material.type === "certificate" ? `Certificate (${shortName(material.subject)})` : material.type === "certificate-request" ? `Certificate request (${shortName(material.subject)})` : material.type === "parameters" ? `${key?.algorithm} parameters` : "Public key";
    if (key?.pqc) {
        inventory.push({ ...key.pqc, file: path, line, note: `${what}. ${key.pqc.note ?? ""}`.trim() });
    }
    if (key?.algorithm) {
        // A certificate's key signs (TLS 1.3, code signing); a bare EC key could be either.
        let algorithm = key.algorithm;
        if (algorithm === "RSA" && material.type !== "public-key" && material.type !== "parameters")
            algorithm = "RSA signature";
        if (algorithm === "EC" && material.type !== "public-key")
            algorithm = "ECDSA";
        const info = ALGORITHMS[algorithm];
        if (info) {
            const size = key.keySize ? `${key.algorithm}-${key.keySize}` : key.curve ? `${algorithm} ${key.curve}` : algorithm;
            let risk = info.risk;
            let severity = info.severity;
            let fix = material.type === "certificate" ? `${CERT_FIX}${key.algorithm === "RSA" ? " Until then, keep RSA keys at 3072 bits or more." : ""}` : info.fix;
            const uses = material.type === "parameters" ? "use" : "uses";
            let title = `${what} ${uses} ${size}, ${risk === "weak-now" ? "weak today" : "breakable by quantum computers"}`;
            if (key.keySize !== undefined && /^(RSA|DH|DSA)/.test(key.algorithm) && key.keySize < 2048) {
                risk = "weak-now";
                severity = "high";
                title = `${what} ${uses} ${size}, weak today and breakable by quantum computers`;
                fix = key.algorithm === "RSA" ? "Replace it with a 3072-bit key now, then plan the move to post-quantum methods." : `Use ${key.algorithm === "DH" ? "a 3072-bit group or ECDHE now, then ML-KEM" : "ML-DSA"}.`;
            }
            findings.push({
                kind: "crypto",
                ruleId: `pem-${material.type}`,
                title,
                algorithm,
                primitive: info.primitive,
                risk,
                severity,
                file: path,
                line,
                snippet: `-----BEGIN ${label}-----${material.subject ? ` ${material.subject}` : ""}${material.notAfter ? `, valid until ${material.notAfter.slice(0, 10)}` : ""}`.slice(0, 160),
                fix,
                ...(key.keySize ? { keySize: key.keySize } : {}),
                ...(key.curve ? { curve: key.curve } : {}),
                material,
            });
        }
    }
    // A weak hash in a certificate's own signature. A self-signed root's signature is never checked, so it is left out.
    const weakSig = material.signatureAlgorithm?.match(/^(md2|md5|sha1)WithRSA|^ecdsa-with-SHA1$|^dsa-with-sha1$/i);
    if (weakSig && material.type !== "parameters" && !(material.type === "certificate" && material.subject === material.issuer)) {
        const alg = /md[25]/i.test(material.signatureAlgorithm) ? "MD5" : "SHA-1";
        findings.push({
            kind: "crypto",
            ruleId: `pem-${material.type}-weak-signature`,
            title: `${what} is signed with ${alg}, which is weak today`,
            algorithm: alg,
            primitive: "hash",
            risk: "weak-now",
            severity: "high",
            file: path,
            line,
            snippet: `-----BEGIN ${label}----- signed with ${material.signatureAlgorithm}`,
            fix: "Reissue it signed with SHA-256 or stronger.",
            material,
        });
    }
    return { findings, inventory };
}
/** A certificate in DER form, as a TLS handshake gives it. */
export function parseCertificate(der) {
    return parse({ label: "CERTIFICATE", der, index: 0 });
}
// ---------- OpenSSH public keys ----------
/** Key size or curve of an OpenSSH public key ("ssh-rsa AAAA..."), from its base64 body. */
export function sshKeyDetail(type, b64) {
    if (type.startsWith("ecdsa-sha2-nistp"))
        return { curve: `P-${type.slice(16)}` };
    if (type !== "ssh-rsa" && type !== "ssh-dss")
        return {};
    let b;
    try {
        b = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    }
    catch {
        return {};
    }
    // string type, then mpint e, mpint n (RSA) or mpint p, q, g, y (DSA): each a 4-byte length, then bytes.
    let p = 0;
    const next = () => {
        if (p + 4 > b.length)
            return null;
        const n = ((b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]) >>> 0;
        const s = p + 4;
        p = s + n;
        return p <= b.length ? { s, e: p } : null;
    };
    const t = next();
    if (!t)
        return {};
    const first = type === "ssh-rsa" ? (next(), next()) : next();
    if (!first)
        return {};
    let i = first.s;
    while (i < first.e && b[i] === 0)
        i++;
    if (i >= first.e)
        return {};
    return { keySize: (first.e - i - 1) * 8 + (32 - Math.clz32(b[i])) };
}
/** The key type and size of every PEM key or certificate in a text, as "RSA 4096" or "Ed25519". */
export function pemKeyTypes(text) {
    const lines = text.split(/\r?\n/).map((t, i) => ({ no: i + 1, text: t }));
    const out = [];
    for (const block of blocks(lines)) {
        const k = parse(block)?.key;
        if (k)
            out.push(keyLabel(k.algorithm ?? "unknown", k.keySize ?? undefined, k.curve ?? undefined));
    }
    return out;
}
function keyLabel(algorithm, size, curve) {
    return curve ? `${algorithm} ${curve}` : size ? `${algorithm} ${size}` : algorithm;
}
const PGP_CURVES = {
    "2b06010401da470f01": "Ed25519",
    "2b060104019755010501": "Curve25519",
    "2a8648ce3d030107": "P-256",
    "2b81040022": "P-384",
    "2b81040023": "P-521",
};
const PGP_ALGORITHMS = { 1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA", 25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448", 30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f", 34: "SLH-DSA-SHAKE-256s", 35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448" };
/**
 * The primary keys in an OpenPGP keyring, binary or armored, as "RSA 4096" or "EdDSA Ed25519". Only
 * public-key packets are read; signatures and user IDs are stepped over.
 */
export function pgpKeyTypes(data) {
    let b = data;
    const t = new TextDecoder("latin1").decode(data.subarray(0, Math.min(data.length, 64)));
    if (t.includes("-----BEGIN PGP")) {
        const text = new TextDecoder("latin1").decode(data);
        b = new Uint8Array(0);
        const parts = [];
        for (const m of text.matchAll(/-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n([\s\S]*?)-----END PGP PUBLIC KEY BLOCK-----/g)) {
            const body = m[1].split(/\r?\n\r?\n/).slice(-1)[0] ?? ""; // past the armor headers
            parts.push(Buffer.from(body.split(/\r?\n/).filter((l) => !l.startsWith("=")).join(""), "base64"));
        }
        b = Buffer.concat(parts);
    }
    const out = [];
    let i = 0;
    while (i < b.length) {
        const h = b[i];
        if ((h & 0x80) === 0)
            break;
        let tag, len, at;
        if (h & 0x40) {
            tag = h & 0x3f;
            const l0 = b[i + 1];
            if (l0 < 192) {
                len = l0;
                at = i + 2;
            }
            else if (l0 < 224) {
                len = ((l0 - 192) << 8) + b[i + 2] + 192;
                at = i + 3;
            }
            else if (l0 === 255) {
                len = (b[i + 2] << 24 | b[i + 3] << 16 | b[i + 4] << 8 | b[i + 5]) >>> 0;
                at = i + 6;
            }
            else
                break; // partial lengths don't occur in keyrings
        }
        else {
            tag = (h >> 2) & 0x0f;
            const lt = h & 3;
            if (lt === 0) {
                len = b[i + 1];
                at = i + 2;
            }
            else if (lt === 1) {
                len = b[i + 1] << 8 | b[i + 2];
                at = i + 3;
            }
            else if (lt === 2) {
                len = (b[i + 1] << 24 | b[i + 2] << 16 | b[i + 3] << 8 | b[i + 4]) >>> 0;
                at = i + 5;
            }
            else
                break;
        }
        if (!(at + len <= b.length) || len < 0)
            break;
        if (tag === 6) {
            const v = b[at];
            const algo = b[at + (v === 4 ? 5 : v === 6 || v === 5 ? 5 : 7)];
            const m = at + (v === 4 ? 6 : v === 6 || v === 5 ? 10 : 8); // v5 and v6 add a 4-byte length
            const name = PGP_ALGORITHMS[algo] ?? `algorithm ${algo}`;
            if (algo >= 1 && algo <= 3)
                out.push(keyLabel(name, b[m] << 8 | b[m + 1]));
            else if (algo === 18 || algo === 19 || algo === 22) {
                const oid = Buffer.from(b.subarray(m + 1, m + 1 + b[m])).toString("hex");
                out.push(keyLabel(name, undefined, PGP_CURVES[oid] ?? "unknown curve"));
            }
            else if (algo === 16 || algo === 17)
                out.push(keyLabel(name, b[m] << 8 | b[m + 1]));
            else
                out.push(name);
        }
        i = at + len;
    }
    return out;
}
