// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) from crypto findings.
import { randomUUID } from "node:crypto";
import { pqcReliance } from "./agility.js";
import { classicalBits, SIGNATURE_OIDS } from "./der.js";
import { purlOf } from "./deps.js";
import { suiteByName } from "./suites.js";
/** What each kind of finding is used for, as CycloneDX names it. */
const FUNCTIONS = {
    "key-agreement": ["keygen", "keyderive"],
    "public-key-encryption": ["encrypt", "decrypt"],
    signature: ["sign", "verify"],
    hash: ["digest"],
    "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"],
};
/** Object identifiers for the algorithms named here, where one OID covers the family. */
const OID = {
    RSA: "1.2.840.113549.1.1.1",
    "RSA signature": "1.2.840.113549.1.1.1",
    "RSA encryption": "1.2.840.113549.1.1.1",
    EC: "1.2.840.10045.2.1",
    DH: "1.2.840.10046.2.1",
    X25519: "1.3.101.110",
    X448: "1.3.101.111",
    Ed25519: "1.3.101.112",
    Ed448: "1.3.101.113",
    DSA: "1.2.840.10040.4.1",
    MD5: "1.2.840.113549.2.5",
    "SHA-1": "1.3.14.3.2.26",
    DES: "1.3.14.3.2.7",
    "3DES": "1.2.840.113549.3.7",
    RC4: "1.2.840.113549.3.4",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",
    "SHA3-256": "2.16.840.1.101.3.4.2.8",
    "SHA3-384": "2.16.840.1.101.3.4.2.9",
    "SHA3-512": "2.16.840.1.101.3.4.2.10",
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    ECDSA: "1.2.840.10045.2.1",
    ECDH: "1.3.132.1.12",
    ...Object.fromEntries(Object.entries(SIGNATURE_OIDS).map(([o, n]) => [n, o])),
};
const oid = (name) => (OID[name] ? { oid: OID[name] } : {});
/** ECDSA signature OIDs by hash (ANSI X9.62, RFC 5758). */
const ECDSA_SIG_OID = {
    "SHA-1": "1.2.840.10045.4.1",
    "SHA-224": "1.2.840.10045.4.3.1",
    "SHA-256": "1.2.840.10045.4.3.2",
    "SHA-384": "1.2.840.10045.4.3.3",
    "SHA-512": "1.2.840.10045.4.3.4",
};
/**
 * The OID for a group of findings. An ECDSA signature gets its signature OID (ecdsa-with-SHA256)
 * when every place fixes the same hash. Otherwise it keeps the key type (id-ecPublicKey): the hash
 * isn't known, and guessing SHA-256 would be wrong for P-384 and P-521.
 */
function oidFor(fs) {
    const first = fs[0];
    if (first.algorithm === "ECDSA" && first.hash && ECDSA_SIG_OID[first.hash] && fs.every((f) => f.hash === first.hash))
        return { oid: ECDSA_SIG_OID[first.hash] };
    return oid(first.algorithm);
}
/**
 * Which protocol a protocol finding is about. A problem with a certificate or a setting (an expired
 * certificate, an open port) isn't an encryption method, so it returns null and stays out of the inventory.
 */
function protocolOf(algorithm) {
    if (algorithm === "TLS 1.0/1.1")
        return { type: "tls", version: "1.0/1.1" };
    if (/^(Weak TLS ciphers|Static RSA key exchange|TLS key exchange)$/.test(algorithm))
        return { type: "tls" };
    if (/^SSH\b|SSH key exchange$/.test(algorithm))
        return { type: "ssh" };
    return null;
}
const CDX_MODES = new Set(["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"]);
const CDX_PRIMITIVE = {
    "key-agreement": "key-agree",
    "public-key-encryption": "pke",
    signature: "signature",
    hash: "hash",
    "block-cipher": "block-cipher",
    "stream-cipher": "stream-cipher",
    protocol: "other",
    credential: "other",
    setting: "other",
};
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
function classical(f) {
    return classicalBits(f.algorithm, f.keySize, f.curve);
}
/**
 * Certificates and public keys read from PEM: one certificate asset per certificate, and one
 * related-crypto-material asset per public key, each pointing at its algorithm.
 */
function materialComponents(findings, algRef, existing) {
    const out = [];
    const taken = new Set(existing.map((c) => c["bom-ref"]));
    const ref = (base) => {
        let r = base;
        for (let n = 2; taken.has(r); n++)
            r = `${base}-${n}`;
        taken.add(r);
        return r;
    };
    const sigAlgRefs = new Map();
    const sigAlgRef = (m) => {
        if (!m.signatureAlgorithm)
            return undefined;
        const name = m.signatureAlgorithm;
        const existingRef = existing.find((c) => c.name === name)?.["bom-ref"];
        if (existingRef)
            return existingRef;
        if (sigAlgRefs.has(name))
            return sigAlgRefs.get(name);
        const r = ref(`crypto:${slug(name)}`);
        sigAlgRefs.set(name, r);
        const pq = /^(ML-DSA|SLH-DSA|HSS|XMSS)/.test(name);
        out.push({
            type: "cryptographic-asset",
            "bom-ref": r,
            name,
            cryptoProperties: {
                assetType: "algorithm",
                algorithmProperties: { primitive: "signature", cryptoFunctions: ["sign", "verify"], ...(pq ? {} : { nistQuantumSecurityLevel: 0 }) },
                ...(m.signatureOid ? { oid: m.signatureOid } : {}),
            },
            properties: [{ name: "hardkeel:risk", value: pq ? "quantum-safe" : /md[25]|sha1/i.test(name) ? "weak-now" : "quantum-vulnerable" }],
        });
        return r;
    };
    const seen = new Set();
    for (const f of findings) {
        const m = f.material;
        if (!m || f.ruleId.endsWith("-weak-signature") || f.ruleId.endsWith("-expired"))
            continue;
        const key = `${f.file}:${f.line}:${m.subject ?? ""}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        const where = { occurrences: [{ location: f.file, ...(f.line > 0 ? { line: f.line } : {}) }] };
        const keyRef = ref(`key:${slug(`${f.file}-${f.line}`)}`);
        out.push({
            type: "cryptographic-asset",
            "bom-ref": keyRef,
            name: `${m.type === "parameters" ? "Parameters" : "Public key"} ${f.keySize ? `${f.algorithm.split(" ")[0]}-${f.keySize}` : f.curve ? `${f.algorithm} ${f.curve}` : f.algorithm}`,
            cryptoProperties: {
                assetType: "related-crypto-material",
                relatedCryptoMaterialProperties: {
                    type: m.type === "parameters" ? "other" : "public-key",
                    algorithmRef: algRef(f),
                    ...(f.keySize ? { size: f.keySize } : {}),
                    format: "PEM",
                },
                ...(m.keyOid ? { oid: m.keyOid } : {}),
            },
            evidence: where,
        });
        if (m.type !== "certificate")
            continue;
        const sig = sigAlgRef(m);
        out.push({
            type: "cryptographic-asset",
            "bom-ref": ref(`cert:${slug(m.subject ?? f.file)}`),
            name: m.subject ?? "Certificate",
            cryptoProperties: {
                assetType: "certificate",
                certificateProperties: {
                    ...(m.subject ? { subjectName: m.subject } : {}),
                    ...(m.issuer ? { issuerName: m.issuer } : {}),
                    ...(m.notBefore ? { notValidBefore: m.notBefore } : {}),
                    ...(m.notAfter ? { notValidAfter: m.notAfter } : {}),
                    ...(sig ? { signatureAlgorithmRef: sig } : {}),
                    subjectPublicKeyRef: keyRef,
                    certificateFormat: "X.509",
                    certificateExtension: f.file.match(/\.(pem|crt|cer|der)$/i)?.[1].toLowerCase() ?? "pem",
                },
            },
            evidence: where,
        });
    }
    return out;
}
/**
 * One protocol component per TLS version in use, with the suites that version can negotiate, and one for
 * SSH. Skipped when a finding already made a component of the same name.
 */
function protocolComponents(protocols, taken) {
    const out = [];
    const tls = protocols.filter((p) => p.protocol === "tls");
    const versions = [...new Set(tls.filter((p) => p.kind === "tls-version").map((p) => p.name))].sort();
    const suites = new Map();
    for (const p of tls)
        if (p.kind === "tls-suite" && !suites.has(p.name))
            suites.set(p.name, p);
    const occurrences = (ps) => {
        const seen = new Set();
        return ps.flatMap((p) => {
            const k = `${p.file}:${p.line}`;
            if (seen.has(k))
                return [];
            seen.add(k);
            return [{ location: p.file, ...(p.line > 0 ? { line: p.line } : {}) }];
        });
    };
    for (const name of versions) {
        const ref = `protocol:${slug(name)}`;
        if (taken.has(ref))
            continue;
        taken.add(ref);
        const version = name.replace(/^TLS /, "");
        // A suite can be negotiated at the versions that know it: TLS 1.3 has its own five, TLS 1.0 and 1.1 lack the SHA-2 and AEAD ones.
        const fits = [...suites.values()].filter((s) => {
            const min = suiteByName(s.name)?.min;
            return version === "1.3" ? min === "1.3" : version === "1.2" ? min !== "1.3" : min === "1.0";
        });
        const v = tls.find((p) => p.name === name);
        out.push({
            type: "cryptographic-asset",
            "bom-ref": ref,
            name,
            cryptoProperties: {
                assetType: "protocol",
                protocolProperties: {
                    type: "tls",
                    version,
                    ...(fits.length ? { cipherSuites: fits.map((s) => ({ name: s.name, ...(s.code ? { identifiers: [`0x${s.code.slice(2, 4)}`, `0x${s.code.slice(4, 6)}`] } : {}) })) } : {}),
                },
            },
            properties: [
                { name: "hardkeel:strength", value: v.strength },
                { name: "hardkeel:seen", value: [...new Set(tls.filter((p) => p.name === name).map((p) => p.seen))].join(", ") },
            ],
            evidence: { occurrences: occurrences(tls.filter((p) => p.name === name)) },
        });
    }
    const ssh = protocols.filter((p) => p.protocol === "ssh");
    if (ssh.length && !taken.has("protocol:ssh")) {
        taken.add("protocol:ssh");
        const list = (k) => [...new Set(ssh.filter((p) => p.kind === k).map((p) => p.name))].join(", ");
        out.push({
            type: "cryptographic-asset",
            "bom-ref": "protocol:ssh",
            name: "SSH",
            cryptoProperties: { assetType: "protocol", protocolProperties: { type: "ssh" } },
            properties: [
                ...["ssh-kex", "ssh-cipher", "ssh-mac", "ssh-hostkey"].filter((k) => list(k)).map((k) => ({ name: `hardkeel:${k}`, value: list(k) })),
                { name: "hardkeel:weak", value: [...new Set(ssh.filter((p) => p.strength === "weak").map((p) => p.name))].join(", ") || "none" },
            ],
            evidence: { occurrences: occurrences(ssh) },
        });
    }
    return out;
}
/**
 * Parameters an algorithm's name already fixes, for entries where the code didn't spell out a key size
 * or curve: Ed25519 is always on edwards25519, SHA-1 always has a 160-bit digest, ML-KEM-768 is its own
 * parameter set. Nothing is guessed: RSA, ECDSA and AES without a size stay without one.
 */
export function impliedParameters(name) {
    const fixedCurve = { Ed25519: "Ed25519", Ed448: "Ed448", X25519: "X25519", X448: "X448" };
    if (fixedCurve[name])
        return { curve: fixedCurve[name] };
    if (/\bsecp256k1\b/i.test(name))
        return { curve: "secp256k1" };
    const digest = { MD5: "128", "SHA-1": "160", DES: "56", "3DES": "168" };
    if (digest[name])
        return { parameterSetIdentifier: digest[name] };
    const pq = name.match(/^(?:ML-KEM|ML-DSA)-(\d+)$/) ?? name.match(/^SLH-DSA-(.+)$/);
    if (pq)
        return { parameterSetIdentifier: pq[1] };
    const sha = name.match(/^(?:HMAC|HKDF|PBKDF2)-SHA-?(?:2-)?(224|256|384|512)$|^SHA-?(?:2-|3-)?(224|256|384|512)$/i);
    if (sha)
        return { parameterSetIdentifier: sha[1] ?? sha[2] };
    return {};
}
/**
 * The CBOM: one component per algorithm (and key size). Findings are the ones to fix; inventory is
 * everything else the code uses (AES, SHA-2, HMAC, key derivation, post-quantum), so the list is complete.
 */
export function buildCbom(findings, opts, inventory = [], libraries = []) {
    const crypto = findings.filter((f) => f.kind === "crypto" && (f.primitive !== "protocol" || protocolOf(f.algorithm)));
    const byAlg = new Map();
    const nameOf = (f) => (f.keySize ? `${f.algorithm}-${f.keySize}` : f.curve ? `${f.algorithm} ${f.curve}` : f.algorithm);
    for (const f of crypto) {
        const key = nameOf(f);
        byAlg.set(key, [...(byAlg.get(key) ?? []), f]);
    }
    const components = [...byAlg.entries()].map(([name, fs]) => {
        const first = fs[0];
        const isProtocol = first.primitive === "protocol";
        const cryptoProperties = isProtocol
            ? { assetType: "protocol", protocolProperties: protocolOf(first.algorithm) }
            : {
                assetType: "algorithm",
                algorithmProperties: {
                    primitive: CDX_PRIMITIVE[first.primitive],
                    ...(first.keySize ? { parameterSetIdentifier: String(first.keySize) } : {}),
                    ...(first.curve ? { curve: first.curve } : {}),
                    ...(!first.keySize && !first.curve ? impliedParameters(first.algorithm) : {}),
                    ...(FUNCTIONS[first.primitive] ? { cryptoFunctions: FUNCTIONS[first.primitive] } : {}),
                    ...(classical(first) !== undefined ? { classicalSecurityLevel: classical(first) } : {}),
                    // 0 = no security against a quantum attacker (NIST category scale).
                    nistQuantumSecurityLevel: 0,
                },
                ...oidFor(fs),
            };
        return {
            type: "cryptographic-asset",
            "bom-ref": `crypto:${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
            name,
            cryptoProperties,
            properties: [
                { name: "hardkeel:risk", value: first.risk },
                { name: "hardkeel:occurrences", value: String(fs.length) },
            ],
            evidence: {
                // CycloneDX lines start at 1; a place with no line (a device, a website) gives its location alone.
                occurrences: fs.map((f) => ({ location: f.file, ...(f.line > 0 ? { line: f.line } : {}) })),
            },
        };
    });
    const taken = new Set(components.map((c) => c["bom-ref"]));
    const byInv = new Map();
    for (const i of inventory)
        byInv.set(i.algorithm, [...(byInv.get(i.algorithm) ?? []), i]);
    for (const [name, items] of byInv) {
        const first = items[0];
        const ref = `crypto:${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
        if (taken.has(ref))
            continue;
        components.push({
            type: "cryptographic-asset",
            "bom-ref": ref,
            name,
            cryptoProperties: {
                assetType: "algorithm",
                algorithmProperties: {
                    primitive: first.primitive,
                    ...(first.nistQuantumLevel !== undefined ? { nistQuantumSecurityLevel: first.nistQuantumLevel } : {}),
                    ...(first.keySize ? { parameterSetIdentifier: String(first.keySize) } : impliedParameters(name)),
                    ...(first.mode ? { mode: CDX_MODES.has(first.mode) ? first.mode : "other" } : {}),
                    cryptoFunctions: first.functions,
                    ...(first.family === "AES" && first.keySize ? { classicalSecurityLevel: first.keySize } : {}),
                },
                ...oid(name),
            },
            properties: [
                { name: "hardkeel:risk", value: first.risk ?? (first.family.startsWith("ML-") || first.family === "SLH-DSA" ? "quantum-safe" : "ok") },
                { name: "hardkeel:occurrences", value: String(items.length) },
                ...(first.note ? [{ name: "hardkeel:note", value: first.note }] : []),
                ...(first.caution ? [{ name: "hardkeel:caution", value: first.caution }] : []),
            ],
            evidence: { occurrences: items.map((i) => ({ location: i.file, ...(i.line > 0 ? { line: i.line } : {}) })) },
        });
    }
    components.push(...materialComponents(crypto, (f) => `crypto:${slug(nameOf(f))}`, components));
    // Encryption libraries from package manifests: what the code can reach, listed with what each offers.
    const libs = new Map();
    for (const l of libraries) {
        const p = purlOf(l);
        libs.set(p, [...(libs.get(p) ?? []), l]);
    }
    for (const [purl, ls] of libs) {
        const first = ls[0];
        const exact = /@[^/]+$/.test(purl.split("/").pop());
        components.push({
            type: "library",
            "bom-ref": `lib:${purl}`,
            name: first.name,
            ...(exact && first.version ? { version: first.version.replace(/^v/, "") } : {}),
            purl,
            properties: [
                { name: "hardkeel:risk", value: first.risk },
                { name: "hardkeel:provides", value: first.provides },
                ...(first.version && !exact ? [{ name: "hardkeel:versionRange", value: first.version }] : []),
            ],
            evidence: { occurrences: ls.map((l) => ({ location: l.file, ...(l.line > 0 ? { line: l.line } : {}) })) },
        });
    }
    components.push(...protocolComponents(opts.protocols ?? [], taken));
    // How much of the post-quantum encryption rests on lattice math alone, with agility advice. Never a grade.
    const reliance = pqcReliance(opts.pqc ?? [], inventory);
    const relianceProps = reliance.places
        ? [
            { name: "hardkeel:pqcPlaces", value: String(reliance.places) },
            { name: "hardkeel:pqcLatticeOnly", value: String(reliance.latticeOnly) },
            ...reliance.notes.map((value) => ({ name: "hardkeel:agility", value })),
        ]
        : [];
    // A local folder is named by its last part, so the inventory doesn't carry the path on this computer.
    const name = /^([a-zA-Z]:)?[\\/]/.test(opts.repo) ? opts.repo.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || opts.repo : opts.repo;
    return {
        $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        // A fresh id for each inventory, so tools that track BOMs can tell two runs apart.
        serialNumber: `urn:uuid:${randomUUID()}`,
        version: 1,
        metadata: {
            timestamp: opts.timestamp ?? new Date().toISOString(),
            tools: { components: [{ type: "application", publisher: "Hard Keel", supplier: { name: "Hard Keel", url: ["https://hardkeel.com"] }, name: "Hard Keel Benthic", version: opts.toolVersion }] },
            component: { type: "application", "bom-ref": "subject", name, ...(opts.ref ? { version: opts.ref } : {}) },
            ...(relianceProps.length || opts.dirty !== undefined ? { properties: [...relianceProps, ...(opts.dirty !== undefined ? [{ name: "hardkeel:uncommittedChanges", value: String(opts.dirty) }] : [])] } : {}),
        },
        components,
        // What was checked uses every algorithm listed.
        dependencies: [{ ref: "subject", dependsOn: components.map((c) => c["bom-ref"]) }],
    };
}
