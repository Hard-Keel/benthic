// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Azure Key Vault: the type and size of each key and certificate. Storage, apps and caches are in
// cloud-azure-services.ts. Read-only: list and show calls through the Azure CLI, with the sign-in it already has.
// Reads public key parts, certificate policies and settings only. Never reads a secret or a private key.
import { azureServices } from "./cloud-azure-services.js";
import { CERT_FIX, commandOf, emptyCloud, failure, modulusBits, PKE_FIX, pool, SIG_FIX, SUBSCRIPTION } from "./cloud-common.js";
const list = (v) => (Array.isArray(v) ? v : []);
const NAME = /^[A-Za-z0-9-]{1,127}$/;
const CURVE_BITS = { "P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521 };
/** One Key Vault key, from `az keyvault key show`. */
export function vaultKey(k, target) {
    const key = k?.key ?? {};
    const kty = String(key.kty ?? "");
    const ops = list(key.keyOps ?? key.key_ops).map((o) => String(o).toLowerCase());
    const off = k?.attributes?.enabled === false ? " (disabled)" : "";
    const signs = ops.includes("sign") || ops.includes("verify");
    if (/^oct/.test(kty))
        return { inventory: { algorithm: "AES-256", family: "AES", primitive: "block-cipher", functions: ["encrypt", "decrypt"], keySize: 256, nistQuantumLevel: 5, note: "Azure Key Vault symmetric key" } };
    if (/^RSA/.test(kty)) {
        const bits = modulusBits(key.n);
        if (bits !== undefined && bits < 2048)
            return { finding: { target, ruleId: "cloud-keyvault-small-rsa", title: `Key Vault key uses a ${bits}-bit RSA key${off}`, algorithm: "RSA", primitive: signs ? "signature" : "public-key-encryption", risk: "weak-now", severity: "high", keySize: bits, fix: "Replace it with a 3072-bit or larger RSA key now, and plan the move to ML-KEM or ML-DSA.", internetFacing: false } };
        if (signs && !ops.some((o) => /encrypt|wrap/.test(o)))
            return { finding: { target, ruleId: "cloud-keyvault-rsa-sign", title: `Key Vault signing key uses RSA${bits ? `-${bits}` : ""}${off}`, algorithm: "RSA signature", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: bits, fix: SIG_FIX, internetFacing: false, longLived: true } };
        return { finding: { target, ruleId: "cloud-keyvault-rsa-encrypt", title: `Key Vault key uses RSA${bits ? `-${bits}` : ""} to encrypt or wrap keys${off}`, algorithm: "RSA encryption", primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", keySize: bits, fix: PKE_FIX, internetFacing: false } };
    }
    if (/^EC/.test(kty)) {
        const crv = String(key.crv ?? "");
        return { finding: { target, ruleId: "cloud-keyvault-ec-sign", title: `Key Vault signing key uses ECDSA${crv ? ` ${crv}` : ""}${off}`, algorithm: "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: CURVE_BITS[crv], fix: SIG_FIX, internetFacing: false, longLived: true } };
    }
    if (/ML-?DSA/i.test(kty))
        return { strength: { target, algorithm: "ML-DSA", title: "Key Vault key uses ML-DSA" } };
    return {};
}
/** One Key Vault certificate, from `az keyvault certificate show`. */
export function vaultCert(c, target) {
    const kp = c?.policy?.keyProperties ?? c?.policy?.key_properties ?? {};
    const type = String(kp.keyType ?? kp.kty ?? "");
    const off = c?.attributes?.enabled === false ? " (disabled)" : "";
    if (/^RSA/.test(type)) {
        const bits = Number(kp.keySize ?? kp.key_size) || undefined;
        if (bits !== undefined && bits < 2048)
            return { finding: { target, ruleId: "cloud-cert-small-rsa", title: `Certificate uses a ${bits}-bit RSA key${off}`, algorithm: "RSA", primitive: "signature", risk: "weak-now", severity: "high", keySize: bits, fix: "Reissue with an ECDSA P-384 key, or RSA of at least 3072 bits.", internetFacing: false } };
        return { finding: { target, ruleId: "cloud-cert-quantum", title: `Certificate uses${bits ? ` ${bits}-bit` : ""} RSA${off}`, algorithm: "RSA signature", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: bits, fix: CERT_FIX, internetFacing: false } };
    }
    if (/^EC/.test(type)) {
        const crv = String(kp.curve ?? kp.crv ?? "");
        return { finding: { target, ruleId: "cloud-cert-quantum", title: `Certificate uses ECDSA${crv ? ` ${crv}` : ""}${off}`, algorithm: "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: CURVE_BITS[crv], fix: CERT_FIX, internetFacing: false } };
    }
    return {};
}
export async function runAzure(scope, log, o) {
    const res = emptyCloud();
    const az = (args) => o.runner("az", [...args, "--output", "json", "--only-show-errors"]);
    const subs = (scope.subscriptions ?? []).filter((s) => SUBSCRIPTION.test(s));
    const push = (f, s) => {
        if (f)
            res.result.findings.push({ area: "cloud", ...f });
        if (s)
            res.result.strengths.push({ area: "cloud", ...s });
    };
    for (const sub of subs.length ? subs : [null]) {
        const subArgs = sub ? ["--subscription", sub] : [];
        log.record("cloud", sub ? `Azure subscription ${sub}` : "Azure", "az account show: which subscription is signed in");
        const acct = await az(["account", "show", ...subArgs]);
        if (!acct.ok) {
            failure(res, "az", sub ? `Azure subscription ${sub}` : "Azure", acct, "read the signed-in Azure subscription");
            continue;
        }
        const subName = String(acct.data?.name ?? acct.data?.id ?? sub ?? "current");
        const tag = `Azure ${subName}`;
        res.notes.push(`Azure subscription ${subName} (${String(acct.data?.id ?? "")}), signed in as ${String(acct.data?.user?.name ?? "unknown")}`);
        log.record("cloud", tag, "az keyvault list: list key vaults");
        const vaults = await az(["keyvault", "list", ...subArgs]);
        if (!vaults.ok)
            failure(res, "az", tag, vaults, "list key vaults");
        let keyCount = 0;
        let certCount = 0;
        const names = list(vaults.ok ? vaults.data : []).map((v) => String(v?.name ?? "")).filter((n) => NAME.test(n));
        await pool(names, o.concurrency, async (vault) => {
            const where = `${tag} key vault ${vault}`;
            log.record("cloud", where, "az keyvault key list: list keys");
            const keys = await az(["keyvault", "key", "list", "--vault-name", vault]);
            if (!keys.ok)
                failure(res, "az", where, keys, "list keys");
            // Keys that back a certificate are listed as managed; the certificate covers them.
            const own = keys.ok ? list(keys.data).filter((k) => k?.managed !== true).map((k) => String(k?.name ?? "")).filter((n) => NAME.test(n)) : [];
            await pool(own, 2, async (name) => {
                const target = `${where} key ${name}`;
                log.record("cloud", target, "az keyvault key show: read the key type and size (public part only)");
                const k = await az(["keyvault", "key", "show", "--vault-name", vault, "--name", name]);
                if (!k.ok)
                    return failure(res, "az", target, k, "read the key");
                keyCount++;
                const r = vaultKey(k.data, target);
                push(r.finding, r.strength);
                if (r.inventory)
                    res.inventory.push({ ...r.inventory, file: target, line: 0 });
            });
            log.record("cloud", where, "az keyvault certificate list: list certificates");
            const certs = await az(["keyvault", "certificate", "list", "--vault-name", vault]);
            if (!certs.ok)
                return failure(res, "az", where, certs, "list certificates");
            const cnames = list(certs.data).map((c) => String(c?.name ?? "")).filter((n) => NAME.test(n));
            await pool(cnames, 2, async (name) => {
                const target = `${where} certificate ${name}`;
                log.record("cloud", target, "az keyvault certificate show: read the certificate's key type and size");
                const c = await az(["keyvault", "certificate", "show", "--vault-name", vault, "--name", name]);
                if (!c.ok)
                    return failure(res, "az", target, c, "read the certificate");
                certCount++;
                push(vaultCert(c.data, target).finding);
            });
        });
        // A permission problem with one service is reported once for the subscription.
        const denied = new Set();
        const more = await azureServices({
            az: async (target, args, what) => {
                const service = args[0];
                if (denied.has(service))
                    return null;
                log.record("cloud", target, `az ${commandOf(args)}: ${what}`);
                const r = await az(args);
                if (r.ok)
                    return r.data ?? {};
                if (r.kind === "denied" || r.kind === "signin" || r.kind === "unsupported") {
                    if (denied.has(service))
                        return null;
                    denied.add(service);
                    failure(res, "az", `${tag} ${service}`, r, what);
                }
                else
                    failure(res, "az", target, r, what);
                return null;
            },
            push: (f) => push(f),
        }, tag, subArgs, o.concurrency);
        const parts = vaults.ok ? [`${names.length} key vault${names.length === 1 ? "" : "s"}`, `${keyCount} key${keyCount === 1 ? "" : "s"}`, `${certCount} certificate${certCount === 1 ? "" : "s"}`] : [];
        if (parts.length || more.length)
            res.result.checked.push(`${tag}: ${[...parts, ...more].join(", ")}`);
    }
    return res;
}
