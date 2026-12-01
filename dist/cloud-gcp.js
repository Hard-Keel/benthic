// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Google Cloud KMS: the algorithm of each key. Load balancers and Cloud SQL are in cloud-gcp-services.ts.
// Read-only: list calls through the Google Cloud CLI (gcloud), with the sign-in it already has.
import { gcpServices } from "./cloud-gcp-services.js";
import { commandOf, emptyCloud, failure, KEX_FIX, LOCATION, PKE_FIX, pool, PROJECT, SIG_FIX } from "./cloud-common.js";
const list = (v) => (Array.isArray(v) ? v : []);
const KEYRING = /^projects\/[a-z0-9.:-]{1,64}\/locations\/[a-z0-9-]{1,40}\/keyRings\/[A-Za-z0-9_-]{1,63}$/;
/** One Cloud KMS key, from `gcloud kms keys list`. Uses the primary version's algorithm, else the template for new versions. */
export function kmsKeyGcp(k, target) {
    const state = String(k?.primary?.state ?? "");
    if (/DESTROY/.test(state))
        return {};
    const alg = String(k?.primary?.algorithm ?? k?.versionTemplate?.algorithm ?? "");
    const off = state && state !== "ENABLED" ? ` (${state.toLowerCase()})` : "";
    if (alg === "GOOGLE_SYMMETRIC_ENCRYPTION" || /^AES_256_GCM$/.test(alg))
        return { inventory: { algorithm: "AES-256-GCM", family: "AES", primitive: "ae", functions: ["encrypt", "decrypt"], keySize: 256, mode: "gcm", nistQuantumLevel: 5, note: "Google Cloud KMS symmetric key" } };
    const aes = alg.match(/^AES_(128|256)_(GCM|CBC|CTR)$/);
    if (aes)
        return { inventory: { algorithm: `AES-${aes[1]}-${aes[2]}`, family: "AES", primitive: aes[2] === "GCM" ? "ae" : "block-cipher", functions: ["encrypt", "decrypt"], keySize: Number(aes[1]), mode: aes[2].toLowerCase(), nistQuantumLevel: aes[1] === "256" ? 5 : 1, note: "Google Cloud KMS raw key" } };
    const hmac = alg.match(/^HMAC_SHA(1|224|256|384|512)$/);
    if (hmac)
        return { inventory: { algorithm: `HMAC-SHA${hmac[1]}`, family: "HMAC", primitive: "mac", functions: ["tag"], note: "Google Cloud KMS HMAC key" } };
    const mldsa = alg.match(/ML_DSA_(44|65|87)/);
    if (mldsa)
        return { strength: { target, algorithm: "ML-DSA", title: `Cloud KMS signing key uses ML-DSA-${mldsa[1]}` }, inventory: { algorithm: `ML-DSA-${mldsa[1]}`, family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: { "44": 2, "65": 3, "87": 5 }[mldsa[1]] } };
    if (/SLH_DSA/.test(alg))
        return { strength: { target, algorithm: "SLH-DSA", title: "Cloud KMS signing key uses SLH-DSA" } };
    const mlkem = alg.match(/^ML_KEM_(512|768|1024)$/);
    if (mlkem)
        return { strength: { target, algorithm: "ML-KEM", title: `Cloud KMS key uses ML-KEM-${mlkem[1]}` }, inventory: { algorithm: `ML-KEM-${mlkem[1]}`, family: "ML-KEM", primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], nistQuantumLevel: { 512: 1, 768: 3, 1024: 5 }[Number(mlkem[1])] } };
    if (alg === "KEM_XWING")
        return { strength: { target, algorithm: "ML-KEM", title: "Cloud KMS key uses X-Wing (hybrid ML-KEM-768)" } };
    const rsaSign = alg.match(/^RSA_SIGN_(?:RAW_)?(?:PSS|PKCS1)_(\d{4})/);
    if (rsaSign) {
        const bits = Number(rsaSign[1]);
        return { finding: { target, ruleId: "cloud-kms-rsa-sign", title: `Cloud KMS signing key uses RSA-${bits}${off}`, algorithm: "RSA signature", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: bits, fix: SIG_FIX, internetFacing: false, longLived: true } };
    }
    const rsaDec = alg.match(/^RSA_DECRYPT_OAEP_(\d{4})/);
    if (rsaDec) {
        const bits = Number(rsaDec[1]);
        return { finding: { target, ruleId: "cloud-kms-rsa-encrypt", title: `Cloud KMS encryption key uses RSA-${bits}${off}`, algorithm: "RSA encryption", primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", keySize: bits, fix: PKE_FIX, internetFacing: false } };
    }
    const ec = alg.match(/^EC_SIGN_(P256|P384|SECP256K1|ED25519)/);
    if (ec) {
        const ed = ec[1] === "ED25519";
        return { finding: { target, ruleId: "cloud-kms-ec-sign", title: `Cloud KMS signing key uses ${ed ? "Ed25519" : ec[1].replace("P", "P-")}${off}`, algorithm: ed ? "Ed25519" : "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: ec[1] === "P384" ? 384 : 256, fix: SIG_FIX, internetFacing: false, longLived: true } };
    }
    if (/^(ECDH|EC_KEY_AGREEMENT|X25519)/.test(alg))
        return { finding: { target, ruleId: "cloud-kms-ecdh", title: `Cloud KMS key agreement key uses ${alg}${off}`, algorithm: "ECDH", primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEX_FIX, internetFacing: false } };
    return {};
}
export async function runGcp(scope, log, o) {
    const res = emptyCloud();
    const g = (args) => o.runner("gcloud", [...args, "--format=json", "--quiet"]);
    const push = (f, s) => {
        if (f)
            res.result.findings.push({ area: "cloud", ...f });
        if (s)
            res.result.strengths.push({ area: "cloud", ...s });
    };
    let projects = (scope.projects ?? []).filter((p) => PROJECT.test(p));
    if (!projects.length) {
        log.record("cloud", "Google Cloud", "gcloud config get-value project: which project is selected");
        const p = await g(["config", "get-value", "project"]);
        if (!p.ok) {
            failure(res, "gcloud", "Google Cloud", p, "read the selected Google Cloud project");
            return res;
        }
        const v = typeof p.data === "string" ? p.data.trim() : "";
        if (!PROJECT.test(v)) {
            res.result.errors.push({ area: "cloud", target: "Google Cloud", kind: "other", message: "no Google Cloud project is selected. Name one with --project, or run gcloud config set project <id>." });
            return res;
        }
        projects = [v];
    }
    for (const project of projects) {
        const tag = `Google Cloud ${project}`;
        let locations = (scope.locations ?? []).filter((l) => LOCATION.test(l));
        if (!locations.length) {
            log.record("cloud", tag, "gcloud kms locations list: list Cloud KMS locations");
            const l = await g(["kms", "locations", "list", "--project", project]);
            if (!l.ok)
                failure(res, "gcloud", tag, l, "list Cloud KMS locations");
            else
                locations = list(l.data).map((x) => String(x?.locationId ?? "")).filter((x) => LOCATION.test(x));
        }
        res.notes.push(`Google Cloud project ${project}, ${locations.length} Cloud KMS location${locations.length === 1 ? "" : "s"}`);
        let rings = 0;
        let keys = 0;
        let stop = false;
        await pool(locations, o.concurrency, async (loc) => {
            if (stop)
                return;
            log.record("cloud", `${tag} ${loc}`, "gcloud kms keyrings list: list key rings");
            const r = await g(["kms", "keyrings", "list", "--location", loc, "--project", project]);
            if (!r.ok) {
                // A permission problem is the same in every location. Report it once.
                if (r.kind === "denied" || r.kind === "signin" || r.kind === "unsupported")
                    stop = true;
                failure(res, "gcloud", `${tag} ${loc}`, r, "list key rings");
                return;
            }
            for (const ring of list(r.data).map((x) => String(x?.name ?? "")).filter((n) => KEYRING.test(n))) {
                rings++;
                const short = ring.split("/").slice(-1)[0];
                log.record("cloud", `${tag} ${loc} key ring ${short}`, "gcloud kms keys list: list keys and their algorithms");
                const k = await g(["kms", "keys", "list", "--keyring", ring]);
                if (!k.ok) {
                    failure(res, "gcloud", `${tag} ${loc} key ring ${short}`, k, "list keys");
                    continue;
                }
                for (const key of list(k.data)) {
                    keys++;
                    const target = `${tag} ${loc} key ${short}/${String(key?.name ?? "").split("/").pop()}`;
                    const out = kmsKeyGcp(key, target);
                    push(out.finding, out.strength);
                    if (out.inventory)
                        res.inventory.push({ ...out.inventory, file: target, line: 0 });
                }
            }
        });
        // A permission problem or a service that isn't turned on is reported once per service for the project.
        const off = new Set();
        const more = await gcpServices({
            g: async (target, args, what) => {
                const service = args[0] === "compute" ? "Compute Engine" : "Cloud SQL";
                if (off.has(service))
                    return null;
                log.record("cloud", target, `gcloud ${commandOf(args)}: ${what}`);
                const r = await g(args);
                if (r.ok)
                    return r.data ?? [];
                if (r.kind === "denied" || r.kind === "signin" || r.kind === "unsupported") {
                    if (off.has(service))
                        return null;
                    off.add(service);
                    failure(res, "gcloud", `${tag} ${service}`, r, what);
                }
                else
                    failure(res, "gcloud", target, r, what);
                return null;
            },
            push: (f) => push(f),
            now: o.now,
        }, tag, project);
        res.result.checked.push(`${tag}: ${[`${rings} key ring${rings === 1 ? "" : "s"}`, `${keys} key${keys === 1 ? "" : "s"}`, ...more].join(", ")}`);
    }
    return res;
}
