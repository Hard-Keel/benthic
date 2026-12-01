// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Google Cloud beyond KMS: load balancer TLS policies and certificates, and Cloud SQL connections.
// Every call lists settings.
import { certFromPem, oldTls, plainTraffic } from "./cloud-aws-services.js";
const list = (v) => (Array.isArray(v) ? v : []);
const WEAK_CIPHER = /3DES|RC4|NULL|EXPORT|_DES_/i;
const POLICY_FIX = "Attach an SSL policy with the MODERN or RESTRICTED profile and a minimum of TLS 1.2 to the load balancer's target proxy.";
export function gcpPolicy(p) {
    return { name: String(p?.name ?? ""), min: String(p?.minTlsVersion ?? "TLS_1_0"), weak: list(p?.enabledFeatures).map(String).filter((c) => WEAK_CIPHER.test(c)) };
}
/** A target HTTPS or SSL proxy: the front of a load balancer. No SSL policy means Google's default, which accepts TLS 1.0. */
export function targetProxy(proxy, policies, target) {
    const out = [];
    const internetFacing = !proxy?.region;
    const ref = String(proxy?.sslPolicy ?? "");
    const p = ref ? policies.get(ref) ?? policies.get(ref.split("/").pop() ?? "") : undefined;
    if (!ref) {
        out.push(oldTls(target, "Load balancer uses Google's default TLS policy, which accepts TLS 1.0 and 1.1", POLICY_FIX, internetFacing, "medium"));
        return out;
    }
    if (!p)
        return out;
    if (p.min === "TLS_1_0" || p.min === "TLS_1_1")
        out.push(oldTls(target, `SSL policy ${p.name} accepts TLS ${p.min === "TLS_1_0" ? "1.0 and 1.1" : "1.1"}`, POLICY_FIX, internetFacing));
    if (p.weak.length)
        out.push({ target, ruleId: "cloud-tls-weak-cipher", title: `SSL policy ${p.name} allows ${p.weak.slice(0, 2).join(" and ")}${p.weak.length > 2 ? ` and ${p.weak.length - 2} more weak ciphers` : ""}`, algorithm: "Weak TLS ciphers", primitive: "protocol", risk: "weak-now", severity: "high", fix: POLICY_FIX, internetFacing });
    return out;
}
/** One Cloud SQL instance, from `gcloud sql instances list`. */
export function sqlInstance(i, target, now) {
    const out = [];
    const ip = i?.settings?.ipConfiguration ?? {};
    const open = ip.ipv4Enabled === true && list(ip.authorizedNetworks).some((n) => String(n?.value ?? "") === "0.0.0.0/0");
    const mode = String(ip.sslMode ?? "");
    const plain = mode ? mode === "ALLOW_UNENCRYPTED_AND_ENCRYPTED" : ip.requireSsl !== true;
    if (plain)
        out.push(plainTraffic(target, open ? "Database accepts unencrypted connections from any address" : "Database accepts unencrypted connections", "Set the instance's SSL mode to Allow only SSL/TLS connections (ENCRYPTED_ONLY).", open, open ? "high" : "medium"));
    const exp = Date.parse(String(i?.serverCaCert?.expirationTime ?? ""));
    if (!Number.isNaN(exp)) {
        if (exp < now.getTime())
            out.push({ target, ruleId: "cloud-cert-expired", title: "Database's server certificate authority has expired", algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "high", fix: "Rotate the server CA certificate, and update the CA your apps trust.", internetFacing: open });
        else if (exp - now.getTime() < 60 * 86_400_000)
            out.push({ target, ruleId: "cloud-cert-expiring", title: `Database's server certificate authority expires on ${new Date(exp).toISOString().slice(0, 10)}`, algorithm: "Expiring certificate", primitive: "protocol", risk: "weak-now", severity: "medium", fix: "Add the new server CA, update the CA your apps trust, then rotate before that date.", internetFacing: open });
    }
    return out;
}
/** The extra services for one project. Returns what was counted, for the checked line. */
export async function gcpServices(ctx, tag, project) {
    const { g, push, now } = ctx;
    const p = ["--project", project];
    const counted = [];
    // Load balancers: TLS policies, then the target proxies that use them.
    const pols = await g(tag, ["compute", "ssl-policies", "list", ...p], "list load balancer TLS policies");
    const policies = new Map();
    for (const x of list(pols)) {
        const pol = gcpPolicy(x);
        if (x?.selfLink)
            policies.set(String(x.selfLink), pol);
        policies.set(pol.name, pol);
    }
    let fronts = 0;
    if (pols !== null) {
        for (const kind of ["target-https-proxies", "target-ssl-proxies"]) {
            const proxies = await g(tag, ["compute", kind, "list", ...p], `list load balancer ${kind === "target-ssl-proxies" ? "SSL" : "HTTPS"} front ends`);
            for (const x of list(proxies)) {
                fronts++;
                for (const f of targetProxy(x, policies, `${tag} load balancer ${String(x?.name ?? "")}`))
                    push(f);
            }
        }
    }
    if (fronts)
        counted.push(`${fronts} load balancer front end${fronts === 1 ? "" : "s"}`);
    const certs = list(await g(tag, ["compute", "ssl-certificates", "list", ...p], "list load balancer certificates (public certificates only)"));
    for (const c of certs) {
        const f = certFromPem(String(c?.certificate ?? ""), `${tag} certificate ${String(c?.name ?? "")}`, now, true, c?.type === "MANAGED" ? "Google-managed certificate" : "Certificate");
        if (f)
            push(f);
    }
    if (certs.length)
        counted.push(`${certs.length} certificate${certs.length === 1 ? "" : "s"}`);
    const dbs = list(await g(tag, ["sql", "instances", "list", ...p], "list Cloud SQL databases and their connection settings"));
    for (const i of dbs)
        for (const f of sqlInstance(i, `${tag} database ${String(i?.name ?? "")}`, now))
            push(f);
    if (dbs.length)
        counted.push(`${dbs.length} database${dbs.length === 1 ? "" : "s"}`);
    return counted;
}
