// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Oracle Cloud (OCI): Vault keys in every subscribed region and compartment. Certificates, load
// balancers and compute are in cloud-oci-services.ts. Read-only: list and get calls through the OCI
// command-line tool (oci), with the sign-in it already has. Reads key shapes and settings only,
// never key material. The only thing read from the OCI config file is the tenancy line.

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ActivityLog } from "./map-activity.ts";
import type { InventoryItem } from "./inventory.ts";
import type { MapFinding, MapStrength } from "./map-types.ts";
import { ociServices } from "./cloud-oci-services.ts";
import { commandOf, COMPARTMENT, emptyCloud, failure, pool, REGION, SIG_FIX, TENANCY, type CloudCall, type CloudResult, type CloudScope, type ProviderOptions } from "./cloud-common.ts";

/** The OCI CLI wraps every answer in { data }. A list with nothing in it prints nothing. */
export const rows = <T = any>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : Array.isArray((v as any)?.data) ? ((v as any).data as T[]) : []);
export const one = (v: unknown): any => ((v as any)?.data !== undefined ? (v as any).data : v);
/** A field by its CLI name (display-name), or by the API's name (displayName). */
export const field = (o: any, kebab: string): any => (o == null ? undefined : o[kebab] ?? o[kebab.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())]);

/** Compartments read in one tenancy. Anything past this is listed as not checked. */
export const MAX_COMPARTMENTS = 487;
/** A vault's management endpoint. Only Oracle's own domains, so a changed value can't send a request elsewhere. */
export const VAULT_ENDPOINT = /^https:\/\/[a-z0-9-]{1,80}-management\.kms\.[a-z0-9-]{2,40}\.(?:oci\.)?(?:oraclecloud\d{0,2}\.com|oraclegovcloud\.(?:com|uk))$/;
const NAME = /^[A-Za-z0-9 ._-]{1,100}$/;
const OCID = /^ocid1\.[a-z0-9]{2,40}\.oc\d{1,2}\.[a-z0-9-]{0,40}(?:\.[a-z0-9-]{1,64}){0,2}\.[a-z0-9]{1,128}$/;
const CURVE: Record<string, { name: string; bits: number }> = { NIST_P256: { name: "P-256", bits: 256 }, NIST_P384: { name: "P-384", bits: 384 }, NIST_P521: { name: "P-521", bits: 521 } };
const EC_BY_LENGTH: Record<number, string> = { 32: "NIST_P256", 48: "NIST_P384", 66: "NIST_P521" };
const RSA_FIX = "Plan the move to ML-KEM (FIPS 203) for a key that wraps or encrypts, and to ML-DSA (FIPS 204) for one that signs. Make a new key, switch what uses it, then retire the old key.";

type KeyOut = { finding?: Omit<MapFinding, "area">; strength?: Omit<MapStrength, "area">; inventory?: Omit<InventoryItem, "file" | "line"> };

/** The tenancy of one profile in the OCI config file. Reads that one line and nothing else. */
export function tenancyFromConfig(text: string, profile = "DEFAULT"): string | undefined {
  let section = "";
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    const s = line.match(/^\[([^\]]+)\]$/);
    if (s) section = s[1].trim();
    else if (section === profile) {
      const m = line.match(/^tenancy\s*=\s*(\S+)$/);
      if (m && TENANCY.test(m[1])) return m[1];
    }
  }
  return undefined;
}

function defaultConfig(): string | null {
  try {
    return readFileSync(process.env.OCI_CLI_CONFIG_FILE || join(homedir(), ".oci", "config"), "utf8");
  } catch {
    return null;
  }
}

/** One Vault key, from `oci kms management key get` (key-shape), or its list entry when the get failed. */
export function vaultKeyOci(k: any, target: string): KeyOut {
  const state = String(field(k, "lifecycle-state") ?? "");
  if (/DELETED|DELETING|PENDING_DELETION/.test(state)) return {};
  const shape = field(k, "key-shape") ?? {};
  const alg = String(field(shape, "algorithm") ?? field(k, "algorithm") ?? "").toUpperCase();
  const length = Number(field(shape, "length")) || undefined;
  const off = state && state !== "ENABLED" ? ` (${state.toLowerCase()})` : "";
  const mode = String(field(k, "protection-mode") ?? "");
  const where = mode === "EXTERNAL" ? "external key manager" : mode === "SOFTWARE" ? "software" : "HSM";
  if (alg === "AES") {
    const bits = length ? length * 8 : 256;
    return { inventory: { algorithm: `AES-${bits}`, family: "AES", primitive: "block-cipher", functions: ["encrypt", "decrypt"], keySize: bits, nistQuantumLevel: bits >= 256 ? 5 : bits >= 192 ? 3 : 1, note: `Oracle Cloud Vault key (${where})` } };
  }
  if (alg === "RSA") {
    const bits = length ? length * 8 : undefined;
    if (bits !== undefined && bits < 2048) return { finding: { target, ruleId: "cloud-kms-small-rsa", title: `Vault key uses a ${bits}-bit RSA key${off}`, algorithm: "RSA", primitive: "public-key-encryption", risk: "weak-now", severity: "high", keySize: bits, fix: "Replace it with a 3072-bit or larger RSA key now, and plan the move to ML-KEM or ML-DSA.", internetFacing: false } };
    return { finding: { target, ruleId: "cloud-kms-rsa-encrypt", title: `Vault key uses RSA${bits ? `-${bits}` : ""}, which can encrypt and sign${off}`, algorithm: "RSA encryption", primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", keySize: bits, fix: RSA_FIX, internetFacing: false } };
  }
  if (alg === "ECDSA") {
    const c = CURVE[String(field(shape, "curve-id") ?? "")] ?? (length ? CURVE[EC_BY_LENGTH[length]] : undefined);
    return { finding: { target, ruleId: "cloud-kms-ec-sign", title: `Vault signing key uses ECDSA${c ? ` ${c.name}` : ""}${off}`, algorithm: "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: c?.bits, fix: SIG_FIX, internetFacing: false, longLived: true } };
  }
  const mldsa = alg.match(/ML_?DSA_?(44|65|87)?/);
  if (mldsa) return { strength: { target, algorithm: "ML-DSA", title: `Vault signing key uses ML-DSA${mldsa[1] ? `-${mldsa[1]}` : ""}` }, ...(mldsa[1] ? { inventory: { algorithm: `ML-DSA-${mldsa[1]}`, family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: { "44": 2, "65": 3, "87": 5 }[mldsa[1] as "44"], note: "Oracle Cloud Vault key" } } : {}) };
  const mlkem = alg.match(/ML_?KEM_?(512|768|1024)?/);
  if (mlkem) return { strength: { target, algorithm: "ML-KEM", title: `Vault key uses ML-KEM${mlkem[1] ? `-${mlkem[1]}` : ""}` } };
  return {};
}

interface Place {
  region: string;
  compartment: string;
  name: string;
}

export async function runOci(scope: NonNullable<CloudScope["oci"]>, log: ActivityLog, o: ProviderOptions): Promise<CloudResult> {
  const res = emptyCloud();
  const base = scope.profile ? ["--profile", scope.profile] : [];
  const oci = (args: string[]): Promise<CloudCall> => o.runner("oci", [...args, ...base]);
  const push = (f?: Omit<MapFinding, "area">, s?: Omit<MapStrength, "area">) => {
    if (f) res.result.findings.push({ area: "cloud", ...f });
    if (s) res.result.strengths.push({ area: "cloud", ...s });
  };

  let tenancy = scope.tenancy && TENANCY.test(scope.tenancy) ? scope.tenancy : undefined;
  if (!tenancy) {
    log.record("cloud", "Oracle Cloud", `OCI config file: the tenancy line of profile ${scope.profile ?? "DEFAULT"} (nothing else is read)`);
    const text = (o.ociConfig ?? defaultConfig)();
    tenancy = text ? tenancyFromConfig(text, scope.profile ?? "DEFAULT") : undefined;
  }
  if (!tenancy) {
    res.result.errors.push({ area: "cloud", target: "Oracle Cloud", kind: "other", message: `couldn't find the tenancy. Name it with --tenancy <ocid>, or run oci setup config to make a profile${scope.profile ? ` named ${scope.profile}` : ""}.` });
    return res;
  }
  const tag = "Oracle Cloud";

  let regions = (scope.regions ?? []).filter((r) => REGION.test(r));
  if (!regions.length) {
    log.record("cloud", tag, "oci iam region-subscription list: list the regions the tenancy uses");
    const r = await oci(["iam", "region-subscription", "list", "--tenancy-id", tenancy]);
    if (!r.ok) {
      failure(res, "oci", tag, r, "list the tenancy's regions");
      return res;
    }
    regions = rows(r.data).filter((x) => !field(x, "status") || field(x, "status") === "READY").map((x) => String(field(x, "region-name") ?? "")).filter((x) => REGION.test(x));
  }

  // Compartments: the ones named, or the root and every active one below it.
  let compartments: { id: string; name: string }[] = [];
  const named = (scope.compartments ?? []).filter((c) => COMPARTMENT.test(c));
  if (named.length) compartments = named.map((id) => ({ id, name: id === tenancy ? "root" : `compartment …${id.slice(-6)}` }));
  else {
    compartments = [{ id: tenancy, name: "root" }];
    log.record("cloud", tag, "oci iam compartment list: list compartments under the tenancy");
    const c = await oci(["iam", "compartment", "list", "--compartment-id", tenancy, "--compartment-id-in-subtree", "true", "--access-level", "ACCESSIBLE", "--lifecycle-state", "ACTIVE", "--all"]);
    if (!c.ok) failure(res, "oci", tag, c, "list compartments (only the root compartment was read)");
    else for (const x of rows(c.data)) {
      const id = String(field(x, "id") ?? "");
      if (!COMPARTMENT.test(id)) continue;
      const name = String(field(x, "name") ?? "");
      compartments.push({ id, name: NAME.test(name) ? name : `compartment …${id.slice(-6)}` });
    }
  }
  if (compartments.length > MAX_COMPARTMENTS) {
    res.result.skipped.push({ target: tag, reason: `${compartments.length - MAX_COMPARTMENTS} compartments past the first ${MAX_COMPARTMENTS} weren't read. Name the ones to check with --compartment.` });
    compartments = compartments.slice(0, MAX_COMPARTMENTS);
  }
  res.notes.push(`Oracle Cloud tenancy …${tenancy.slice(-6)}${scope.profile ? `, profile ${scope.profile}` : ""}: ${regions.length} region${regions.length === 1 ? "" : "s"}, ${compartments.length} compartment${compartments.length === 1 ? "" : "s"}`);

  // A permission problem, or a service a region doesn't have, is reported once rather than for every compartment.
  const off = new Set<string>();
  const call = async (service: string, region: string, target: string, args: string[], what: string, regional = true): Promise<any | null> => {
    const key = `${service} ${region}`;
    if (off.has(service) || off.has(key)) return null;
    log.record("cloud", target, `oci ${commandOf(args)}: ${what}`);
    const r = await oci(regional ? [...args, "--region", region] : args);
    if (r.ok) return r.data ?? [];
    if (r.kind === "denied" || r.kind === "signin") {
      if (off.has(service)) return null;
      off.add(service);
      failure(res, "oci", `${tag} ${service}`, r, what);
    } else if (r.kind === "unsupported") {
      if (off.has(key)) return null;
      off.add(key);
      failure(res, "oci", `${tag} ${region} ${service}`, r, what);
    } else failure(res, "oci", target, r, what);
    return null;
  };

  const counts = { vaults: 0, keys: 0, certificates: 0, authorities: 0, balancers: 0, instances: 0 };
  const places: Place[] = regions.flatMap((region) => compartments.map((c) => ({ region, compartment: c.id, name: c.name })));
  await pool(places, o.concurrency, async (p) => {
    const where = `${tag} ${p.region} ${p.name}`;
    const vaults = rows(await call("Vault", p.region, where, ["kms", "management", "vault", "list", "--compartment-id", p.compartment, "--all"], "list vaults"));
    for (const v of vaults) {
      if (field(v, "lifecycle-state") && field(v, "lifecycle-state") !== "ACTIVE") continue;
      const endpoint = String(field(v, "management-endpoint") ?? "");
      const vname = String(field(v, "display-name") ?? "");
      const vlabel = NAME.test(vname) ? vname : "vault";
      if (!VAULT_ENDPOINT.test(endpoint)) {
        res.result.skipped.push({ target: `${where} vault ${vlabel}`, reason: "its management address isn't an Oracle Cloud address, so it wasn't called" });
        continue;
      }
      counts.vaults++;
      const vt = `${where} vault ${vlabel}`;
      const keys = rows(await call("Vault", p.region, vt, ["kms", "management", "key", "list", "--compartment-id", p.compartment, "--endpoint", endpoint, "--all"], "list keys and their algorithms", false));
      await pool(keys, 2, async (k) => {
        const id = String(field(k, "id") ?? "");
        const kname = String(field(k, "display-name") ?? "");
        const target = `${vt} key ${NAME.test(kname) ? kname : `…${id.slice(-6)}`}`;
        if (/DELETED|PENDING_DELETION/.test(String(field(k, "lifecycle-state") ?? ""))) return;
        counts.keys++;
        let detail: any = k;
        if (OCID.test(id)) {
          const got = await call("Vault", p.region, target, ["kms", "management", "key", "get", "--key-id", id, "--endpoint", endpoint], "read the key's algorithm and size (no key material)", false);
          if (got) detail = { ...k, ...one(got) };
        }
        const out = vaultKeyOci(detail, target);
        push(out.finding, out.strength);
        if (out.inventory) res.inventory.push({ ...out.inventory, file: target, line: 0 });
      });
    }
    const more = await ociServices({ call: (service, target, args, what) => call(service, p.region, target, args, what), push: (f) => push(f), now: o.now }, where, p.compartment);
    counts.certificates += more.certificates;
    counts.authorities += more.authorities;
    counts.balancers += more.balancers;
    counts.instances += more.instances;
  });

  const plural = (n: number, w: string, ws = `${w}s`) => `${n} ${n === 1 ? w : ws}`;
  res.result.checked.push(`${tag}: ${[plural(regions.length, "region"), plural(compartments.length, "compartment"), plural(counts.vaults, "vault"), plural(counts.keys, "key"), plural(counts.certificates, "certificate"), plural(counts.authorities, "certificate authority", "certificate authorities"), plural(counts.balancers, "load balancer"), plural(counts.instances, "instance")].join(", ")}`);
  return res;
}
