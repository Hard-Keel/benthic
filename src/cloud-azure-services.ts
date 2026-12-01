// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Azure beyond Key Vault: storage accounts, App Service and Functions apps, and Azure Cache for Redis.
// Every call lists or shows settings. Checks that Azure itself now enforces (TLS 1.2 on Storage and SQL)
// are left out, so nothing is reported that the platform already fixed.

import type { MapFinding } from "./map-types.ts";
import { pool, SAFE_ARG } from "./cloud-common.ts";
import { oldTls, plainTraffic } from "./cloud-aws-services.ts";

type F = Omit<MapFinding, "area">;
const list = <T = any>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);

/** The day Azure stops accepting TLS 1.0 and 1.1 for App Service, Functions and Logic Apps. */
export const APP_SERVICE_TLS_CUTOFF = "May 31, 2027";

export interface AzureCtx {
  /** One read-only call. Returns null when it failed (the failure is already reported). */
  az: (target: string, args: string[], what: string) => Promise<any | null>;
  push: (f?: F) => void;
}

/** Is a storage account reachable from the internet? */
function storagePublic(a: any): boolean {
  if (String(a?.publicNetworkAccess ?? "") === "Disabled") return false;
  return String(a?.networkRuleSet?.defaultAction ?? "Allow") !== "Deny";
}

export function storageAccount(a: any, target: string): F[] {
  if (a?.enableHttpsTrafficOnly !== false) return [];
  return [plainTraffic(target, "Storage account accepts plain HTTP", "Turn on Secure transfer required for the storage account.", storagePublic(a))];
}

/** One web or Functions app: the app itself from `webapp list`, and its settings from `webapp config show`. */
export function webApp(app: any, config: any, target: string): F[] {
  const out: F[] = [];
  const kind = /functionapp/i.test(String(app?.kind ?? "")) ? "Functions app" : "Web app";
  const internetFacing = String(app?.publicNetworkAccess ?? "Enabled") !== "Disabled";
  if (app?.httpsOnly === false) out.push(plainTraffic(target, `${kind} answers on plain HTTP`, "Turn on HTTPS Only for the app, so HTTP requests are redirected to HTTPS.", internetFacing));
  const min = String(config?.minTlsVersion ?? "");
  const tlsFix = `Set the app's minimum TLS version to 1.2 or 1.3. Azure stops accepting TLS 1.0 and 1.1 for App Service on ${APP_SERVICE_TLS_CUTOFF}, so clients that still use them will stop working then anyway.`;
  if (min === "1.0" || min === "1.1") out.push(oldTls(target, `${kind} accepts TLS ${min}`, tlsFix, internetFacing));
  const scm = String(config?.scmMinTlsVersion ?? "");
  if (scm === "1.0" || scm === "1.1") out.push(oldTls(target, `${kind}'s deployment site accepts TLS ${scm}`, tlsFix.replace("the app's minimum", "the deployment (SCM) site's minimum"), internetFacing, "low"));
  if (String(config?.ftpsState ?? "") === "AllAllowed") out.push(plainTraffic(target, `${kind} accepts plain FTP for deployments`, "Set FTP state to FTPS only, or Disabled if nobody deploys over FTP.", internetFacing));
  return out;
}

export function redisCache(c: any, target: string): F[] {
  if (c?.enableNonSslPort !== true) return [];
  return [plainTraffic(target, "Cache has its unencrypted port (6379) open", "Turn off the non-TLS port once every client connects on 6380 with TLS.", String(c?.publicNetworkAccess ?? "Enabled") !== "Disabled")];
}

const SITE_ID = /^\/subscriptions\/[A-Za-z0-9-]+\/resourceGroups\/[A-Za-z0-9._-]+\/providers\/Microsoft\.Web\/sites\/[A-Za-z0-9-]+$/i;

/** The extra services for one subscription. Returns what was counted, for the checked line. */
export async function azureServices(ctx: AzureCtx, tag: string, subArgs: string[], concurrency: number, maxApps = 200): Promise<string[]> {
  const { az, push } = ctx;
  const counted: string[] = [];

  const accounts = await az(tag, ["storage", "account", "list", ...subArgs], "list storage accounts and their transfer settings");
  for (const a of list<any>(accounts)) for (const f of storageAccount(a, `${tag} storage account ${String(a?.name ?? "")}`)) push(f);
  if (list(accounts).length) counted.push(`${list(accounts).length} storage account${list(accounts).length === 1 ? "" : "s"}`);

  const apps = list<any>(await az(tag, ["webapp", "list", ...subArgs], "list web and Functions apps"));
  const ids = apps.filter((a) => SITE_ID.test(String(a?.id ?? "")) && SAFE_ARG.test(String(a.id))).slice(0, maxApps);
  await pool(ids, Math.max(1, Math.min(concurrency, 4)), async (app) => {
    const target = `${tag} app ${String(app?.name ?? "")}`;
    const config = await az(target, ["webapp", "config", "show", "--ids", String(app.id)], "read the app's TLS and FTP settings");
    for (const f of webApp(app, config ?? {}, target)) push(f);
  });
  if (apps.length) counted.push(`${ids.length} app${ids.length === 1 ? "" : "s"}${apps.length > ids.length ? ` of ${apps.length}` : ""}`);

  const caches = list<any>(await az(tag, ["redis", "list", ...subArgs], "list Azure Cache for Redis instances"));
  for (const c of caches) for (const f of redisCache(c, `${tag} cache ${String(c?.name ?? "")}`)) push(f);
  if (caches.length) counted.push(`${caches.length} cache${caches.length === 1 ? "" : "s"}`);
  return counted;
}
