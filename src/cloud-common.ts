// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Shared parts of the live cloud checks: the read-only command runner, scope parsing and wording.
// Calls run through the provider's own command-line tool (aws, az, gcloud, oci) and its existing sign-in.
// This code never reads, stores or sends credentials or keys.

import { execFile } from "node:child_process";
import type { InventoryItem } from "./inventory.ts";
import { emptyResult, type AreaResult } from "./map-types.ts";
import type { ErrorKind } from "./share.ts";

export type CloudTool = "aws" | "az" | "gcloud" | "oci";
export const PROVIDERS = ["aws", "azure", "gcp", "oci"] as const;
export type Provider = (typeof PROVIDERS)[number];
/** What each provider is called in reports and prompts. */
export const PROVIDER_NAMES: Record<Provider, string> = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" };

export interface CloudScope {
  aws?: { profile?: string; regions?: string[] };
  azure?: { subscriptions?: string[] };
  gcp?: { projects?: string[]; locations?: string[] };
  oci?: { profile?: string; tenancy?: string; regions?: string[]; compartments?: string[] };
}

export type CloudFailure = "missing" | "signin" | "denied" | "unsupported" | "other";
export type CloudCall = { ok: true; data: any } | { ok: false; kind: CloudFailure; message: string };
export type CloudRunner = (tool: CloudTool, args: string[]) => Promise<CloudCall>;

/**
 * Every command this code may run, by tool. Each one only reads. The runner refuses anything else,
 * so a change elsewhere can't turn a scan into a write.
 */
export const READ_ONLY_COMMANDS: Record<CloudTool, string[]> = {
  aws: [
    "sts get-caller-identity",
    "configure get",
    "ec2 describe-regions",
    "kms list-keys",
    "kms list-aliases",
    "kms describe-key",
    "acm list-certificates",
    "elbv2 describe-load-balancers",
    "elbv2 describe-listeners",
    "elbv2 describe-ssl-policies",
    "elb describe-load-balancers",
    "elb describe-load-balancer-policies",
    "cloudfront list-distributions",
    "apigateway get-domain-names",
    "apigateway get-rest-apis",
    "opensearch list-domain-names",
    "opensearch describe-domains",
    "elasticache describe-replication-groups",
    "elasticache describe-cache-clusters",
    "rds describe-db-instances",
    "rds describe-db-clusters",
    "redshift describe-clusters",
    "efs describe-file-systems",
    "kafka list-clusters-v2",
    "ec2 get-ebs-encryption-by-default",
    "ec2 describe-key-pairs",
    "acm-pca list-certificate-authorities",
    "transfer list-servers",
    "transfer describe-server",
    "transfer describe-security-policy",
    "iam get-account-summary",
    "iam list-users",
    "iam get-login-profile",
    "iam list-mfa-devices",
    "iam get-access-key-last-used",
    "iam list-access-keys",
    "iam list-attached-user-policies",
    "iam list-groups-for-user",
    "iam list-attached-group-policies",
    "iam list-server-certificates",
    "iam get-server-certificate",
    "s3api list-buckets",
    "s3api get-bucket-policy",
  ],
  az: ["account show", "keyvault list", "keyvault key list", "keyvault key show", "keyvault certificate list", "keyvault certificate show", "storage account list", "webapp list", "webapp config show", "redis list"],
  gcloud: [
    "config get-value",
    "kms locations list",
    "kms keyrings list",
    "kms keys list",
    "compute ssl-policies list",
    "compute target-https-proxies list",
    "compute target-ssl-proxies list",
    "compute ssl-certificates list",
    "sql instances list",
  ],
  oci: [
    "iam region-subscription list",
    "iam compartment list",
    "kms management vault list",
    "kms management key list",
    "kms management key get",
    "certs-mgmt certificate list",
    "certs-mgmt certificate-authority list",
    "lb load-balancer list",
    "compute instance list",
  ],
};

/** Letters, digits and a few separators. No spaces, quotes or shell characters, so nothing can be injected. */
export const SAFE_ARG = /^[A-Za-z0-9._:/=@,+-]{1,512}$/;

/** The command words before the first flag, like "kms describe-key". */
export function commandOf(args: string[]): string {
  const words: string[] = [];
  for (const a of args) {
    if (a.startsWith("-")) break;
    words.push(a);
  }
  return words.join(" ");
}

/** The only settings the two config commands may read: which region or project is selected. */
const CONFIG_READS: Record<string, string[]> = { "configure get": ["region"], "config get-value": ["project"] };

export function allowed(tool: CloudTool, args: string[]): boolean {
  let cmd = commandOf(args);
  for (const [c, keys] of Object.entries(CONFIG_READS)) if (keys.some((k) => cmd === `${c} ${k}`)) cmd = c;
  if (!READ_ONLY_COMMANDS[tool].includes(cmd)) return false;
  const verb = cmd.split(" ").pop() ?? "";
  if (!/^(list|describe|get|show)/.test(verb)) return false;
  return args.every((a) => SAFE_ARG.test(a));
}

const SIGNIN = /NotAuthenticated|ConfigFileNotFound|Could not find config file|oci setup config|oci session authenticate|ProfileNotFound|session token has expired|Unable to locate credentials|ExpiredToken|expired|InvalidClientTokenId|UnrecognizedClientException|could not be found|aws sso login|az login|Please run 'az login'|AADSTS|no active account|do not currently have an active account|gcloud auth login|Reauthentication|reauth|NoCredentialProviders|InvalidSignatureException|SignatureDoesNotMatch/i;
const DENIED = /NotAuthorizedOrNotFound|AccessDenied|UnauthorizedOperation|not authorized to perform|AuthorizationError|AuthorizationFailed|Forbidden|does not have authorization|PERMISSION_DENIED|does not have permission|Caller is not authorized|is not authorized/i;
const UNSUPPORTED = /not subscribed to (?:the )?region|TenantNotSubscribed|SERVICE_DISABLED|has not been used in project|is not enabled|Could not connect to the endpoint URL|OptInRequired|not supported in this region|InvalidAction|UnknownOperation/i;
const MISSING = /is not recognized as an internal or external command|command not found|No such file or directory|ENOENT/i;

export function classify(stderr: string): CloudFailure {
  if (MISSING.test(stderr)) return "missing";
  if (DENIED.test(stderr)) return "denied";
  if (SIGNIN.test(stderr)) return "signin";
  if (UNSUPPORTED.test(stderr)) return "unsupported";
  return "other";
}

/** The first useful line of an error, without long request ids. Local report only. */
export function shortMessage(stderr: string): string {
  const line = stderr.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).find((l) => !/^(WARNING|DEBUG)\b/.test(l)) ?? "no details";
  return line.replace(/\(Request ID: [^)]+\)/gi, "").replace(/\s+/g, " ").slice(0, 300);
}

/** Runs the provider's own command-line tool. Read-only commands only, and nothing goes through a shell except on Windows, where the tools are .cmd files and every argument has already been checked. */
export const realRunner: CloudRunner = (tool, args) =>
  new Promise((resolve) => {
    if (!allowed(tool, args)) {
      resolve({ ok: false, kind: "other", message: `refused to run "${tool} ${commandOf(args)}": not a read-only command` });
      return;
    }
    const env = { ...process.env, AWS_PAGER: "", AWS_CLI_AUTO_PROMPT: "off", CLOUDSDK_CORE_DISABLE_PROMPTS: "1", OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING: "True" };
    // On Windows, az and gcloud are .cmd files, which only start through the command shell.
    // The AWS and OCI CLIs are .exe files there, so they run directly unless only a .cmd copy is installed.
    const win = process.platform === "win32";
    const once = (shell: boolean) => execFile(tool, args, { env, timeout: 120_000, maxBuffer: 64 * 1024 * 1024, windowsHide: true, shell }, (err, stdout, stderr) => {
      if (err) {
        const e = err as NodeJS.ErrnoException & { killed?: boolean };
        if (e.code === "ENOENT" && win && !shell) return once(true);
        if (e.code === "ENOENT") return resolve({ ok: false, kind: "missing", message: `${tool} isn't installed` });
        if (e.killed) return resolve({ ok: false, kind: "other", message: `${tool} ${commandOf(args)} took too long` });
        const text = String(stderr || stdout || e.message);
        return resolve({ ok: false, kind: classify(text), message: shortMessage(text) });
      }
      const out = String(stdout).trim();
      if (!out) return resolve({ ok: true, data: null });
      try {
        resolve({ ok: true, data: JSON.parse(out) });
      } catch {
        // `configure get` and `config get-value` can print a bare value.
        resolve({ ok: true, data: out });
      }
    });
    once(win && tool !== "aws" && tool !== "oci");
  });

/** Runs fn over items, a few at a time. */
export async function pool<T, R>(items: T[], n: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

export function errorKind(k: CloudFailure): ErrorKind {
  return k === "denied" || k === "signin" ? "permission" : "other";
}

export const INSTALL: Record<CloudTool, string> = {
  aws: "Install the AWS CLI (https://aws.amazon.com/cli/), then sign in with aws configure or aws sso login.",
  az: "Install the Azure CLI (https://learn.microsoft.com/cli/azure/install-azure-cli), then sign in with az login.",
  gcloud: "Install the Google Cloud CLI (https://cloud.google.com/sdk/docs/install), then sign in with gcloud auth login.",
  oci: "Install the OCI CLI (https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm), then sign in with oci setup config or oci session authenticate.",
};

export const SIGN_IN: Record<CloudTool, string> = {
  aws: "Sign in first: aws sso login, or aws configure for access keys. Add --profile <name> to use a named profile.",
  az: "Sign in first: az login.",
  gcloud: "Sign in first: gcloud auth login.",
  oci: "Sign in first: oci setup config for an API key, or oci session authenticate with OCI_CLI_AUTH=security_token set. Add --profile <name> to use a named profile.",
};

/** What each provider check found: findings, strengths, errors, plus the algorithms that need no fix, for the inventory. */
export interface CloudResult {
  result: AreaResult;
  inventory: InventoryItem[];
  /** Plain-language notes for the terminal, such as which account was checked. */
  notes: string[];
}

export interface CloudOptions {
  runner?: CloudRunner;
  /** How many provider calls run at once. */
  concurrency?: number;
  now?: Date;
  /** The OCI config file's text, for the tenancy line only. Default: read OCI_CLI_CONFIG_FILE or ~/.oci/config. */
  ociConfig?: () => string | null;
  /** AWS keys found in the code, to ask the account whether they are its own. */
  leakedKeys?: { id: string; target: string }[];
}

export function emptyCloud(): CloudResult {
  return { result: emptyResult("cloud"), inventory: [], notes: [] };
}

export function parseCloudScope(v: any): CloudScope | { error: string } {
  if (!v || typeof v !== "object") return { error: "cloud needs at least one provider: aws, azure, gcp or oci" };
  const strings = (x: unknown, re: RegExp) => (Array.isArray(x) ? x.filter((y): y is string => typeof y === "string" && re.test(y)).slice(0, 64) : undefined);
  const out: CloudScope = {};
  if (v.aws) {
    out.aws = {};
    if (typeof v.aws.profile === "string" && PROFILE.test(v.aws.profile)) out.aws.profile = v.aws.profile;
    const r = strings(v.aws.regions, REGION);
    if (r?.length) out.aws.regions = r;
  }
  if (v.azure) {
    out.azure = {};
    const s = strings(v.azure.subscriptions, SUBSCRIPTION);
    if (s?.length) out.azure.subscriptions = s;
  }
  if (v.gcp) {
    out.gcp = {};
    const p = strings(v.gcp.projects, PROJECT);
    if (p?.length) out.gcp.projects = p;
    const l = strings(v.gcp.locations, LOCATION);
    if (l?.length) out.gcp.locations = l;
  }
  if (v.oci) {
    out.oci = {};
    if (typeof v.oci.profile === "string" && PROFILE.test(v.oci.profile)) out.oci.profile = v.oci.profile;
    if (typeof v.oci.tenancy === "string" && TENANCY.test(v.oci.tenancy)) out.oci.tenancy = v.oci.tenancy;
    const r = strings(v.oci.regions, REGION);
    if (r?.length) out.oci.regions = r;
    const c = strings(v.oci.compartments, COMPARTMENT);
    if (c?.length) out.oci.compartments = c;
  }
  const unknown = Object.keys(v).filter((k) => !(PROVIDERS as readonly string[]).includes(k));
  if (unknown.length) return { error: `cloud providers this version can't check: ${unknown.join(", ")}` };
  if (!out.aws && !out.azure && !out.gcp && !out.oci) return { error: "cloud needs at least one provider: aws, azure, gcp or oci" };
  return out;
}

export const PROFILE = /^[A-Za-z0-9._-]{1,64}$/;
export const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
export const SUBSCRIPTION = /^[A-Za-z0-9-]{1,64}$/;
export const PROJECT = /^[a-z][a-z0-9-]{4,29}$|^[a-z0-9.-]+:[a-z][a-z0-9-]{4,29}$/;
export const LOCATION = /^[a-z0-9-]{2,40}$/;
/** Oracle Cloud ids: ocid1.tenancy.oc1..<unique> and ocid1.compartment.oc1..<unique>. */
export const TENANCY = /^ocid1\.tenancy\.oc\d{1,2}\.[a-z0-9-]{0,40}\.[a-z0-9]{1,128}$/;
export const COMPARTMENT = /^ocid1\.(?:compartment|tenancy)\.oc\d{1,2}\.[a-z0-9-]{0,40}\.[a-z0-9]{1,128}$/;

export interface ProviderOptions {
  runner: CloudRunner;
  concurrency: number;
  now: Date;
  ociConfig?: () => string | null;
  leakedKeys?: { id: string; target: string }[];
}

/** Turns a failed call into a line of the report: what couldn't be checked and what to do about it. */
export function failure(res: CloudResult, tool: CloudTool, target: string, call: Extract<CloudCall, { ok: false }>, what: string): void {
  if (call.kind === "unsupported") {
    res.result.skipped.push({ target, reason: `${what}: not available here (${call.message})` });
    return;
  }
  const hint = call.kind === "missing" ? INSTALL[tool] : call.kind === "signin" ? SIGN_IN[tool] : call.kind === "denied" ? "The signed-in identity isn't allowed to read this. See the read-only permissions in the README." : call.message;
  res.result.errors.push({ area: "cloud", target, kind: errorKind(call.kind), message: `couldn't ${what}: ${call.kind === "other" ? call.message : `${call.message}. ${hint}`}` });
}

/** Key size in bits from a base64 or base64url modulus. */
export function modulusBits(n: unknown): number | undefined {
  if (typeof n !== "string" || !n) return undefined;
  const b = Buffer.from(n.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  if (i >= b.length) return undefined;
  const bits = (b.length - i - 1) * 8 + Math.floor(Math.log2(b[i])) + 1;
  // Round to the usual sizes, so 2047-bit moduli read as 2048.
  for (const s of [1024, 2048, 3072, 4096, 8192]) if (Math.abs(bits - s) <= 8) return s;
  return bits;
}

export const SIG_FIX = "Plan the move to ML-DSA (FIPS 204) signing keys. Make a new key, switch what signs with it, then retire the old key.";
export const PKE_FIX = "Plan the move to ML-KEM (FIPS 203). For data at rest, a symmetric key (AES-256) is already quantum-safe.";
export const KEX_FIX = "Plan the move to ML-KEM (FIPS 203) or hybrid key agreement.";
export const CERT_FIX = "Plan to move to ML-DSA certificates once your certificate authority offers them. Short-lived certificates make the switch easy.";
