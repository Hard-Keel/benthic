// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Pull an image straight from a registry to scan it: read-only, with the credentials already set up
// for docker or podman on this machine. Nothing is pushed, tagged or deleted, and no docker or podman
// program needs to run. Every manifest, config and layer is checked against its digest.
//
// Credentials come from, in order: podman's auth file (REGISTRY_AUTH_FILE, then the usual places),
// then docker's config (DOCKER_CONFIG or ~/.docker/config.json), including its credential helpers
// (docker-credential-<name>), the same way docker itself reads them. Without any, the pull is anonymous.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { configOf, ImageFS, readLayer, type ImageConfig, type LayerCacheOptions, type LoadedImage } from "./image.ts";

export interface ImageRef {
  /** As the user wrote it, without docker:// */
  display: string;
  /** The registry's name as credentials are filed under it: docker.io, ghcr.io, localhost:5000 */
  registry: string;
  /** Where the registry answers: registry-1.docker.io for Docker Hub */
  host: string;
  repository: string;
  tag?: string;
  digest?: string;
}

const COMPONENT = "[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*";
const REPO = new RegExp(`^${COMPONENT}(?:/${COMPONENT})*$`);

/** Read an image name like nginx:1.27, ghcr.io/org/app@sha256:..., or docker://localhost:5000/app. */
export function parseImageRef(input: string): ImageRef | null {
  let s = input.trim().replace(/^docker:\/\//, "");
  let digest: string | undefined;
  const at = s.indexOf("@");
  if (at >= 0) {
    digest = s.slice(at + 1);
    if (!/^sha256:[0-9a-f]{64}$/.test(digest)) return null;
    s = s.slice(0, at);
  }
  let tag: string | undefined;
  const lastSlash = s.lastIndexOf("/");
  const colon = s.lastIndexOf(":");
  if (colon > lastSlash) {
    tag = s.slice(colon + 1);
    if (!/^[\w][\w.-]{0,127}$/.test(tag)) return null;
    s = s.slice(0, colon);
  }
  let registry = "docker.io";
  const first = s.split("/")[0];
  if (s.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost")) {
    if (!/^[a-z0-9.-]+(:\d{1,5})?$/i.test(first)) return null;
    registry = first.toLowerCase();
    s = s.slice(first.length + 1);
  }
  if (registry === "docker.io" || registry === "index.docker.io") {
    registry = "docker.io";
    if (!s.includes("/")) s = `library/${s}`;
  }
  if (!REPO.test(s)) return null;
  if (!tag && !digest) tag = "latest";
  return { display: input.trim().replace(/^docker:\/\//, ""), registry, host: registry === "docker.io" ? "registry-1.docker.io" : registry, repository: s, ...(tag ? { tag } : {}), ...(digest ? { digest } : {}) };
}

/** Whether an argument names an image in a registry rather than a file or folder. */
export function looksLikeImageRef(input: string): boolean {
  if (input.startsWith("docker://")) return true;
  if (existsSync(input) || /^(\.|\/|~|[A-Za-z]:\\)/.test(input) || /\.(tar|tgz|tar\.gz|oci)$/i.test(input)) return false;
  return parseImageRef(input) !== null;
}

// ---------- credentials ----------

export interface Credential {
  username?: string;
  password?: string;
  /** A refresh token (docker login to some registries, az acr login) exchanged for an access token. */
  identityToken?: string;
  /** Where it was found, for the report: never the secret itself. */
  source: string;
}

interface AuthEntry {
  auth?: string;
  username?: string;
  password?: string;
  identitytoken?: string;
}

interface AuthFile {
  auths?: Record<string, AuthEntry>;
  credHelpers?: Record<string, string>;
  credsStore?: string;
}

function readAuthFile(path: string): AuthFile | null {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as AuthFile;
  } catch {
    return null;
  }
}

/** The names a registry's credentials may be filed under, most specific first. */
function authKeys(ref: ImageRef): string[] {
  const keys: string[] = [];
  const parts = ref.repository.split("/");
  for (let i = parts.length; i > 0; i--) keys.push(`${ref.registry}/${parts.slice(0, i).join("/")}`); // podman allows per-repository entries
  if (ref.registry === "docker.io") keys.push("https://index.docker.io/v1/", "index.docker.io", "docker.io", "registry-1.docker.io", "https://registry-1.docker.io");
  else keys.push(ref.registry, `https://${ref.registry}`, `http://${ref.registry}`, `https://${ref.registry}/v1/`, `https://${ref.registry}/v2/`);
  return keys;
}

function fromEntry(e: AuthEntry, source: string): Credential | null {
  if (e.identitytoken) return { identityToken: e.identitytoken, source };
  if (e.auth) {
    const plain = Buffer.from(e.auth, "base64").toString("utf8");
    const i = plain.indexOf(":");
    if (i > 0) return { username: plain.slice(0, i), password: plain.slice(i + 1), source };
  }
  if (e.username && e.password) return { username: e.username, password: e.password, source };
  return null;
}

export type HelperRunner = (helper: string, server: string) => string | null;

const runHelper: HelperRunner = (helper, server) => {
  try {
    return execFileSync(`docker-credential-${helper}`, ["get"], { input: server, timeout: 30_000, stdio: ["pipe", "pipe", "ignore"] }).toString("utf8");
  } catch {
    return null;
  }
};

export interface CredentialPlaces {
  env?: NodeJS.ProcessEnv;
  home?: string;
  helper?: HelperRunner;
}

/** The credentials docker or podman would use for this image, if any. */
export function findCredential(ref: ImageRef, places: CredentialPlaces = {}): Credential | undefined {
  const env = places.env ?? process.env;
  const home = places.home ?? homedir();
  const keys = authKeys(ref);
  const podman = [env.REGISTRY_AUTH_FILE, env.XDG_RUNTIME_DIR && join(env.XDG_RUNTIME_DIR, "containers", "auth.json"), join(home, ".config", "containers", "auth.json")].filter((p): p is string => Boolean(p));
  const docker = join(env.DOCKER_CONFIG ?? join(home, ".docker"), "config.json");
  for (const file of [...podman, docker]) {
    const f = readAuthFile(file);
    if (!f) continue;
    const label = file === docker ? "docker's config" : "podman's auth file";
    for (const k of keys) {
      const e = f.auths?.[k];
      const c = e && fromEntry(e, label);
      if (c) return c;
    }
    // A credential helper: one for this registry, or the store for all of them.
    const helper = keys.map((k) => f.credHelpers?.[k]).find(Boolean) ?? f.credsStore;
    if (helper && /^[A-Za-z0-9._-]+$/.test(helper)) {
      const server = ref.registry === "docker.io" ? "https://index.docker.io/v1/" : ref.registry;
      const out = (places.helper ?? runHelper)(helper, server);
      if (out) {
        try {
          const j = JSON.parse(out) as { Username?: string; Secret?: string };
          if (j.Secret) return j.Username === "<token>" ? { identityToken: j.Secret, source: `docker-credential-${helper}` } : { username: j.Username, password: j.Secret, source: `docker-credential-${helper}` };
        } catch {
          // the helper had nothing for this registry
        }
      }
    }
  }
  return undefined;
}

// ---------- the registry, read-only ----------

const MANIFEST_TYPES = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.docker.distribution.manifest.v2+json",
].join(", ");

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/;

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

export class RegistryClient {
  private token: string | null = null;
  private basic = false;
  private readonly ref: ImageRef;
  private readonly cred: Credential | undefined;
  private readonly fetcher: Fetcher;
  constructor(ref: ImageRef, cred: Credential | undefined, fetcher: Fetcher = fetch) {
    this.ref = ref;
    this.cred = cred;
    this.fetcher = fetcher;
  }

  /** Registries on this machine may answer over plain HTTP, as docker allows. */
  private get base(): string {
    return `${LOCAL.test(this.ref.host) ? "http" : "https"}://${this.ref.host}/v2/${this.ref.repository}/`;
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const h: Record<string, string> = { "user-agent": "hard-keel-quantum-scan", ...extra };
    if (this.token) h.authorization = this.basic ? `Basic ${this.token}` : `Bearer ${this.token}`;
    return h;
  }

  async get(path: string, accept?: string): Promise<Response> {
    const url = this.base + path;
    let res = await this.fetcher(url, { headers: this.headers(accept ? { accept } : {}), redirect: "follow" });
    if (res.status === 401) {
      const challenge = res.headers.get("www-authenticate") ?? "";
      await res.body?.cancel();
      await this.authenticate(challenge);
      res = await this.fetcher(url, { headers: this.headers(accept ? { accept } : {}), redirect: "follow" });
    }
    if (res.status === 401 || res.status === 403) {
      await res.body?.cancel();
      throw new Error(`${this.ref.registry} refused to let this scan read ${this.ref.repository}${this.cred ? ` with the credentials from ${this.cred.source}` : " without credentials"}. Log in first (docker login ${this.ref.registry} or podman login ${this.ref.registry}), then run the scan again.`);
    }
    if (res.status === 404) {
      await res.body?.cancel();
      throw new Error(`${this.ref.registry} has no ${path.startsWith("manifests/") ? `image ${this.ref.repository}:${path.slice(10)}` : `${path} for ${this.ref.repository}`}.`);
    }
    if (!res.ok) {
      await res.body?.cancel();
      throw new Error(`${this.ref.registry} answered ${res.status} for ${this.ref.repository}.`);
    }
    return res;
  }

  private async authenticate(challenge: string): Promise<void> {
    const scheme = challenge.trim().split(/\s+/)[0]?.toLowerCase();
    const params: Record<string, string> = {};
    for (const m of challenge.matchAll(/(\w+)="([^"]*)"/g)) params[m[1].toLowerCase()] = m[2];
    if (scheme === "basic") {
      if (!this.cred?.username || this.cred.password === undefined) return;
      this.token = Buffer.from(`${this.cred.username}:${this.cred.password}`).toString("base64");
      this.basic = true;
      return;
    }
    if (scheme !== "bearer" || !params.realm) return;
    let realm: URL;
    try {
      realm = new URL(params.realm);
    } catch {
      return;
    }
    // Credentials only go to a token service over HTTPS (or one on this machine).
    const safe = realm.protocol === "https:" || LOCAL.test(realm.host);
    const scope = `repository:${this.ref.repository}:pull`;
    let res: Response;
    if (this.cred?.identityToken && safe) {
      const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: this.cred.identityToken, service: params.service ?? "", scope, client_id: "hard-keel-quantum-scan" });
      res = await this.fetcher(realm.toString(), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "hard-keel-quantum-scan" }, body: form.toString() });
    } else {
      if (params.service) realm.searchParams.set("service", params.service);
      realm.searchParams.set("scope", scope);
      const h: Record<string, string> = { "user-agent": "hard-keel-quantum-scan" };
      if (this.cred?.username && this.cred.password !== undefined && safe) h.authorization = `Basic ${Buffer.from(`${this.cred.username}:${this.cred.password}`).toString("base64")}`;
      res = await this.fetcher(realm.toString(), { headers: h });
    }
    if (!res.ok) {
      await res.body?.cancel();
      return;
    }
    const j = (await res.json()) as { token?: string; access_token?: string };
    this.token = j.token ?? j.access_token ?? null;
    this.basic = false;
  }

  /** A manifest or index, checked against its digest when it was asked for by digest. */
  async manifest(reference: string): Promise<{ doc: Record<string, unknown>; digest: string }> {
    const res = await this.get(`manifests/${reference}`, MANIFEST_TYPES);
    const body = Buffer.from(await res.arrayBuffer());
    const digest = `sha256:${createHash("sha256").update(body).digest("hex")}`;
    if (reference.startsWith("sha256:") && digest !== reference) throw new Error(`The manifest ${this.ref.registry} sent for ${this.ref.repository} doesn't match its digest.`);
    return { doc: JSON.parse(body.toString("utf8")) as Record<string, unknown>, digest };
  }

  async blobJson(digest: string): Promise<unknown> {
    const body = Buffer.from(await (await this.get(`blobs/${digest}`)).arrayBuffer());
    if (`sha256:${createHash("sha256").update(body).digest("hex")}` !== digest) throw new Error(`A file ${this.ref.registry} sent for ${this.ref.repository} doesn't match its digest.`);
    return JSON.parse(body.toString("utf8"));
  }

  async blobStream(digest: string): Promise<Readable> {
    const res = await this.get(`blobs/${digest}`);
    if (!res.body) throw new Error(`${this.ref.registry} sent an empty layer for ${this.ref.repository}.`);
    return Readable.fromWeb(res.body as unknown as import("node:stream/web").ReadableStream<Uint8Array>);
  }
}

// ---------- pulling and reading ----------

interface Descriptor {
  digest: string;
  mediaType?: string;
  size?: number;
  platform?: { os?: string; architecture?: string; variant?: string };
}

export interface PullOptions {
  /** os/architecture[/variant]; linux/amd64 by default */
  platform?: string;
  cache?: LayerCacheOptions;
  fetcher?: Fetcher;
  credentials?: CredentialPlaces;
}

function platformName(p?: Descriptor["platform"]): string {
  return p ? [p.os, p.architecture, p.variant].filter(Boolean).join("/") : "unknown";
}

function kindOf(mediaType: string | undefined): "gzip" | "zstd" | "tar" {
  if (!mediaType || /gzip/.test(mediaType)) return "gzip"; // docker's own layers are always gzip
  if (/zstd/.test(mediaType)) return "zstd";
  return "tar";
}

/** Pull an image's manifest, config and layers from its registry and read them. */
export async function loadFromRegistry(input: string, opts: PullOptions = {}): Promise<LoadedImage> {
  const ref = parseImageRef(input);
  if (!ref) throw new Error(`${input} isn't an image name this scan can read (for example nginx:1.27 or ghcr.io/org/app:tag).`);
  const cred = findCredential(ref, opts.credentials);
  const client = new RegistryClient(ref, cred, opts.fetcher);
  const notes: string[] = [];
  const [wantOs, wantArch, wantVariant] = (opts.platform ?? "linux/amd64").split("/");

  let { doc, digest } = await client.manifest(ref.digest ?? ref.tag ?? "latest");
  if (doc.schemaVersion === 1) throw new Error(`${ref.display} uses Docker's old image format (schema 1), which this scan doesn't read.`);
  if (Array.isArray(doc.manifests)) {
    const list = (doc.manifests as Descriptor[]).filter((m) => m.platform?.architecture !== "unknown"); // build attestations
    const pick = list.find((m) => m.platform?.os === wantOs && m.platform?.architecture === wantArch && (!wantVariant || m.platform?.variant === wantVariant));
    if (!pick) throw new Error(`${ref.display} has no ${opts.platform ?? "linux/amd64"} image. It has: ${list.map((m) => platformName(m.platform)).join(", ")}. Choose one with --platform.`);
    if (list.length > 1) notes.push(`The image holds ${list.length} platforms; this scan read ${platformName(pick.platform)}.`);
    ({ doc, digest } = await client.manifest(pick.digest));
  }
  const config = doc.config as Descriptor | undefined;
  const layers = (doc.layers as Descriptor[] | undefined) ?? [];
  if (!config || !layers.length) throw new Error(`The manifest for ${ref.display} lists no layers.`);
  const cfg = configOf(await client.blobJson(config.digest));

  const fs = new ImageFS();
  const stats = { cached: 0 };
  let read = 0;
  for (const l of layers) {
    if (/foreign|nondistributable/.test(l.mediaType ?? "")) {
      notes.push("A layer the registry doesn't serve (a Windows base layer) was skipped.");
      continue;
    }
    if (!/^sha256:[0-9a-f]{64}$/.test(l.digest)) {
      notes.push(`A layer with an unsupported digest (${l.digest.split(":")[0]}) was skipped.`);
      continue;
    }
    if (await readLayer(fs, l.digest, async () => ({ raw: await client.blobStream(l.digest), kind: kindOf(l.mediaType) }), opts.cache, notes, stats)) read++;
  }
  const config2: ImageConfig = cfg.config;
  return {
    fs,
    format: "registry",
    layers: read,
    ...(stats.cached ? { cachedLayers: stats.cached } : {}),
    platform: cfg.platform,
    tags: [ref.display.includes("@") ? ref.display : `${ref.display}${ref.tag && !ref.display.endsWith(`:${ref.tag}`) ? `:${ref.tag}` : ""}`],
    config: config2,
    notes: [`Pulled from ${ref.registry}${cred ? ` with the credentials from ${cred.source}` : " without credentials"}; image digest ${digest}.`, ...notes],
  };
}
