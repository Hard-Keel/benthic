// Container images, read offline from a file or a folder. Nothing is pulled from a registry and
// nothing in the image is run. What it reads:
//
//   - docker save / podman save archives (.tar, or .tar.gz), OCI image layouts and OCI archives,
//     and unpacked root filesystems. Layers are applied in order, with deletions (whiteouts).
//   - the system's encryption packages and their versions (Debian, Ubuntu, distroless and Alpine
//     package lists): OpenSSL, OpenSSH, GnuTLS, NSS, Java, Go and others.
//   - Go programs' built-in module list and Go version, Node packages under node_modules and
//     Python packages under site-packages, matched against the same library list as manifests.
//   - SSH, OpenSSL and web server settings, the SSH host keys, certificates and keys outside the
//     system's list of trusted authorities, the application's own code, and the image's build
//     history and environment variables, through the same checks as a folder scan.

import { closeSync, createReadStream, createWriteStream, existsSync, lstatSync, mkdtempSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createGunzip } from "node:zlib";
import * as zlib from "node:zlib";
import type { Readable } from "node:stream";
import { knownLibrary, type Library, type LibraryRisk } from "./deps.ts";
import { runHost, type HostIO } from "./map-host.ts";
import { ActivityLog } from "./map-activity.ts";
import { toFinding } from "./map-rank.ts";
import type { Finding } from "./types.ts";

// ---------- tar ----------

export interface TarHeader {
  name: string;
  type: string; // "0" file, "5" folder, "2" symbolic link, "1" hard link
  size: number;
  mode: number;
  linkname: string;
}

/** What to do with an entry's bytes: keep them, look at them once, or skip them. */
export type TarChoice = "keep" | "skip";

const BLOCK = 512;

function cstr(b: Buffer, start: number, len: number): string {
  const end = b.indexOf(0, start);
  return b.toString("utf8", start, end < 0 || end > start + len ? start + len : end);
}

function octal(b: Buffer, start: number, len: number): number {
  // Large sizes use base-256: the first byte has its high bit set.
  if (b[start] & 0x80) {
    let n = 0;
    for (let i = start + 1; i < start + len; i++) n = n * 256 + b[i];
    return n;
  }
  const s = cstr(b, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}

function paxRecords(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(0x20, i);
    if (sp < 0) break;
    const len = Number(data.toString("utf8", i, sp));
    if (!len) break;
    const rec = data.toString("utf8", sp + 1, i + len - 1);
    const eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

/**
 * Read a tar stream. `choose` sees each entry's header and says whether its bytes are wanted; `entry`
 * gets the header and, for kept entries, the bytes. Long names (PAX and GNU) are handled.
 * `offset` gives each entry's byte position in the stream, for archives read a second time.
 */
export async function readTar(
  stream: AsyncIterable<Buffer> | Iterable<Buffer>,
  choose: (h: TarHeader) => TarChoice,
  entry: (h: TarHeader, data: Buffer | null, offset: number) => void,
): Promise<void> {
  let buf: Buffer = Buffer.alloc(0);
  let pos = 0; // bytes of the stream consumed before buf[0]
  let current: { h: TarHeader; keep: boolean; left: number; pad: number; parts: Buffer[]; at: number } | null = null;
  let longName: string | null = null;
  let longLink: string | null = null;
  let pax: Record<string, string> = {};
  let special: { kind: string; left: number; pad: number; parts: Buffer[] } | null = null;
  let done = false;

  const consume = (n: number) => {
    buf = buf.subarray(n);
    pos += n;
  };

  for await (const chunk of stream) {
    if (done) continue;
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    for (;;) {
      if (special) {
        const take = Math.min(special.left, buf.length);
        if (take) special.parts.push(Buffer.from(buf.subarray(0, take)));
        special.left -= take;
        consume(take);
        if (special.left > 0) break;
        if (buf.length < special.pad) break;
        consume(special.pad);
        const data = Buffer.concat(special.parts);
        if (special.kind === "x") pax = paxRecords(data);
        else if (special.kind === "L") longName = cstr(data, 0, data.length);
        else if (special.kind === "K") longLink = cstr(data, 0, data.length);
        special = null;
        continue;
      }
      if (current) {
        const take = Math.min(current.left, buf.length);
        if (take && current.keep) current.parts.push(Buffer.from(buf.subarray(0, take)));
        current.left -= take;
        consume(take);
        if (current.left > 0) break;
        if (buf.length < current.pad) break;
        consume(current.pad);
        entry(current.h, current.keep ? Buffer.concat(current.parts) : null, current.at);
        current = null;
        continue;
      }
      if (buf.length < BLOCK) break;
      const hdr = buf.subarray(0, BLOCK);
      if (hdr.every((x: number) => x === 0)) {
        done = true;
        break;
      }
      const size = octal(hdr, 124, 12);
      const type = String.fromCharCode(hdr[156] || 48);
      const pad = (BLOCK - (size % BLOCK)) % BLOCK;
      consume(BLOCK);
      if (type === "x" || type === "L" || type === "K") {
        special = { kind: type, left: size, pad, parts: [] };
        continue;
      }
      if (type === "g") {
        special = { kind: "g", left: size, pad, parts: [] };
        continue;
      }
      const magic = hdr.toString("latin1", 257, 262);
      const prefix = magic === "ustar" ? cstr(hdr, 345, 155) : "";
      let name = longName ?? pax.path ?? (prefix ? `${prefix}/${cstr(hdr, 0, 100)}` : cstr(hdr, 0, 100));
      const linkname = longLink ?? pax.linkpath ?? cstr(hdr, 157, 100);
      const realSize = pax.size ? Number(pax.size) : size;
      longName = longLink = null;
      pax = {};
      name = name.replace(/^\.\//, "").replace(/^\/+/, "");
      const h: TarHeader = { name, type: type === "\0" ? "0" : type, size: realSize, mode: octal(hdr, 100, 8), linkname };
      const keep = (h.type === "0" || h.type === "7") && choose(h) === "keep";
      current = { h, keep, left: realSize, pad: (BLOCK - (realSize % BLOCK)) % BLOCK, parts: [], at: pos };
    }
  }
}

// ---------- the image's files ----------

/** The merged filesystem: only the files that matter here are kept, with links and deletions applied. */
export class ImageFS {
  readonly files = new Map<string, Buffer>();
  readonly links = new Map<string, string>(); // symbolic links: path -> target as written
  readonly goBinaries = new Map<string, GoBuild>();
  readonly modes = new Map<string, number>();

  remove(path: string): void {
    const under = path + "/";
    for (const m of [this.files, this.links, this.goBinaries, this.modes] as Map<string, unknown>[]) {
      for (const k of [...m.keys()]) if (k === path || k.startsWith(under)) m.delete(k);
    }
  }

  /** Follow symbolic links (up to 8) to the stored file. */
  resolve(path: string): string {
    let p = norm(path);
    for (let i = 0; i < 8; i++) {
      // A link anywhere along the path, like /etc/ssl -> /usr/lib/ssl.
      const parts = p.split("/");
      let changed = false;
      for (let j = parts.length; j > 0; j--) {
        const head = parts.slice(0, j).join("/");
        const target = this.links.get(head);
        if (target === undefined) continue;
        const base = target.startsWith("/") ? "" : parts.slice(0, j - 1).join("/");
        p = norm([base, target, ...parts.slice(j)].filter(Boolean).join("/"));
        changed = true;
        break;
      }
      if (!changed) return p;
    }
    return p;
  }

  read(path: string): string | null {
    const b = this.files.get(this.resolve(path));
    return b ? b.toString("utf8") : null;
  }

  list(dir: string): string[] | null {
    const d = this.resolve(dir);
    const prefix = d ? d + "/" : "";
    const names = new Set<string>();
    for (const m of [this.files, this.links] as Map<string, unknown>[]) {
      for (const k of m.keys()) if (k.startsWith(prefix)) names.add(k.slice(prefix.length).split("/")[0]);
    }
    return names.size ? [...names].sort() : null;
  }
}

/** A path inside the image without a leading slash, with . and .. worked out. */
export function norm(p: string): string {
  const out: string[] = [];
  for (const part of p.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

// Trusted authority lists: counted, not reported one by one.
const CA_STORE = /^(etc\/ssl\/certs|usr\/share\/ca-certificates|etc\/pki\/ca-trust|etc\/pki\/tls\/certs|usr\/lib\/ssl\/certs|etc\/ca-certificates|usr\/local\/share\/ca-certificates|usr\/share\/pki|etc\/pki\/java|usr\/lib\/jvm\/[^/]+\/lib\/security)\//;
const CA_BUNDLES = ["etc/ssl/certs/ca-certificates.crt", "etc/pki/tls/certs/ca-bundle.crt", "etc/ssl/cert.pem"];
// Where the system and its packages live: not the application's own code. /usr/local/bin and
// /var/www are left in, since applications are often installed there.
const SYSTEM = /^(usr\/(lib|lib32|lib64|libx32|libexec|share|include|bin|sbin|games)|usr\/local\/(lib|lib64|share|include|libexec)|lib|lib32|lib64|libx32|bin|sbin|boot|dev|proc|sys|run|tmp|snap|var\/(lib|cache|log|spool|tmp|mail|backups))(\/|$)/;
// Keys the package manager uses to check downloads: the distribution's own, like the CA list.
const VENDOR_KEYS = /^(etc\/(apk\/keys|apt\/trusted\.gpg\.d|apt\/keyrings|pki\/rpm-gpg)|usr\/share\/(apk\/keys|keyrings))\//;
const KEY_FILE = /\.(pem|crt|cer|key|pub|p8|jwk|jwks)$/i;
const PACKAGE_DIRS = /(^|\/)(node_modules|site-packages|dist-packages|vendor|\.git|__pycache__|\.cache|\.npm|\.cargo\/registry|go\/pkg\/mod)\//;
const CODE_EXT = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|py|rb|go|java|kt|kts|scala|cs|c|cc|cpp|cxx|h|hpp|rs|php|swift|sol|sh|bash|ya?ml|json|toml|ini|conf|cfg|cnf|env|properties|xml|tf|pem|crt|cer|key|pub)$|(^|\/)(dockerfile|\.env[^/]*|nginx\.conf|caddyfile)$/i;
const MAX_TEXT = 2 * 1024 * 1024;
const MAX_PROBE = 300 * 1024 * 1024;

/** The settings files read in full wherever they sit. */
const SETTINGS = /^(etc\/(ssh\/(sshd_config|ssh_config)(\.d\/[^/]+)?|ssh\/ssh_host_[a-z0-9_]+_key(\.pub)?|ssl\/openssl\.cnf|pki\/tls\/openssl\.cnf|crypto-policies\/config|os-release|nginx\/.+|apache2\/.+|httpd\/.+|haproxy\/.+|letsencrypt\/live\/.+)|usr\/lib\/ssl\/openssl\.cnf|usr\/lib\/os-release|root\/\.ssh\/[^/]+)$/;
const PACKAGE_DB = /^(var\/lib\/dpkg\/status|var\/lib\/dpkg\/status\.d\/[^/]+|lib\/apk\/db\/installed)$/;
const NODE_PKG = /(^|\/)node_modules\/(@[^/]+\/)?[^/]+\/package\.json$/;
const PY_META = /(^|\/)(site|dist)-packages\/[^/]+\.(dist-info\/METADATA|egg-info\/PKG-INFO)$/;

/** Whether the image scan wants a file's bytes. */
export function wanted(h: TarHeader): "keep" | "probe" | "skip" {
  const p = h.name;
  if (SETTINGS.test(p) || PACKAGE_DB.test(p) || CA_BUNDLES.includes(p)) return h.size <= MAX_TEXT ? "keep" : "skip";
  if (NODE_PKG.test(p) || PY_META.test(p)) return h.size <= 512 * 1024 ? "keep" : "skip";
  if (CA_STORE.test(p) || VENDOR_KEYS.test(p)) return "skip";
  // Programs: looked at once for a Go module list, then dropped.
  if ((h.mode & 0o111) !== 0 && h.size >= 512 * 1024 && h.size <= MAX_PROBE && !/\.(so(\.\d+)*|a|o|py|js|sh)$/.test(p) && !/^(usr\/lib|lib|lib64|usr\/libexec|usr\/share)\//.test(p)) return "probe";
  if (SYSTEM.test(p) || PACKAGE_DIRS.test(p)) return "skip";
  // Elsewhere in /etc, only the settings above and keys or certificates someone put there.
  if (p.startsWith("etc/")) return KEY_FILE.test(p) && h.size <= MAX_TEXT ? "keep" : "skip";
  if (CODE_EXT.test(p) && h.size <= MAX_TEXT) return "keep";
  return "skip";
}

// ---------- Go programs ----------

export interface GoBuild {
  goVersion: string; // go1.22.3
  path?: string; // the program's own package path
  deps: { name: string; version: string }[];
}

const GO_MAGIC = Buffer.from("\xff Go buildinf:", "latin1");

function uvarint(b: Buffer, at: number): [number, number] {
  let x = 0;
  let s = 0;
  for (let i = 0; i < 10 && at + i < b.length; i++) {
    const c = b[at + i];
    if (c < 0x80) return [x + c * 2 ** s, i + 1];
    x += (c & 0x7f) * 2 ** s;
    s += 7;
  }
  return [0, 0];
}

/** The Go version and modules built into a Go program (Go 1.18 and later store them inline). */
export function goBuildInfo(b: Buffer): GoBuild | null {
  const at = b.indexOf(GO_MAGIC);
  if (at < 0 || at + 32 > b.length) return null;
  const flags = b[at + 15];
  if ((flags & 2) === 0) return null; // older layout with pointers; not read
  let off = at + 32;
  const [vlen, n1] = uvarint(b, off);
  if (!n1 || vlen > 64) return null;
  off += n1;
  const goVersion = b.toString("utf8", off, off + vlen);
  off += vlen;
  const [mlen, n2] = uvarint(b, off);
  if (!n2 || mlen > 4 * 1024 * 1024) return null;
  off += n2;
  // The module text has 16 bytes of marker at each end.
  const mod = mlen > 32 ? b.toString("utf8", off + 16, off + mlen - 16) : "";
  if (!/^go\d/.test(goVersion)) return null;
  const out: GoBuild = { goVersion, deps: [] };
  let last: { name: string; version: string } | undefined;
  for (const line of mod.split("\n")) {
    const f = line.split("\t");
    if (f[0] === "path") out.path = f[1];
    else if (f[0] === "dep" && f[1] && f[2]) out.deps.push((last = { name: f[1], version: f[2] }));
    else if (f[0] === "=>" && last && f[2]) last.version = f[2]; // a replace directive sets the version used
  }
  return out;
}

// ---------- reading the image ----------

export interface ImageConfig {
  env: string[];
  workingDir?: string;
  user?: string;
  history: string[]; // the build steps, as written in the image
}

export interface LoadedImage {
  fs: ImageFS;
  format: "docker-archive" | "oci-layout" | "oci-archive" | "folder";
  layers: number;
  platform?: string;
  tags: string[];
  config?: ImageConfig;
  notes: string[]; // what couldn't be read, in plain words
}

interface Opener {
  open(ref: string): Readable | null; // a file inside the archive or folder
  peek(ref: string, n: number): Buffer | null; // its first bytes
  has(ref: string): boolean;
}

/** A layer as a tar stream, whether it is stored as gzip, zstd or plain tar. */
function layerStream(src: Opener, ref: string, notes: string[]): AsyncIterable<Buffer> | null {
  const head = src.peek(ref, 4);
  const raw = src.open(ref);
  if (!head || !raw) {
    notes.push(`A layer (${ref}) is missing from the image.`);
    return null;
  }
  if (head[0] === 0x1f && head[1] === 0x8b) return raw.pipe(createGunzip());
  if (head[0] === 0x28 && head[1] === 0xb5 && head[2] === 0x2f && head[3] === 0xfd) {
    const z = (zlib as unknown as { createZstdDecompress?: () => NodeJS.ReadWriteStream }).createZstdDecompress;
    if (!z) {
      notes.push("A layer is zstd-compressed and this Node.js can't read it (Node 22.15 or later can), so it was skipped.");
      raw.destroy();
      return null;
    }
    return raw.pipe(z()) as unknown as AsyncIterable<Buffer>;
  }
  return raw;
}

/** Apply one layer to the filesystem: deletions first, then its files. */
async function applyLayer(fs: ImageFS, stream: AsyncIterable<Buffer>): Promise<void> {
  const choices = new Map<string, "keep" | "probe" | "skip">();
  await readTar(
    stream,
    (h) => {
      const c = wanted(h);
      choices.set(h.name, c);
      return c === "skip" ? "skip" : "keep";
    },
    (h, data) => {
      const name = h.name.replace(/\/$/, "");
      const base = name.split("/").pop() ?? "";
      const dir = name.slice(0, name.length - base.length).replace(/\/$/, "");
      if (base === ".wh..wh..opq") {
        // An opaque folder: everything below it from earlier layers is gone.
        for (const m of [fs.files, fs.links, fs.goBinaries, fs.modes] as Map<string, unknown>[]) for (const k of [...m.keys()]) if (k.startsWith(dir + "/")) m.delete(k);
        return;
      }
      if (base.startsWith(".wh.")) {
        fs.remove((dir ? dir + "/" : "") + base.slice(4));
        return;
      }
      if (h.type === "5") return;
      fs.remove(name);
      if (h.type === "2") {
        fs.links.set(name, h.linkname);
        return;
      }
      if (h.type === "1") {
        const src = fs.files.get(norm(h.linkname));
        if (src) fs.files.set(name, src);
        return;
      }
      if (!data) return;
      fs.modes.set(name, h.mode);
      if (choices.get(h.name) === "probe") {
        if (data[0] === 0x7f && data[1] === 0x45) {
          const go = goBuildInfo(data);
          if (go) fs.goBinaries.set(name, go);
        }
        return;
      }
      fs.files.set(name, data);
    },
  );
}

function readJson(src: Opener, ref: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const s = src.open(ref);
    if (!s) return reject(new Error(`${ref} is missing`));
    const parts: Buffer[] = [];
    s.on("data", (c: Buffer) => parts.push(c));
    s.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(parts).toString("utf8")));
      } catch (e) {
        reject(e);
      }
    });
    s.on("error", reject);
  });
}

function blobRef(digest: string): string {
  const [alg, hex] = digest.split(":");
  return `blobs/${alg}/${hex}`;
}

function configOf(raw: unknown): { config: ImageConfig; platform?: string } {
  const c = (raw ?? {}) as { config?: { Env?: string[]; WorkingDir?: string; User?: string }; history?: { created_by?: string }[]; os?: string; architecture?: string; variant?: string };
  return {
    config: {
      env: c.config?.Env ?? [],
      workingDir: c.config?.WorkingDir || undefined,
      user: c.config?.User || undefined,
      history: (c.history ?? []).map((h) => h.created_by ?? "").filter(Boolean),
    },
    platform: c.os ? [c.os, c.architecture, c.variant].filter(Boolean).join("/") : undefined,
  };
}

/** Pick one image from an OCI index: linux/amd64 if it's there, otherwise the first. */
async function ociManifest(open: Opener, index: unknown, notes: string[], depth = 0): Promise<{ manifest: { config: { digest: string }; layers: { digest: string; mediaType?: string }[] }; tags: string[] }> {
  const ix = index as { manifests?: { digest: string; mediaType?: string; platform?: { os?: string; architecture?: string }; annotations?: Record<string, string> }[] };
  const list = (ix.manifests ?? []).filter((m) => m.platform?.architecture !== "unknown"); // build attestations
  if (!list.length) throw new Error("The image index lists no images.");
  const pick = list.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64") ?? list[0];
  if (list.length > 1 && depth === 0) notes.push(`The image holds ${list.length} platforms; this scan read ${pick.platform ? `${pick.platform.os}/${pick.platform.architecture}` : "the first one"}.`);
  const tags = list.map((m) => m.annotations?.["io.containerd.image.name"] ?? m.annotations?.["org.opencontainers.image.ref.name"]).filter((t): t is string => Boolean(t));
  const doc = (await readJson(open, blobRef(pick.digest))) as { manifests?: unknown[]; config?: { digest: string }; layers?: { digest: string; mediaType?: string }[] };
  if (doc.manifests && depth < 2) {
    const inner = await ociManifest(open, doc, notes, depth + 1);
    return { manifest: inner.manifest, tags: tags.length ? tags : inner.tags };
  }
  if (!doc.config || !doc.layers) throw new Error("The image manifest has no layers.");
  return { manifest: { config: doc.config, layers: doc.layers }, tags };
}

async function loadFromOpener(src: Opener, format: "docker-archive" | "oci-layout" | "oci-archive"): Promise<LoadedImage> {
  const has = (ref: string) => src.has(ref);
  const open = src;
  const fs = new ImageFS();
  const notes: string[] = [];
  let layers: string[];
  let cfg: { config: ImageConfig; platform?: string } | undefined;
  let tags: string[] = [];
  if (has("manifest.json") && format !== "oci-layout") {
    const m = (await readJson(open, "manifest.json")) as { Config?: string; RepoTags?: string[]; Layers?: string[] }[];
    if (!Array.isArray(m) || !m.length || !m[0].Layers) throw new Error("manifest.json doesn't list any layers.");
    if (m.length > 1) notes.push(`The archive holds ${m.length} images; this scan read the first.`);
    layers = m[0].Layers;
    tags = m[0].RepoTags ?? [];
    if (m[0].Config && has(m[0].Config)) cfg = configOf(await readJson(open, m[0].Config));
    format = "docker-archive";
  } else {
    const { manifest, tags: t } = await ociManifest(open, await readJson(open, "index.json"), notes);
    tags = t;
    layers = manifest.layers.map((l) => blobRef(l.digest));
    if (has(blobRef(manifest.config.digest))) cfg = configOf(await readJson(open, blobRef(manifest.config.digest)));
  }
  let read = 0;
  for (const ref of layers) {
    const s = layerStream(src, ref, notes);
    if (!s) continue;
    await applyLayer(fs, s);
    read++;
  }
  return { fs, format, layers: read, platform: cfg?.platform, tags, config: cfg?.config, notes };
}

/** Index a tar file's entries by name, so each one can be read on its own. */
async function indexTar(file: string): Promise<Map<string, { offset: number; size: number }>> {
  const index = new Map<string, { offset: number; size: number }>();
  const links = new Map<string, string>();
  await readTar(
    createReadStream(file) as unknown as AsyncIterable<Buffer>,
    () => "skip",
    (h, _d, offset) => {
      if (h.type === "0") index.set(h.name.replace(/\/$/, ""), { offset, size: h.size });
      else if (h.type === "2" || h.type === "1") links.set(h.name, h.linkname);
    },
  );
  // docker save writes some layers as links to an identical one.
  for (const [name, target] of links) {
    const t = index.get(norm(linkTarget(name, target)));
    if (t) index.set(name, t);
  }
  return index;
}

function linkTarget(name: string, target: string): string {
  if (target.startsWith("/")) return target;
  const dir = name.split("/").slice(0, -1).join("/");
  return dir ? `${dir}/${target}` : target;
}

function readBytes(file: string, at: number, n: number): Buffer {
  const fd = openSync(file, "r");
  try {
    const b = Buffer.alloc(n);
    const got = readSync(fd, b, 0, n, at);
    return b.subarray(0, got);
  } finally {
    closeSync(fd);
  }
}

function isGzipFile(file: string): boolean {
  const b = readBytes(file, 0, 2);
  return b[0] === 0x1f && b[1] === 0x8b;
}

/** Read an image from a docker save or OCI archive, an OCI layout folder, or an unpacked root filesystem. */
export async function loadImage(input: string): Promise<LoadedImage> {
  if (!existsSync(input)) throw new Error(`Can't scan ${input}: there is no such file or folder. Save an image first, for example: docker save myapp:latest -o myapp.tar`);
  const st = statSync(input);
  if (st.isDirectory()) {
    const at = (ref: string) => join(input, norm(ref));
    const has = (ref: string) => existsSync(at(ref));
    const src: Opener = {
      has,
      open: (ref) => (has(ref) ? createReadStream(at(ref)) : null),
      peek: (ref, n) => (has(ref) ? readBytes(at(ref), 0, n) : null),
    };
    if (has("index.json") && (has("oci-layout") || has("blobs"))) return loadFromOpener(src, "oci-layout");
    if (has("manifest.json")) return loadFromOpener(src, "docker-archive");
    return loadFolder(input);
  }
  let file = input;
  let tmp: string | null = null;
  try {
    if (isGzipFile(input)) {
      // A compressed archive can't be read out of order, so unpack it once.
      tmp = mkdtempSync(join(tmpdir(), "quantum-scan-image-"));
      file = join(tmp, "image.tar");
      const out = createWriteStream(file);
      await new Promise<void>((resolve, reject) => {
        createReadStream(input).pipe(createGunzip()).on("error", reject).pipe(out).on("finish", resolve).on("error", reject);
      });
    }
    const index = await indexTar(file);
    if (!index.has("manifest.json") && !index.has("index.json")) throw new Error(`${input} is a tar file but not a saved image (no manifest.json or index.json). Save one with: docker save myapp:latest -o myapp.tar`);
    const src: Opener = {
      has: (ref) => index.has(norm(ref)),
      open: (ref) => {
        const e = index.get(norm(ref));
        if (!e) return null;
        return e.size ? createReadStream(file, { start: e.offset, end: e.offset + e.size - 1 }) : createReadStream(file, { start: 0, end: -1 });
      },
      peek: (ref, n) => {
        const e = index.get(norm(ref));
        return e ? readBytes(file, e.offset, Math.min(n, e.size)) : null;
      },
    };
    return await loadFromOpener(src, index.has("manifest.json") ? "docker-archive" : "oci-archive");
  } finally {
    if (tmp) rmSync(tmp, { recursive: true, force: true });
  }
}

/** An unpacked root filesystem on disk: read the same files a layer would give. */
function loadFolder(root: string): LoadedImage {
  const fs = new ImageFS();
  const notes: string[] = [];
  const walk = (rel: string) => {
    let names: string[];
    try {
      names = readdirSync(join(root, rel));
    } catch {
      return;
    }
    for (const n of names) {
      const p = rel ? `${rel}/${n}` : n;
      let st;
      try {
        st = lstatSync(join(root, p));
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        try {
          fs.links.set(p, readlinkSync(join(root, p)));
        } catch {
          // unreadable link
        }
        continue;
      }
      if (st.isDirectory()) {
        if (/^(proc|sys|dev|run)$/.test(p)) continue;
        if (PACKAGE_DIRS.test(p + "/") && !/node_modules|site-packages|dist-packages/.test(n) && !/(node_modules|site-packages|dist-packages)\//.test(p)) continue;
        walk(p);
        continue;
      }
      if (!st.isFile()) continue;
      const h: TarHeader = { name: p, type: "0", size: st.size, mode: st.mode & 0o777, linkname: "" };
      const c = wanted(h);
      if (c === "skip") continue;
      let data: Buffer;
      try {
        data = readFileSync(join(root, p));
      } catch {
        continue;
      }
      if (c === "probe") {
        if (data[0] === 0x7f && data[1] === 0x45) {
          const go = goBuildInfo(data);
          if (go) fs.goBinaries.set(p, go);
        }
        continue;
      }
      fs.files.set(p, data);
      fs.modes.set(p, h.mode);
    }
  };
  walk("");
  if (!fs.files.has("etc/os-release") && !fs.links.has("etc/os-release") && !fs.files.has("usr/lib/os-release")) notes.push("No /etc/os-release here: if this isn't a container's root filesystem, scan it as a folder instead.");
  return { fs, format: "folder", layers: 0, tags: [], notes };
}

// ---------- system packages ----------

export interface OsPackage {
  name: string;
  version: string;
  file: string;
  line: number;
}

/** Packages from a Debian/Ubuntu status file (or a distroless status.d entry). */
export function dpkgPackages(text: string, file: string): OsPackage[] {
  const out: OsPackage[] = [];
  let cur: { name?: string; version?: string; installed: boolean; line: number } = { installed: true, line: 1 };
  const lines = text.split(/\r?\n/);
  const flush = () => {
    if (cur.name && cur.version && cur.installed) out.push({ name: cur.name, version: cur.version, file, line: cur.line });
  };
  lines.forEach((l, i) => {
    if (!l.trim()) {
      flush();
      cur = { installed: true, line: i + 2 };
      return;
    }
    const m = l.match(/^(Package|Version|Status):\s*(.+)$/);
    if (!m) return;
    if (m[1] === "Package") cur.name = m[2].trim();
    if (m[1] === "Version") cur.version = m[2].trim();
    if (m[1] === "Status") cur.installed = /\binstalled$/.test(m[2].trim());
  });
  flush();
  return out;
}

/** Packages from Alpine's installed database. */
export function apkPackages(text: string, file: string): OsPackage[] {
  const out: OsPackage[] = [];
  let cur: { name?: string; version?: string; line: number } = { line: 1 };
  text.split(/\r?\n/).forEach((l, i) => {
    if (!l.trim()) {
      if (cur.name && cur.version) out.push({ name: cur.name, version: cur.version, file, line: cur.line });
      cur = { line: i + 2 };
      return;
    }
    if (l.startsWith("P:")) cur.name = l.slice(2).trim();
    if (l.startsWith("V:")) cur.version = l.slice(2).trim();
  });
  if (cur.name && cur.version) out.push({ name: cur.name, version: cur.version, file, line: cur.line });
  return out;
}

/** The upstream version: no epoch (1:) and no packaging suffix (-1~deb12u2, -r5). */
export function upstreamVersion(v: string): string {
  return v.replace(/^\d+:/, "").replace(/-[^-]*$/, (s) => (/^-\d/.test(s) || /^-r\d/.test(s) || /[~+]/.test(s) || /ubuntu|deb/.test(s) ? "" : s));
}

function versionAtLeast(v: string, min: number[]): boolean {
  const parts = v.match(/\d+/g)?.map(Number) ?? [];
  for (let i = 0; i < min.length; i++) {
    const a = parts[i] ?? 0;
    if (a !== min[i]) return a > min[i];
  }
  return true;
}

interface Judged {
  product: string;
  provides: string;
  risk: LibraryRisk;
}

/**
 * What a system package means for post-quantum readiness. Only claims that hold for the upstream
 * release are made; a distribution can backport features, which is why its version is shown too.
 */
export function judgePackage(name: string, version: string): Judged | null {
  const n = name.toLowerCase();
  const v = upstreamVersion(version);
  if (/^(openssl|libssl\d*(\.\d+)*(t64)?|libcrypto\d*(\.\d+)*|openssl-libs|openssl3?)$/.test(n)) {
    if (versionAtLeast(v, [3, 5])) return { product: "OpenSSL", provides: "TLS, RSA, ECDSA, and ML-KEM, ML-DSA, SLH-DSA (3.5 and later)", risk: "mixed" };
    if (/^1\./.test(v)) return { product: "OpenSSL", provides: "TLS, RSA, ECDSA; no post-quantum methods, and 1.x is out of upstream support", risk: "quantum-vulnerable" };
    return { product: "OpenSSL", provides: "TLS, RSA, ECDSA; ML-KEM and ML-DSA arrive in 3.5", risk: "quantum-vulnerable" };
  }
  if (/^(openssh|openssh-server|openssh-client|openssh-client-default|openssh-server-pam)$/.test(n)) {
    if (versionAtLeast(v, [9, 9])) return { product: "OpenSSH", provides: "SSH; hybrid post-quantum key exchange by default, including mlkem768x25519 (9.9 and later)", risk: "mixed" };
    if (versionAtLeast(v, [9, 0])) return { product: "OpenSSH", provides: "SSH; hybrid post-quantum key exchange (sntrup761x25519) by default since 9.0", risk: "mixed" };
    return { product: "OpenSSH", provides: "SSH; no post-quantum key exchange by default before 9.0", risk: "quantum-vulnerable" };
  }
  const jdk = n.match(/^openjdk-?(\d+)(-jre|-jdk)?(-headless)?$/);
  if (jdk) {
    if (Number(jdk[1]) >= 24) return { product: `Java ${jdk[1]}`, provides: "Java security: ML-KEM and ML-DSA built in (JDK 24 and later)", risk: "mixed" };
    return { product: `Java ${jdk[1]}`, provides: "Java security: RSA, ECDSA, ECDH; no ML-KEM or ML-DSA built in before JDK 24", risk: "quantum-vulnerable" };
  }
  const go = n.match(/^golang-(\d+\.\d+)(-go)?$|^go$/);
  if (go) {
    const gv = go[1] ?? v;
    if (versionAtLeast(gv, [1, 24])) return { product: `Go ${gv}`, provides: "Go standard library: ML-KEM, and hybrid ML-KEM TLS by default (1.24 and later)", risk: "mixed" };
    return { product: `Go ${gv}`, provides: "Go standard library: no ML-KEM before 1.24", risk: "quantum-vulnerable" };
  }
  if (/^(libgnutls\d*(t64)?|gnutls)$/.test(n)) return { product: "GnuTLS", provides: "TLS; check its release notes for ML-KEM support", risk: "check" };
  if (/^(libnss3|nss)$/.test(n)) return { product: "NSS", provides: "TLS and certificates; check its release notes for ML-KEM support", risk: "check" };
  if (/^(libgcrypt\d*|libgcrypt)$/.test(n)) return { product: "Libgcrypt", provides: "RSA, ECC and symmetric encryption", risk: "check" };
  if (/^(libsodium\d*|libsodium)$/.test(n)) return { product: "libsodium", provides: "X25519, Ed25519, ChaCha20", risk: "quantum-vulnerable" };
  if (/^(libmbedtls\d*|libmbedcrypto\d*|mbedtls)$/.test(n)) return { product: "Mbed TLS", provides: "TLS, RSA, ECC", risk: "check" };
  if (/^(libwolfssl\d*|wolfssl)$/.test(n)) return { product: "wolfSSL", provides: "TLS; post-quantum options depend on how it was built", risk: "check" };
  if (/^(libgnupg|gnupg|gnupg2|gpg)$/.test(n)) return { product: "GnuPG", provides: "OpenPGP with RSA and ECC", risk: "quantum-vulnerable" };
  if (/^(liboqs\d*|liboqs)$/.test(n)) return { product: "liboqs", provides: "Post-quantum algorithms (Open Quantum Safe)", risk: "quantum-safe" };
  if (/^(oqs-provider|openssl-oqs-provider)$/.test(n)) return { product: "oqs-provider", provides: "Post-quantum algorithms for OpenSSL 3", risk: "quantum-safe" };
  return null;
}

/** The Go toolchain a program was built with, in the same terms. */
export function judgeGo(goVersion: string): Judged {
  const v = goVersion.replace(/^go/, "");
  if (versionAtLeast(v, [1, 24])) return { product: `Go ${v}`, provides: "Built with Go 1.24 or later: hybrid ML-KEM TLS key exchange by default", risk: "mixed" };
  if (versionAtLeast(v, [1, 23])) return { product: `Go ${v}`, provides: "Built with Go 1.23: a pre-standard Kyber hybrid in TLS by default; rebuild with 1.24 or later for ML-KEM", risk: "check" };
  return { product: `Go ${v}`, provides: "Built with Go before 1.23: no post-quantum TLS key exchange; rebuild with 1.24 or later", risk: "quantum-vulnerable" };
}

// ---------- putting it together ----------

export interface ImageSummary {
  image: string;
  format: LoadedImage["format"];
  tags: string[];
  platform?: string;
  os?: string;
  layers: number;
  filesRead: number;
  trustedAuthorities: number; // certificates in the system's trust list, counted
  system: { product: string; package: string; version: string; risk: LibraryRisk; provides: string }[];
  goPrograms: { path: string; goVersion: string; risk: LibraryRisk }[];
  notes: string[];
}

export interface ImageScanInput {
  files: { path: string; content: string }[];
  libraries: Library[];
  /** From the same checks map runs on a machine: SSH server settings, host keys, OpenSSL policy. */
  findings: Finding[];
  summary: ImageSummary;
}

/** The image's files as a machine to check, without running anything in it. */
export function imageHostIO(fs: ImageFS, opensshVersion?: string): HostIO {
  return {
    platform: "linux",
    home: "/root",
    read: (p) => fs.read(p),
    list: (d) => fs.list(d),
    // Only `ssh -V` is asked, for the OpenSSH version; the package list answers it.
    run: (cmd, args) => (cmd === "ssh" && args[0] === "-V" && opensshVersion ? `OpenSSH_${upstreamVersion(opensshVersion)}` : null),
  };
}

function osName(fs: ImageFS): { id?: string; pretty?: string } {
  const t = fs.read("etc/os-release") ?? fs.read("usr/lib/os-release");
  if (!t) return {};
  const get = (k: string) => t.match(new RegExp(`^${k}="?([^"\\n]*)"?`, "m"))?.[1];
  return { id: get("ID"), pretty: get("PRETTY_NAME") };
}

/**
 * The build history as a Dockerfile, so the Dockerfile checks see it, followed by the environment
 * the image starts with. Secrets passed as build arguments or ENV stay in the image for anyone who has it.
 */
export function configAsDockerfile(c: ImageConfig): string {
  const lines: string[] = [];
  for (const h of c.history) {
    let s = h.replace(/^\/bin\/sh -c #\(nop\)\s*/, "").replace(/\s+#\s*buildkit$/, "").trim();
    if (/^\/bin\/(ba)?sh -c /.test(s)) s = `RUN ${s.replace(/^\/bin\/(ba)?sh -c /, "")}`;
    else if (!/^[A-Z]+\s/.test(s)) s = `RUN ${s}`;
    lines.push(s);
  }
  // The environment, unless the history already set it the same way.
  for (const e of c.env) if (!lines.some((l) => l === `ENV ${e}` || l.startsWith(`ENV ${e} `))) lines.push(`ENV ${e}`);
  return lines.join("\n") + "\n";
}

/** Turn a loaded image into the files, libraries and facts the scan reports on. */
export function imageScanInput(img: LoadedImage, label: string): ImageScanInput {
  const fs = img.fs;
  const files: { path: string; content: string }[] = [];
  const libraries: Library[] = [];
  const system: ImageSummary["system"] = [];
  const os = osName(fs);
  const distro = (os.id ?? (fs.files.has("lib/apk/db/installed") ? "alpine" : "debian")).toLowerCase();

  // System packages.
  const pkgs: OsPackage[] = [];
  for (const [path, data] of fs.files) {
    if (/^var\/lib\/dpkg\/status(\.d\/.*)?$/.test(path)) pkgs.push(...dpkgPackages(data.toString("utf8"), path));
    else if (path === "lib/apk/db/installed") pkgs.push(...apkPackages(data.toString("utf8"), path));
  }
  const eco: Library["ecosystem"] = fs.files.has("lib/apk/db/installed") ? "apk" : "deb";
  const seenPkg = new Set<string>();
  for (const p of pkgs) {
    const j = judgePackage(p.name, p.version);
    if (!j || seenPkg.has(p.name)) continue;
    seenPkg.add(p.name);
    libraries.push({ name: p.name, version: p.version, ecosystem: eco, namespace: distro, file: p.file, line: p.line, provides: `${j.product}: ${j.provides}`, risk: j.risk });
    system.push({ product: j.product, package: p.name, version: p.version, risk: j.risk, provides: j.provides });
  }
  if (!pkgs.length && [...fs.files.keys()].some((k) => k.startsWith("var/lib/rpm/") || k.startsWith("usr/lib/sysimage/rpm/"))) img.notes.push("This image uses RPM packages, whose database isn't read yet; system packages aren't listed.");

  // Go programs.
  const goPrograms: ImageSummary["goPrograms"] = [];
  for (const [path, go] of fs.goBinaries) {
    const j = judgeGo(go.goVersion);
    goPrograms.push({ path, goVersion: go.goVersion, risk: j.risk });
    libraries.push({ name: "stdlib", version: go.goVersion.replace(/^go/, ""), ecosystem: "golang", file: path, line: 0, provides: `${j.product}: ${j.provides}`, risk: j.risk });
    for (const d of go.deps) {
      const k = knownLibrary("golang", d.name);
      if (k) libraries.push({ name: d.name, version: d.version, ecosystem: "golang", file: path, line: 0, provides: k.provides, risk: k.risk });
    }
  }

  // Node and Python packages that came with the image.
  for (const [path, data] of fs.files) {
    if (NODE_PKG.test(path)) {
      try {
        const j = JSON.parse(data.toString("utf8")) as { name?: string; version?: string };
        const k = j.name ? knownLibrary("npm", j.name) : undefined;
        if (k && j.name) libraries.push({ name: j.name, ...(j.version ? { version: j.version } : {}), ecosystem: "npm", file: path, line: 1, provides: k.provides, risk: k.risk });
      } catch {
        // not a package file after all
      }
    } else if (PY_META.test(path)) {
      const t = data.toString("utf8", 0, Math.min(data.length, 8192));
      const name = t.match(/^Name:\s*(.+)$/m)?.[1]?.trim();
      const version = t.match(/^Version:\s*(.+)$/m)?.[1]?.trim();
      const k = name ? knownLibrary("pypi", name) : undefined;
      if (k && name) libraries.push({ name, ...(version ? { version } : {}), ecosystem: "pypi", file: path, line: 1, provides: k.provides, risk: k.risk });
    }
  }

  // Trusted authorities: counted only.
  let trustedAuthorities = 0;
  for (const b of CA_BUNDLES) {
    const t = fs.read(b);
    if (t) {
      trustedAuthorities = (t.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length;
      break;
    }
  }

  // Everything else goes through the folder scan's checks.
  for (const [path, data] of fs.files) {
    if (PACKAGE_DB.test(path) || NODE_PKG.test(path) || PY_META.test(path) || CA_BUNDLES.includes(path) || path.endsWith("os-release")) continue;
    if (data.includes(0)) continue; // binary
    // SSH public keys are read by the host checks below, for their type and size.
    if (/^(etc\/ssh|root\/\.ssh)\/[^/]+\.pub$/.test(path) || path === "root/.ssh/authorized_keys") continue;
    files.push({ path, content: data.toString("utf8") });
  }
  if (img.config) files.push({ path: "image-config/Dockerfile", content: configAsDockerfile(img.config) });

  // SSH server settings and host keys, and the OpenSSL policy, as map checks them on a machine.
  const ssh = pkgs.find((p) => /^openssh(-server)?$/.test(p.name)) ?? pkgs.find((p) => /^openssh/.test(p.name));
  const host = runHost(new ActivityLog(), imageHostIO(fs, ssh?.version));
  const findings = host.findings.map((f) => {
    const file = norm(f.target);
    // Point at the setting where there is one, otherwise the file's first line.
    const lines = (fs.read(file) ?? "").split(/\r?\n/);
    const at = /^ssh-/.test(f.ruleId) ? lines.findIndex((l) => /^\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms)\s/i.test(l)) : -1;
    return { ...toFinding(f), file, line: at >= 0 ? at + 1 : fs.read(file) !== null ? 1 : 0 };
  });

  const summary: ImageSummary = {
    image: label,
    format: img.format,
    tags: img.tags,
    ...(img.platform ? { platform: img.platform } : {}),
    ...(os.pretty ? { os: os.pretty } : {}),
    layers: img.layers,
    filesRead: files.length,
    trustedAuthorities,
    system,
    goPrograms,
    notes: [...img.notes, "Java archives (.jar) and programs in other compiled languages aren't opened yet."],
  };
  return { files, libraries, findings, summary };
}

/** The image part of the text report. */
export function imageText(s: ImageSummary): string {
  const out: string[] = [];
  const name = s.tags[0] ?? s.image;
  out.push(`Image: ${name}${s.platform ? ` (${s.platform})` : ""}${s.os ? `, ${s.os}` : ""}`);
  out.push(`  ${s.layers ? `${s.layers} layer${s.layers === 1 ? "" : "s"}, ` : ""}${s.filesRead} files checked${s.trustedAuthorities ? `, ${s.trustedAuthorities} trusted authority certificates in the system list (not listed one by one)` : ""}`);
  const mark = (r: LibraryRisk) => (r === "quantum-vulnerable" ? "needs an update" : r === "mixed" ? "has post-quantum options" : r === "quantum-safe" ? "quantum-safe" : "check");
  if (s.system.length) {
    out.push("", "System encryption packages:");
    // One line per product and version: openssl and libssl3 are the same OpenSSL.
    const groups = new Map<string, ImageSummary["system"]>();
    for (const p of s.system) groups.set(`${p.product} ${p.version}`, [...(groups.get(`${p.product} ${p.version}`) ?? []), p]);
    for (const [, ps] of groups) out.push(`  ${ps[0].product} ${ps[0].version} (${ps.map((p) => p.package).join(", ")}): ${mark(ps[0].risk)}. ${ps[0].provides}`);
  }
  if (s.goPrograms.length) {
    out.push("", "Go programs:");
    for (const g of s.goPrograms.slice(0, 10)) out.push(`  /${g.path}: built with ${g.goVersion}, ${mark(g.risk)}`);
    if (s.goPrograms.length > 10) out.push(`  and ${s.goPrograms.length - 10} more`);
  }
  if (s.notes.length) {
    out.push("", "Not covered:");
    for (const n of s.notes) out.push(`  ${n}`);
  }
  return out.join("\n");
}

/** For tests: write a tar archive from a list of entries. */
export function makeTar(entries: { name: string; data?: Buffer | string; type?: string; mode?: number; linkname?: string }[]): Buffer {
  const parts: Buffer[] = [];
  for (const e of entries) {
    const data = e.data === undefined ? Buffer.alloc(0) : Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data);
    const h = Buffer.alloc(BLOCK);
    let name = e.name;
    if (Buffer.byteLength(name) > 99) {
      // PAX record for a long name.
      const rec = (k: string, v: string) => {
        const body = ` ${k}=${v}\n`;
        let len = body.length + 1;
        while (String(len).length + body.length !== len) len = String(len).length + body.length;
        return `${len}${body}`;
      };
      const pax = Buffer.from(rec("path", name));
      parts.push(...tarBlock("PaxHeader", pax, "x", 0o644, ""));
      name = name.slice(-99);
    }
    h.write(name, 0, 100, "utf8");
    h.write((e.mode ?? 0o644).toString(8).padStart(7, "0") + "\0", 100, 8, "latin1");
    h.write("0000000\0", 108, 8, "latin1");
    h.write("0000000\0", 116, 8, "latin1");
    h.write(data.length.toString(8).padStart(11, "0") + "\0", 124, 12, "latin1");
    h.write("00000000000\0", 136, 12, "latin1");
    h.write(e.type ?? "0", 156, 1, "latin1");
    h.write(e.linkname ?? "", 157, 100, "utf8");
    h.write("ustar\u000000", 257, 8, "latin1");
    h.fill(0x20, 148, 156);
    let sum = 0;
    for (const x of h) sum += x;
    h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "latin1");
    parts.push(h, data, Buffer.alloc((BLOCK - (data.length % BLOCK)) % BLOCK));
  }
  parts.push(Buffer.alloc(BLOCK * 2));
  return Buffer.concat(parts);
}

function tarBlock(name: string, data: Buffer, type: string, mode: number, linkname: string): Buffer[] {
  const t = makeTar([{ name, data, type, mode, linkname }]);
  return [t.subarray(0, t.length - BLOCK * 2)];
}
