// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Printers, storage boxes and file servers as a way to an office's documents: how they share files, what they say
// about their own firmware, and whether their pages open to anyone.
//
// Every question here is one these devices answer for any stranger before a sign-in: the first message of Windows
// file sharing, the list of NFS exports, the list of rsync folders, a printer's own description, the front page.
// It never signs in, not even as a guest, never opens a shared folder and never reads a job or a file. Whether a
// Windows share lets in guests can only be learned by signing in as one, so the report says that it wasn't checked.

import { betaCheckOf, betaFinding } from "./beta.ts";
import { connect } from "node:net";
import type { Clues, MapFinding } from "./map-types.ts";
import type { DeviceClass } from "./map-network.ts";

/** Sends one message and waits for an answer that "whole" accepts. Null when none comes. */
export type Talk = (host: string, port: number, send: Buffer, whole: (b: Buffer) => boolean) => Promise<Buffer | null>;

export const realTalk: Talk = (host, port, send, whole) =>
  new Promise((resolve) => {
    const s = connect({ host, port });
    let got = Buffer.alloc(0);
    const done = (b: Buffer | null) => {
      s.removeAllListeners();
      s.on("error", () => {});
      s.destroy();
      resolve(b);
    };
    s.setTimeout(3000, () => done(got.length ? got : null));
    s.once("connect", () => s.write(send));
    s.on("data", (d: Buffer) => {
      got = Buffer.concat([got, d]);
      if (whole(got) || got.length > 262_144) done(got);
    });
    s.once("end", () => done(got.length ? got : null));
    s.once("error", () => done(null));
  });

// ---------- Windows file sharing ----------

const framed = (b: Buffer) => { const h = Buffer.alloc(4); h.writeUInt32BE(b.length); return Buffer.concat([h, b]); };
const wholeFrame = (b: Buffer) => b.length >= 4 && b.length >= 4 + b.readUIntBE(1, 3);

/** The first message of SMB 2 and 3, offering every version. */
export function smb2Hello(): Buffer {
  const h = Buffer.alloc(64);
  h.writeUInt32BE(0xfe534d42, 0);
  h.writeUInt16LE(64, 4);
  h.writeUInt16LE(1, 14); // one credit
  const dialects = [0x0202, 0x0210, 0x0300, 0x0302];
  const b = Buffer.alloc(36 + dialects.length * 2);
  b.writeUInt16LE(36, 0);
  b.writeUInt16LE(dialects.length, 2);
  b.writeUInt16LE(1, 4); // signing is possible
  dialects.forEach((d, i) => b.writeUInt16LE(d, 36 + i * 2));
  return framed(Buffer.concat([h, b]));
}

/** The first message of SMB 1, offering only its last version. A server without SMB 1 hangs up. */
export function smb1Hello(): Buffer {
  const h = Buffer.alloc(32);
  h.writeUInt32BE(0xff534d42, 0);
  h[4] = 0x72;
  h[9] = 0x18;
  h.writeUInt16LE(0xc853, 10);
  const d = Buffer.from("\u0002NT LM 0.12\0", "latin1");
  const n = Buffer.alloc(3);
  n.writeUInt16LE(d.length, 1);
  return framed(Buffer.concat([h, n, d]));
}

export interface SmbAnswer { smb1: boolean; /** The newest version both sides know, e.g. "3.0". */ version: string | null; mustSign: boolean | null }

export function readSmb2(b: Buffer | null): { version: string; mustSign: boolean } | null {
  if (!b || b.length < 4 + 64 + 8 || b.readUInt32BE(4) !== 0xfe534d42 || b.readUInt32LE(4 + 8) !== 0) return null;
  const at = 4 + 64;
  const d = b.readUInt16LE(at + 4);
  return { version: ({ 0x0202: "2.0", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1" } as Record<number, string>)[d] ?? "2", mustSign: (b.readUInt16LE(at + 2) & 2) !== 0 };
}

/** SMB 1 is accepted when the server picks the version offered. 0xffff means it knows none of them. */
export const readSmb1 = (b: Buffer | null): boolean => Boolean(b && b.length >= 4 + 35 && b.readUInt32BE(4) === 0xff534d42 && b[4 + 32] > 0 && b.readUInt16LE(4 + 33) !== 0xffff);

export async function askSmb(talk: Talk, host: string, port = 445): Promise<SmbAnswer | null> {
  const two = readSmb2(await talk(host, port, smb2Hello(), wholeFrame));
  const one = readSmb1(await talk(host, port, smb1Hello(), wholeFrame));
  return two || one ? { smb1: one, version: two?.version ?? null, mustSign: two?.mustSign ?? null } : null;
}

// ---------- NFS exports ----------

let call = 0x484b0000;
/** One question in the old Sun RPC form, with no identity given. */
function rpc(program: number, version: number, proc: number, args: number[] = []): Buffer {
  const b = Buffer.alloc(40 + args.length * 4);
  [++call, 0, 2, program, version, proc, 0, 0, 0, 0, ...args].forEach((n, i) => b.writeUInt32BE(n >>> 0, i * 4));
  const h = Buffer.alloc(4);
  h.writeUInt32BE((0x80000000 | b.length) >>> 0);
  return Buffer.concat([h, b]);
}
/** The answer's own part, or null when the question was refused. Parts of a long answer are joined. */
export function rpcBody(raw: Buffer | null): Buffer | null {
  if (!raw) return null;
  const parts: Buffer[] = [];
  for (let at = 0; at + 4 <= raw.length; ) {
    const n = raw.readUInt32BE(at) & 0x7fffffff;
    parts.push(raw.subarray(at + 4, at + 4 + n));
    at += 4 + n;
  }
  const b = Buffer.concat(parts);
  if (b.length < 24 || b.readUInt32BE(4) !== 1 || b.readUInt32BE(8) !== 0) return null;
  const verifier = b.readUInt32BE(16);
  const at = 20 + verifier;
  return b.length >= at + 4 && b.readUInt32BE(at) === 0 ? b.subarray(at + 4) : null;
}
const wholeRpc = (b: Buffer) => {
  for (let at = 0; at + 4 <= b.length; ) {
    const h = b.readUInt32BE(at);
    at += 4 + (h & 0x7fffffff);
    if (h & 0x80000000) return b.length >= at;
  }
  return false;
};

export interface NfsExport { path: string; /** Empty means everyone. */ to: string[] }
/** MOUNT's list of exports: pairs of a folder and who may mount it. */
export function readExports(b: Buffer): NfsExport[] {
  let at = 0;
  const int = () => { const n = b.readUInt32BE(at); at += 4; return n; };
  const str = () => { const n = int(); const s = b.toString("utf8", at, at + n); at += n + ((4 - (n % 4)) % 4); return s; };
  const out: NfsExport[] = [];
  try {
    while (int() === 1 && out.length < 256) {
      const path = str();
      const to: string[] = [];
      while (int() === 1 && to.length < 512) to.push(str());
      out.push({ path, to });
    }
  } catch {
    // Cut short: what was read still counts.
  }
  return out;
}

export async function askNfs(talk: Talk, host: string, mapper = 111): Promise<NfsExport[] | null> {
  for (const version of [3, 1]) {
    const p = rpcBody(await talk(host, mapper, rpc(100000, 2, 3, [100005, version, 6, 0]), wholeRpc));
    const port = p && p.length >= 4 ? p.readUInt32BE(0) : 0;
    if (!port || port > 65535) continue;
    const e = rpcBody(await talk(host, port, rpc(100005, version, 5), wholeRpc));
    if (e) return readExports(e);
  }
  return null;
}
const EVERYONE = (to: string[]) => !to.length || to.some((t) => /^(?:\*|0\.0\.0\.0(?:\/0(?:\.0\.0\.0)?)?|::\/0|\(everyone\)|everyone)$/i.test(t));

// ---------- rsync ----------

/** The folders an rsync server lists for anyone. Opening one may still need a password. */
export async function askRsync(talk: Talk, host: string, port = 873): Promise<string[] | null> {
  const b = await talk(host, port, Buffer.from("@RSYNCD: 31.0\n#list\n"), (x) => /@RSYNCD: EXIT/.test(x.toString("latin1")));
  const t = b?.toString("utf8") ?? "";
  if (!/^@RSYNCD: \d/.test(t)) return null;
  return t.split(/\r?\n/).filter((l) => l && !l.startsWith("@") && /^\S[^\t]*\t/.test(l)).map((l) => l.split("\t")[0].trim()).slice(0, 100);
}

// ---------- printers ----------

/** Asks a printer to describe itself (IPP Get-Printer-Attributes), for these facts only. */
export function ippQuestion(host: string, port: number, path: string): Buffer {
  const attr = (tag: number, name: string, value: string) => {
    const n = Buffer.from(name);
    const v = Buffer.from(value);
    const b = Buffer.alloc(5 + n.length + v.length);
    b[0] = tag;
    b.writeUInt16BE(n.length, 1);
    n.copy(b, 3);
    b.writeUInt16BE(v.length, 3 + n.length);
    v.copy(b, 5 + n.length);
    return b;
  };
  const wanted = ["printer-make-and-model", "printer-firmware-string-version", "printer-firmware-name", "uri-authentication-supported"];
  const body = Buffer.concat([Buffer.from([1, 1, 0, 0x0b, 0, 0, 0, 1, 1]), attr(0x47, "attributes-charset", "utf-8"), attr(0x48, "attributes-natural-language", "en"), attr(0x45, "printer-uri", `ipp://${host}:${port}${path}`), ...wanted.map((w, i) => attr(0x44, i ? "" : "requested-attributes", w)), Buffer.from([3])]);
  return Buffer.concat([Buffer.from(`POST ${path} HTTP/1.1\r\nHost: ${host}:${port}\r\nContent-Type: application/ipp\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`), body]);
}

export interface PrinterFacts { model?: string; firmware?: string; signIn?: string[] }
export function readIpp(raw: Buffer | null): PrinterFacts | null {
  if (!raw) return null;
  // The answer comes after the last set of web headers: some printers say "100 Continue" first.
  let at = 0;
  let chunked = false;
  while (/^HTTP\/1\.[01] /.test(raw.toString("latin1", at, at + 9))) {
    const end = raw.indexOf("\r\n\r\n", at);
    if (end < 0) return null;
    const head = raw.toString("latin1", at, end);
    if (!/^HTTP\/1\.[01] (?:100|200)/.test(head)) return null;
    chunked = /transfer-encoding:\s*chunked/i.test(head);
    at = end + 4;
  }
  let b = raw.subarray(at);
  if (chunked) {
    const parts: Buffer[] = [];
    for (let p = 0; p < b.length; ) {
      const e = b.indexOf("\r\n", p);
      const n = e < 0 ? NaN : Number.parseInt(b.toString("latin1", p, e), 16);
      if (!(n > 0)) break;
      parts.push(b.subarray(e + 2, e + 2 + n));
      p = e + 4 + n;
    }
    b = Buffer.concat(parts);
  }
  if (b.length < 9 || b[0] > 2 || b.readUInt16BE(2) > 0xff) return null;
  const got: Record<string, string[]> = {};
  let name = "";
  try {
    for (let p = 8; p < b.length; ) {
      const tag = b[p++];
      if (tag < 0x10) {
        if (tag === 3) break;
        continue;
      }
      const n = b.readUInt16BE(p);
      if (n) name = b.toString("utf8", p + 2, p + 2 + n);
      p += 2 + n;
      const v = b.readUInt16BE(p);
      (got[name] ??= []).push(b.toString("utf8", p + 2, p + 2 + v));
      p += 2 + v;
    }
  } catch {
    // Cut short: what was read still counts.
  }
  const clean = (s?: string) => s?.replace(/[^\x20-\x7e]/g, "").trim().slice(0, 80) || undefined;
  const model = clean(got["printer-make-and-model"]?.[0]);
  const firmware = clean(got["printer-firmware-string-version"]?.[0]);
  return model || firmware ? { ...(model ? { model } : {}), ...(firmware ? { firmware } : {}), ...(got["uri-authentication-supported"] ? { signIn: got["uri-authentication-supported"] } : {}) } : null;
}

export async function askPrinter(talk: Talk, host: string, port = 631): Promise<PrinterFacts | null> {
  for (const path of ["/ipp/print", "/"]) {
    const f = readIpp(await talk(host, port, ippQuestion(host, port, path), () => false));
    if (f) return f;
  }
  return null;
}

// ---------- what pages say ----------

/** QNAP boxes tell anyone their model and firmware, for their own phone apps. */
export const QNAP_PAGE = "/cgi-bin/authLogin.cgi";
export function readQnap(xml: string): { model: string; firmware: string; built: string } | null {
  const v = (t: string) => new RegExp(`<${t}>\\s*(?:<!\\[CDATA\\[)?([^<\\]]{1,40})`).exec(xml)?.[1].trim();
  const model = v("displayModelName") ?? v("modelName");
  const built = v("build");
  const firmware = v("version");
  return model && firmware && /^20\d{6}$/.test(built ?? "") ? { model, firmware, built: `${built!.slice(0, 4)}-${built!.slice(4, 6)}-${built!.slice(6)}` } : null;
}

const DOCUMENT_PAGE = /address ?book|scan[- ]to[- ](?:network )?(?:folder|e-?mail|smb|ftp|file)|stored jobs?|job (?:storage|log|history|list)|document (?:box|server|folder)|(?:hard ?)?disk (?:jobs?|files?)|fax (?:log|archive|forwarding)/i;
const DOES_SOMETHING = /delete|clear|erase|reset|remove|print(?:ing)?[-_/]?(?:test|page)|restart|reboot|logout|signout|[?&](?:action|cmd|do)=/i;
const ASKS_TO_SIGN_IN = /<input[^>]+type\s*=\s*["']?password|(?:sign|log)[ -]?in\b|administrator password|enter (?:the )?password/i;

/** Links on a device's own front page to where documents and address books are kept. Never one that does something. */
export function documentLinks(html: string, max = 3): { href: string; words: string }[] {
  const out: { href: string; words: string }[] = [];
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"'#\s]{1,300})["'][^>]*>([\s\S]{0,200}?)<\/a>/gi)) {
    const words = m[2].replace(/<[^>]+>/g, " ").replace(/&\w+;/g, " ").replace(/\s+/g, " ").trim();
    if (!DOCUMENT_PAGE.test(words) || DOES_SOMETHING.test(m[1]) || DOES_SOMETHING.test(words) || /^(?:[a-z]+:)?\/\/|^(?:javascript|mailto|data):/i.test(m[1])) continue;
    if (!out.some((o) => o.href === m[1])) out.push({ href: m[1], words: words.slice(0, 60) });
    if (out.length >= max) break;
  }
  return out;
}
export const opensToAnyone = (status: number, body: string): boolean => status === 200 && body.length > 200 && !ASKS_TO_SIGN_IN.test(body) && !/http-equiv\s*=\s*["']?refresh/i.test(body);

/** Storage boxes whose makers stopped fixing them, with flaws on CISA's list of ones in use. */
const ABANDONED: [RegExp, string, string][] = [
  [/\bDNS-3(?:20L?|25|27L|40L)\b|ShareCenter/i, "D-Link's DNS storage boxes", "CVE-2024-3272 and CVE-2024-3273"],
];
/** Makers whose boxes don't say which firmware they run, with the version to look for by hand. */
const LOOK_BY_HAND: [RegExp, string][] = [
  [/synology|diskstation/i, "Synology shows its version only after sign-in. Attackers use CVE-2024-10441, so check under Control Panel > Update & Restore that it runs DSM 7.2.2-72806-1, 7.2.1-69057-6, 7.2-64570-4, 7.1.1-42962-7 or later"],
  [/\bNAS(?:326|540|542)\b/, "Zyxel's NAS326, NAS540 and NAS542 don't say which firmware they run. Attackers use CVE-2023-27992, fixed in 5.21 releases of June 2023, and Zyxel has since stopped supporting these boxes"],
];

// ---------- findings ----------

export interface DocumentLook {
  ip: string;
  kind: DeviceClass | null;
  label: string; // what the front pages say, for the report
  text: string; // titles, servers and certificates, for recognizing a model
  smb?: SmbAnswer | null;
  nfs?: NfsExport[] | null;
  rsync?: string[] | null;
  printer?: PrinterFacts | null;
  qnap?: ReturnType<typeof readQnap>;
  /** Pages with documents or address books that opened with no sign-in. */
  pages?: string[];
  /** Ports the router passes to this device from the internet. */
  fromInternet?: number[];
  forwards?: { outside: number; inside: number }[];
  /** The port its front page answered on. */
  frontPort?: number;
}

/** What opens without a sign-in on this box, for the attack paths. Only what was seen to open. */
export function boxClue(d: DocumentLook): NonNullable<Clues["boxes"]>[number] {
  const open: NonNullable<Clues["boxes"]>[number]["open"] = [];
  const wide = (d.nfs ?? []).filter((e) => EVERYONE(e.to)).map((e) => e.path);
  if (wide.length) open.push({ port: 2049, what: `any computer may open ${some(wide)} (NFS)`, paths: wide });
  if (d.pages?.length) open.push({ port: d.frontPort ?? 80, what: `${some(d.pages)} ${d.pages.length === 1 ? "opens" : "open"} without a sign-in` });
  const dead = ABANDONED.find(([re]) => re.test(d.text));
  if (dead) open.push({ port: d.frontPort ?? 80, what: `a known flaw gives every file on it to whoever reaches it (${dead[2]})` });
  return { ip: d.ip, label: d.label, kind: d.kind, open, fromInternet: d.forwards ?? [] };
}

const base = { area: "network" as const, primitive: "setting" as const, risk: "exposed" as const, internetFacing: false };
export const DOCUMENTS = "Documents open to the network";
export const OLD_FIRMWARE = "Old device firmware";
const YEAR = 365 * 86_400_000;
/** Firmware older than this is worth an update check, whatever its number. */
export const FIRMWARE_DAYS = 547;
const some = (l: string[], n = 4) => (l.length <= n ? l.join(", ") : `${l.slice(0, n).join(", ")} and ${l.length - n} more`);

/** The day a firmware was made, where its name says so: HP's 20230915, or a QNAP build. */
export function firmwareDay(s: string | undefined, now: number): string | null {
  const m = /(?<!\d)(20[12]\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?!\d)/.exec(s ?? "");
  const d = m ? `${m[1]}-${m[2]}-${m[3]}` : null;
  return d && Date.parse(d) <= now ? d : null;
}

export function documentFindings(d: DocumentLook, now = Date.now()): { findings: MapFinding[]; skipped: { target: string; reason: string }[]; says: string[] } {
  const findings: MapFinding[] = [];
  const skipped: { target: string; reason: string }[] = [];
  const says: string[] = [];
  const at = (port?: number) => `${d.ip}${port ? `:${port}` : ""}${d.label ? ` (${d.label})` : ""}`;
  const thing = d.kind === "printer" ? "printer" : d.kind === "storage" ? "storage box" : "device";
  if (d.smb) {
    says.push(`Windows file sharing ${d.smb.version ?? "1.0 only"}`);
    if (d.smb.smb1) findings.push({ ...base, algorithm: DOCUMENTS, ruleId: "net-smb1", severity: "high", target: at(445), title: "File sharing still accepts its 1990s version (SMB 1)", fix: "Turn SMB 1 off in its file sharing settings and allow SMB 2 and newer. Ransomware has spread through SMB 1 since 2017, and it sends files unencrypted. Old scanners that save to a folder may need an update first." });
    if (d.smb.mustSign === false && d.kind === "storage") findings.push({ ...base, algorithm: DOCUMENTS, ruleId: "net-smb-unsigned", severity: "low", target: at(445), title: "The storage box accepts file sharing connections that aren't signed", fix: "Without signing, someone on the same network can pass a colleague's sign-in on to this box and open their files. Turn on required SMB signing in its file sharing settings." });
    skipped.push({ target: at(445), reason: "not checked: whether its shared folders let in guests. Benthic doesn't sign in to shared folders, and only a guest sign-in would tell. Look at the guest account and each folder's permissions in its settings" });
  }
  if (d.nfs) {
    says.push(`NFS, ${d.nfs.length} folder${d.nfs.length === 1 ? "" : "s"}`);
    const wide = d.nfs.filter((e) => EVERYONE(e.to));
    if (wide.length) findings.push({ ...base, algorithm: DOCUMENTS, ruleId: "net-nfs-everyone", severity: "high", target: `${at(2049)}: ${some(wide.map((e) => e.path))}`, title: "Shared folders (NFS) that any computer on the network may open", fix: "NFS trusts whatever the other computer says about who is asking, so its list of allowed computers is the lock. Name the computers that need each folder in the export settings, and drop the rest." });
  }
  if (d.rsync?.length) findings.push({ ...base, algorithm: DOCUMENTS, ruleId: "net-rsync-list", severity: "medium", target: `${at(873)}: ${some(d.rsync)}`, title: "An rsync server lists its folders for anyone", fix: "These are often backups. Give each folder a password (auth users) and a list of computers that may connect (hosts allow) in rsyncd.conf, or send the copies over SSH instead and turn this port off. Whether a folder opens without a password wasn't tried." });
  if (d.pages?.length) findings.push({ ...base, algorithm: DOCUMENTS, ruleId: "net-documents-page", severity: "high", target: `${at()}: ${some(d.pages)}`, title: `A ${thing}'s pages for documents or address books open without a sign-in`, fix: `Set an administrator password on the ${thing}, and limit its admin pages to the computers of the people who manage it. Address books and scan-to-folder settings hold names and often a working password for your file server, and job lists show what was printed.` });
  if (d.printer) {
    says.push([d.printer.model, d.printer.firmware && `firmware ${d.printer.firmware}`].filter(Boolean).join(", "));
    if (!d.printer.firmware) skipped.push({ target: at(631), reason: "the printer doesn't say which firmware it runs. Look on its settings page and compare with the maker's support page" });
  }
  if (d.qnap) says.push(`QNAP ${d.qnap.model}, QTS ${d.qnap.firmware} of ${d.qnap.built}`);
  const day = d.qnap?.built ?? firmwareDay(d.printer?.firmware, now);
  if (day && now - Date.parse(day) > FIRMWARE_DAYS * 86_400_000) {
    const years = (now - Date.parse(day)) / YEAR;
    findings.push({ ...base, algorithm: OLD_FIRMWARE, ruleId: "net-old-firmware", severity: d.qnap ? "high" : "medium", target: at(), title: `The ${thing}'s firmware is ${years >= 2 ? `${Math.floor(years)} years` : "more than a year and a half"} old`, fix: `It was made on ${day}. Install the newest one from the maker, and turn on automatic updates where it has them. If the maker no longer offers any, replace it: nobody fixes its holes any more.${d.qnap ? " Attackers and ransomware crews have gone after QNAP boxes for years." : ""}` });
  } else if (d.printer?.firmware && !day) skipped.push({ target: at(631), reason: `firmware ${d.printer.firmware} doesn't say how old it is. Compare it with the maker's support page` });
  for (const [re, name, cves] of ABANDONED) if (re.test(d.text)) findings.push({ ...base, attacked: true, algorithm: OLD_FIRMWARE, ruleId: "net-abandoned-storage", severity: "critical", target: at(), title: `${name} are under attack and will never be fixed`, fix: `Take it off the network and replace it. ${cves} let anyone who reaches it run commands and read every file, and the maker ended support.` });
  for (const [re, reason] of LOOK_BY_HAND) if (re.test(d.text)) skipped.push({ target: at(), reason });
  if (d.kind === "storage" && !d.qnap && !LOOK_BY_HAND.some(([re]) => re.test(d.text))) skipped.push({ target: at(), reason: "the storage box doesn't say which firmware it runs. Compare it with the maker's support page by hand" });
  if (d.fromInternet?.length && (d.kind === "printer" || d.kind === "storage")) findings.push({ ...base, internetFacing: true, algorithm: DOCUMENTS, ruleId: "net-documents-internet", severity: "critical", target: at(), title: `The router lets the internet reach this ${thing}`, fix: `Remove the forward${d.fromInternet.length === 1 ? "" : "s"} for internet port${d.fromInternet.length === 1 ? "" : "s"} ${d.fromInternet.join(", ")} on the router, and turn UPnP off so it doesn't come back. To reach documents from outside, use a VPN. ${d.kind === "storage" ? "Boxes open to the internet are what ransomware crews look for first." : "Strangers can print on it, and on many models read what is stored in it."}` });
  return { findings: findings.map((f) => betaFinding(betaCheckOf(d.kind), f)), skipped, says: says.filter(Boolean) };
}
