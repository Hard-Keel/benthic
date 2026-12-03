// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Live checks for the evidence pack: every TLS version and cipher suite a server accepts, and every SSH
// algorithm it offers. Read-only handshakes, one at a time with a pause between them, on hosts the scope
// file names. Nothing is sent after the handshake.

import type { ConnectionOptions } from "node:tls";
import { GAP_MS, handshake, pickSuite, sshKexInit, type HandshakeFn, type SshFn } from "./map-web.ts";
import { protocolUse, type ProtocolUse } from "./protocols.ts";
import { SUITES } from "./suites.ts";

export interface LiveTarget {
  host: string;
  port: number;
  system: string;
}

export interface LiveCert {
  host: string;
  subject: string;
  issuer: string;
  notAfter: string;
  key: string;
}

export interface LiveResult {
  uses: ProtocolUse[];
  certs: LiveCert[];
  errors: { target: string; message: string }[];
  /** Handshakes made, for the activity line. */
  handshakes: number;
}

export type PickFn = (host: string, port: number, suites: number[], servername?: string) => Promise<number | null>;

export interface LiveDeps {
  hs?: HandshakeFn;
  pick?: PickFn;
  ssh?: SshFn;
  gap?: number;
}

const VERSIONS: [string, ConnectionOptions["minVersion"]][] = [
  ["1.0", "TLSv1"],
  ["1.1", "TLSv1.1"],
  ["1.2", "TLSv1.2"],
  ["1.3", "TLSv1.3"],
];
const TLS13 = SUITES.filter((s) => s.min === "1.3");
const TLS12 = SUITES.filter((s) => s.min !== "1.3");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Parses "host", "host:port", "ssh://host:22". Port 22 or an ssh:// prefix means an SSH check. */
export function liveTarget(raw: string, system: string): (LiveTarget & { ssh: boolean }) | { error: string } {
  const ssh = /^ssh:\/\//i.test(raw);
  const s = raw.replace(/^(https?|ssh):\/\//i, "").replace(/\/.*$/, "");
  const m = s.match(/^\[?([A-Za-z0-9.:-]+?)\]?(?::(\d{1,5}))?$/);
  if (!m) return { error: `"${raw}" is not a host name or host:port` };
  const port = m[2] ? Number(m[2]) : ssh ? 22 : 443;
  if (port < 1 || port > 65535) return { error: `"${raw}" has a port out of range` };
  return { host: m[1], port, system, ssh: ssh || port === 22 };
}

/**
 * One TLS server: which versions complete a handshake, which TLS 1.2 suites it accepts (by offering
 * every known suite and taking away the one it picks, until it picks none), which TLS 1.3 suites, and
 * its certificate.
 */
export async function liveTls(t: LiveTarget, deps: LiveDeps = {}): Promise<LiveResult> {
  const hs = deps.hs ?? handshake;
  const pick = deps.pick ?? pickSuite;
  const gap = deps.gap ?? GAP_MS;
  const where = `${t.host}:${t.port}`;
  const res: LiveResult = { uses: [], certs: [], errors: [], handshakes: 0 };
  const at = (setting: string) => ({ file: where, line: 0, setting });
  const live = (u: ProtocolUse | null) => u && res.uses.push({ ...u, seen: "live", host: where });
  const versions: string[] = [];
  for (const [v, name] of VERSIONS) {
    // Old versions need the client's own floor lowered to be offered at all.
    const h = await hs(t.host, t.port, { minVersion: name, maxVersion: name, ...(v < "1.2" ? { ciphers: "DEFAULT:@SECLEVEL=0" } : {}) });
    res.handshakes++;
    if (h.ok) {
      versions.push(v);
      live(protocolUse("tls-version", v, at(`accepted a TLS ${v} handshake`)));
      if (h.cert && !res.certs.some((c) => c.host === where)) {
        res.certs.push({ host: where, subject: h.cert.subject.replace(/\n/g, ", "), issuer: h.cert.issuer.replace(/\n/g, ", "), notAfter: new Date(h.cert.validTo).toISOString().slice(0, 10), key: keyOf(h.cert) });
      }
    } else if (h.error && h.error !== "tls") {
      res.errors.push({ target: where, message: h.message ?? h.error });
      return res; // unreachable: no point trying the rest
    }
    await sleep(gap);
  }
  if (versions.some((v) => v !== "1.3")) {
    let offer = TLS12.map((s) => s.code);
    for (let i = 0; i < TLS12.length && offer.length; i++) {
      const got = await pick(t.host, t.port, offer, t.host);
      res.handshakes++;
      if (got === null) break;
      const s = TLS12.find((x) => x.code === got);
      if (s) live(protocolUse("tls-suite", s.openssl, at("accepted in a TLS 1.2 handshake")));
      offer = offer.filter((c) => c !== got);
      await sleep(gap);
    }
  }
  if (versions.includes("1.3")) {
    for (const s of TLS13) {
      const h = await hs(t.host, t.port, { minVersion: "TLSv1.3", maxVersion: "TLSv1.3", ciphers: s.iana });
      res.handshakes++;
      if (h.ok) live(protocolUse("tls-suite", s.iana, at("accepted in a TLS 1.3 handshake")));
      await sleep(gap);
    }
  }
  return res;
}

function keyOf(cert: { publicKey?: { asymmetricKeyType?: string; asymmetricKeyDetails?: { modulusLength?: number; namedCurve?: string } } }): string {
  const k = cert.publicKey;
  if (!k?.asymmetricKeyType) return "unknown";
  const d = k.asymmetricKeyDetails ?? {};
  return k.asymmetricKeyType === "rsa" ? `RSA-${d.modulusLength ?? "?"}` : k.asymmetricKeyType === "ec" ? `ECDSA ${d.namedCurve ?? ""}`.trim() : k.asymmetricKeyType.toUpperCase();
}

/** One SSH server: every key exchange, cipher, MAC and host key algorithm it offers. */
export async function liveSsh(t: LiveTarget, deps: LiveDeps = {}): Promise<LiveResult> {
  const ssh = deps.ssh ?? sshKexInit;
  const where = `${t.host}:${t.port}`;
  const res: LiveResult = { uses: [], certs: [], errors: [], handshakes: 1 };
  const k = await ssh(t.host, t.port);
  if ("error" in k) {
    res.errors.push({ target: where, message: k.message });
    return res;
  }
  const at = { file: where, line: 0, setting: "offered in the SSH key exchange" };
  const lists = [["kex", k.kex], ["cipher", k.ciphers], ["mac", k.macs], ["hostkey", k.hostKeys]] as const;
  for (const [list, names] of lists) for (const n of names) res.uses.push({ ...protocolUse(list, n, at), seen: "live", host: where });
  return res;
}
