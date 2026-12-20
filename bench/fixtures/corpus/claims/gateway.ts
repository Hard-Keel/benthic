import crypto from "node:crypto";
import https from "node:https";
import tls from "node:tls";
import CryptoJS from "crypto-js";
import md5 from "md5";

export const legacyServer = tls.createServer({ minVersion: "TLSv1", key, cert }); // expect: TLS-VERSION
export const oldClient = https.request({ host, secureProtocol: "TLSv1_method" }); // expect: TLS-VERSION
export const capped = tls.connect({ host, port: 443, maxVersion: "TLSv1.1" }); // expect: TLS-VERSION
export const weakSuites = tls.createServer({ ciphers: "RC4-SHA:DES-CBC3-SHA", key, cert }); // expect: TLS-CIPHER
export const modernServer = tls.createServer({ minVersion: "TLSv1.2", maxVersion: "TLSv1.3", key, cert });
export const modernSuites = tls.createServer({ ciphers: "ECDHE+AESGCM:!aNULL", key, cert });

export function hashPassword(password: string): string {
  return CryptoJS.MD5(password).toString(); // expect: MD5
}

export function loginDigest(password: string): string {
  return md5(password); // expect: MD5
}

export function legacyToken(secret: string): string {
  return CryptoJS.SHA1(secret).toString(); // expect: SHA1
}

export function sealCard(card: string, key: string): string {
  return CryptoJS.TripleDES.encrypt(card, key).toString(); // expect: DES
}

export function sealNote(note: string, key: string): string {
  return CryptoJS.AES.encrypt(note, key, { mode: CryptoJS.mode.ECB }).toString(); // expect: ECB
}

export function openLegacy(blob: Buffer, key: Buffer): Buffer {
  const d = crypto.createDecipheriv("des-ede3", key, null); // expect: DES
  return Buffer.concat([d.update(blob), d.final()]);
}

export function receiptDigest(body: string): string {
  return CryptoJS.SHA256(body).toString();
}

export function sealModern(note: string, key: string): string {
  return CryptoJS.AES.encrypt(note, key, { mode: CryptoJS.mode.CBC }).toString();
}
