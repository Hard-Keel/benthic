// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { createCipheriv, createECDH, createHash, createHmac, createSign, generateKeyPairSync, publicEncrypt, randomBytes } from "node:crypto";
import jwt from "jsonwebtoken";

const RSA_BITS = 4096;
const SIGN_ALG = "RS256";  // expect: RSA

export function makeKeys() {
  return generateKeyPairSync("rsa", {  // expect: RSA
    modulusLength: RSA_BITS,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function makeEcKeys() {
  return generateKeyPairSync("ec", { namedCurve: "P-256" });  // expect: ECC
}

export function makeEdKeys() {
  return generateKeyPairSync("ed25519");  // expect: ECC
}

export function shared(peer: Buffer) {
  const ecdh = createECDH("prime256v1");  // expect: ECC
  ecdh.generateKeys();
  return ecdh.computeSecret(peer);
}

export function signToken(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: SIGN_ALG });
}

export function signEs(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "ES256" });  // expect: ECC
}

export function signHs(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "HS256" });
}

export function legacySign(data: string, key: string) {
  const s = createSign("RSA-SHA256");  // expect: RSA
  s.update(data);
  return s.sign(key);
}

export function wrapKey(pub: string, secret: Buffer) {
  return publicEncrypt(pub, secret);  // expect: RSA
}

export function passwordDigest(password: string) {
  return createHash("sha1").update(password).digest("hex");  // expect: SHA1
}

export function signRequest(body: string, secret: string) {
  return createHash("md5").update(secret + body).digest("hex");  // expect: MD5
}

export function cacheKey(data: string) {
  return createHash("md5").update(data).digest("hex");
}

export function digest(data: string) {
  return createHash("sha256").update(data).digest("hex");
}

export function mac(key: string, data: string) {
  return createHmac("sha256", key).update(data).digest("hex");
}

export function oldEncrypt(key: Buffer, data: Buffer) {
  const c = createCipheriv("des-ede3-cbc", key, randomBytes(8));  // expect: DES
  return Buffer.concat([c.update(data), c.final()]);
}

export function encrypt(key: Buffer, data: Buffer) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, c.update(data), c.final(), c.getAuthTag()]);
}

// A regular expression that mentions algorithm names is not a use of them.
const ALG_NAME = /^(RS|ES|PS)(256|384|512)$/;
const md5Pattern = /md5|sha1|des/i;
export const labels = { rsa: "RSA keys", md5: "MD5 checksums" };
export const isAsymmetric = (name: string) => ALG_NAME.test(name) || md5Pattern.test(name);
