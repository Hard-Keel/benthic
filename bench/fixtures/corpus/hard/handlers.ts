// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Written to be hard: other libraries, wrappers and look-alike words.
import forge from "node-forge";
import { SignJWT } from "jose";
import NodeRSA from "node-rsa";
import * as nacl from "tweetnacl";
import { ec as EC } from "elliptic";

export function forgeKey() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048 });  // expect: RSA
}

export function nodeRsa() {
  return new NodeRSA({ b: 2048 });  // expect: RSA
}

export async function joseToken(key: CryptoKey) {
  return new SignJWT({ sub: "1" }).setProtectedHeader({ alg: "ES384" }).sign(key);  // expect: ECC
}

export function naclBox() {
  return nacl.box.keyPair();  // expect: ECC
}

export function secp() {
  return new EC("secp256k1").genKeyPair();  // expect: ECC
}

export function passwordDigest(password: ArrayBuffer) {
  return crypto.subtle.digest("SHA-1", password);  // expect: SHA1
}

export const copy = {
  title: "Why we moved off RSA",
  body: "MD5 and SHA-1 are retired here. ECDSA keys rotate every 90 days.",
};
const des = document.querySelector("#des");  // a "description" field
const rc4Build = "4.2.0-rc4";
