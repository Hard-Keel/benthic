export async function makeKey() {
  return crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },  // expect: ECC
    true,
    ["sign", "verify"],
  );
}

export async function makeWrapKey() {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },  // expect: RSA
    true,
    ["encrypt", "decrypt"],
  );
}

export async function makeAesKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function hash(data) {
  return crypto.subtle.digest("SHA-256", data);
}

export function describe() {
  const message = "This page uses ECDSA P-384 for sessions.";
  const header = { alg: "none", note: "set by the server" };
  return { message, header };
}
