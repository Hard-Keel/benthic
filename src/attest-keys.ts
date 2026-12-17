// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel's public attestation keys, as published at https://audit.hardkeel.com/v1/audit/keys.
// A signature made with any other key reads as "a key this Benthic doesn't know", and benthic audit
// verify says where to check it. A new key is added here, never swapped in, so older runs still verify.

export interface AttestKey {
  keyId: string;
  publicKey: string; // SPKI PEM
}

export const ATTEST_KEYS: AttestKey[] = [
  {
    keyId: "809fd275efee74fb",
    publicKey: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEANlrIG4eE/JseFsQWMMQrcukmEq81Fm6Phmc1xk3wzTk=\n-----END PUBLIC KEY-----\n",
  },
];
