// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel's advisory feed keys. The feed job on Hard Keel's own server holds the private halves; the
// public halves are pinned here at release. Until one is pinned, Benthic doesn't check the feed at all.
// A new key is added here, never swapped in.

export interface FeedKey {
  keyId: string;
  ed25519: string; // SPKI PEM
  /** ML-DSA-65, SPKI PEM. Checked on Node versions that have it (24.7 and later). */
  mldsa65?: string;
}

export const FEED_KEYS: FeedKey[] = [
  { keyId: "9ab46178b6b3cce7", ed25519: `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA2R1NyDmtmAuI5GIzN+h701scJPr622XmSbjIQlRsJPM=
-----END PUBLIC KEY-----`, mldsa65: `-----BEGIN PUBLIC KEY-----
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
orpJFPfb
-----END PUBLIC KEY-----` },
];
