// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The dates by which NIST ends each quantum-breakable method. One place for all of them, so the next change is one edit.
//
// Read on December 30, 2026 at NIST's page of transition timelines, which replaces the dates in SP 800-131A and IR 8547:
//   Elliptic curves under 384 bits (P-256, Ed25519 and the like): deprecated now, not allowed after December 31, 2027.
//   RSA of 2048 bits or more, Diffie-Hellman in safe-prime groups, P-384, P-521 and Ed448: deprecated after 2028, and
//   planned to be not allowed after December 31, 2032.
// After each date NIST still allows checking old signatures and opening data that is already protected. An old method may
// stay as one half of a hybrid whose other half is approved, so X25519MLKEM768 is not on the clock.
// X25519 has no row of its own on that page, because it was never one of NIST's approved curves. The joint statement of
// the same day names every prime-field curve other than P-384 and P-521, which takes it in, so it counts with P-256 here.

import type { Finding } from "./types.ts";

export const NIST_DATES = "NIST transition timelines (December 30, 2026)";

/** The last year NIST allows it for new use. */
export type LastYear = 2027 | 2032;
export const DEPRECATED_AFTER: Record<LastYear, number | null> = { 2027: null, 2032: 2028 };

type Dated = Pick<Finding, "algorithm"> & Partial<Pick<Finding, "curve" | "keySize" | "title" | "primitive">>;

const LARGE = /(?<!\d)(?:384|521|448)(?!\d)/;
const BINARY = /^(?:[BK]-|sect)\d/i;
const RSA_OR_DH = /\b(?:RSA|DH|Diffie-Hellman|ffdhe\d+)\b/i;

/** Which date a quantum-breakable finding falls under. One that doesn't say its curve gets the earlier: most are P-256 or X25519. */
export function lastYear(f: Dated): LastYear {
  if (RSA_OR_DH.test(f.algorithm)) return 2032;
  if (f.curve) return LARGE.test(f.curve) && !BINARY.test(f.curve) && !/brainpool/i.test(f.curve) ? 2032 : 2027;
  if (LARGE.test(f.algorithm)) return 2032;
  if (f.algorithm === "ECDSA" || f.algorithm === "ECDH" || f.algorithm === "EC") {
    if (f.keySize) return f.keySize >= 384 ? 2032 : 2027;
    if (f.title && /\bP-?(?:384|521)\b/.test(f.title)) return 2032;
  }
  return 2027;
}

/** Added to the advice for a certificate on a small curve, which can move today: public authorities take P-384 and RSA keys. */
export const CERT_STOPGAP = "Until then, reissue it with a P-384 key, or RSA of at least 3072 bits. NIST ends smaller curves after 2027.";
/** The dates in one sentence, for reports and the command line. */
export const DATES_SENTENCE = "NIST ends P-256, Ed25519 and other curves under 384 bits after 2027, and plans to end RSA, Diffie-Hellman and the larger curves after 2032.";
/** What a list of quantum-breakable findings opens with. */
export const LATER_NOTE = `Quantum computers will be able to break these. ${DATES_SENTENCE}`;
/** The same for one finding. */
export const lastYearSentence = (f: Dated) => (lastYear(f) === 2027 ? "NIST ends it after 2027." : "NIST deprecates it after 2028 and plans to end it after 2032.");
