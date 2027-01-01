// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Types for the encryption map: one picture of encryption across code, websites and machines.
import { DATES_SENTENCE } from "./deadlines.js";
export const TIER_TITLES = {
    1: "Broken now",
    2: "Recorded now, read later",
    3: "Long-lived signatures",
    4: "Everything else",
};
export const TIER_NOTES = {
    1: "Open or weak today, without any quantum computer. Fix these first.",
    2: "Internet-facing key exchange with no quantum-safe option. Traffic recorded today can be decrypted once quantum computers arrive.",
    3: `Signatures that must stay trusted for years. ${DATES_SENTENCE}`,
    4: `Uses RSA or elliptic-curve encryption. ${DATES_SENTENCE}`,
};
export const RATING_TITLES = { high: "High", medium: "Medium", low: "Low" };
export function emptyResult(area) {
    return { area, findings: [], strengths: [], errors: [], checked: [], skipped: [] };
}
