// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Encryption agility: the smallest lattice parameter sets, and how much of the post-quantum
// encryption in use rests on lattice math alone. ML-KEM and ML-DSA are NIST's standards and stay the
// right default. A hybrid key exchange, and a hash-based signature where keys must last, keep a
// system covered if attacks on lattices improve. Advice only: nothing here changes the grade or
// fails a build.

import type { InventoryItem } from "./inventory.ts";
import type { PqcSignal } from "./pqc.ts";

const KEM_512 =
  "ML-KEM-512 is the smallest ML-KEM parameter set (NIST category 1). It isn't broken, but it leaves the least room if attacks on lattice math keep improving. Use ML-KEM-768 or ML-KEM-1024 for new work, ideally as a hybrid such as X25519MLKEM768.";
const DSA_44 =
  "ML-DSA-44 is the smallest ML-DSA parameter set (NIST category 2). It isn't broken, but it leaves the least room if attacks on lattice math keep improving. Use ML-DSA-65 or ML-DSA-87, above all for keys that must last, such as root or firmware signing keys.";

/** The note for ML-KEM-512 and ML-DSA-44 (Kyber512 and Dilithium2 are named the same way). Still post-quantum, still listed as such. */
export function latticeLevelCaution(algorithm: string): Pick<InventoryItem, "risk" | "caution"> {
  const caution = algorithm === "ML-KEM-512" ? KEM_512 : algorithm === "ML-DSA-44" ? DSA_44 : undefined;
  return caution ? { risk: "quantum-safe", caution } : {};
}

/** Hash-based signature families: their security rests on the hash, not on lattices. */
const HASH_BASED = new Set(["SLH-DSA", "LMS", "XMSS", "XMSS^MT", "HSS-Lanyard"]);

type Kind = "kem-lattice" | "kem-hybrid" | "sig-lattice" | "sig-hash";

function signalKind(s: PqcSignal): Kind | null {
  if (s.algorithm === "Hybrid ML-KEM key exchange") return "kem-hybrid";
  if (s.algorithm === "ML-KEM") return "kem-lattice";
  if (s.algorithm === "ML-DSA" || s.algorithm === "FN-DSA") return "sig-lattice";
  if (s.algorithm === "SLH-DSA") return "sig-hash";
  return null;
}

function itemKind(i: InventoryItem): Kind | null {
  // A hybrid is named for its classical half first: X25519MLKEM768, SecP256r1MLKEM768.
  if (i.family === "ML-KEM") return i.algorithm.startsWith("ML-KEM") ? "kem-lattice" : "kem-hybrid";
  if (i.family === "ML-DSA" || i.family === "FN-DSA") return "sig-lattice";
  if (HASH_BASED.has(i.family)) return "sig-hash";
  return null;
}

export interface PqcReliance {
  /** Places that use post-quantum encryption: one per file and line for key exchange, one for signatures. */
  places: number;
  /** Of those, the ones that rest on lattice math alone: plain ML-KEM, ML-DSA, FN-DSA. */
  latticeOnly: number;
  keyExchange: { latticeOnly: number; hybrid: number };
  signatures: { lattice: number; hashBased: number };
  /** Agility advice, when key exchange or signatures rest on lattices with no other kind beside them. */
  notes: string[];
}

const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;

/** How much of the post-quantum encryption found rests on lattice math alone, with calm advice where all of it does. */
export function pqcReliance(pqc: PqcSignal[], inventory: InventoryItem[]): PqcReliance {
  // One kind per place and use; on a line that names both, the hybrid wins.
  const at = new Map<string, Kind>();
  const add = (kind: Kind | null, file: string, line: number) => {
    if (!kind) return;
    const key = `${kind.slice(0, 3)}|${file}|${line}`;
    if (at.get(key) !== "kem-hybrid") at.set(key, kind);
  };
  for (const s of pqc) add(signalKind(s), s.file, s.line);
  for (const i of inventory) add(itemKind(i), i.file, i.line);
  const count = (k: Kind) => [...at.values()].filter((v) => v === k).length;
  const keyExchange = { latticeOnly: count("kem-lattice"), hybrid: count("kem-hybrid") };
  const signatures = { lattice: count("sig-lattice"), hashBased: count("sig-hash") };
  const notes: string[] = [];
  if (keyExchange.latticeOnly && !keyExchange.hybrid)
    notes.push(
      `Post-quantum key exchange here is ML-KEM on its own (${plural(keyExchange.latticeOnly, "place")}), with no hybrid. ML-KEM is the NIST standard and the right choice. Pairing it with X25519, as X25519MLKEM768 does, keeps the key exchange safe even if attacks on lattice math improve.`,
    );
  if (signatures.lattice && !signatures.hashBased)
    notes.push(
      `Post-quantum signatures here all rest on lattice math (${plural(signatures.lattice, "place")}). That's fine today. For keys that must last, such as root or firmware signing keys, SLH-DSA is a NIST standard that rests on hash functions instead.`,
    );
  if (notes.length) notes.push("Keep the choice of algorithm in one place, so moving to another one is a configuration change rather than a rewrite.");
  return {
    places: at.size,
    latticeOnly: keyExchange.latticeOnly + signatures.lattice,
    keyExchange,
    signatures,
    notes,
  };
}

/** One line for the text summary: "3 places, 2 resting on lattice math alone." */
export function relianceLine(r: PqcReliance): string {
  const rest = r.places - r.latticeOnly;
  if (!r.latticeOnly) return `${plural(r.places, "place")}, none resting on lattice math alone.`;
  if (r.latticeOnly === r.places) return `${plural(r.places, "place")}, ${r.places === 1 ? "resting" : "all resting"} on lattice math alone.`;
  return `${plural(r.places, "place")}, ${r.latticeOnly} resting on lattice math alone and ${rest} hybrid or hash-based.`;
}
