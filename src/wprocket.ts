// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// WP Rocket, a WordPress speed plugin, kept in a site's files at a release without the fix of November 19, 2026
// (CVE-2026-125812). Attacks began on November 25. The hole needs one of two settings that are off in a new install, and
// those live in the site's database, so files alone can say the copy is old, never that the site is open.
//
// Read at Patchstack's advisory and WP Rocket's own changelog on December 24, 2026. The first affected release, 3.15,
// comes from one security firm alone.

export const ROCKET_FIXED = "3.24.2";
export const ROCKET_FROM = "3.15";
/** The name the finding carries. On the sharing list (share.ts). */
export const ROCKET_FINDING = "WP Rocket without the November 2026 fix";
/** How many lines of the main file are read for its header. WordPress itself reads the first 8 KB. */
export const HEADER_LINES = 67;

const parts = (v: string) => v.split(".").map(Number);
function before(a: string, b: string): boolean {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}

export const rocketLacksFix = (version: string) => !before(version, ROCKET_FROM) && before(version, ROCKET_FIXED);

/** The release named by the header of the plugin's main file, as [index, version]. Null for any other file. */
export function rocketVersion(path: string, lines: string[]): [number, string] | null {
  if (!/(?:^|[\\/])wp-rocket\.php$/i.test(path)) return null;
  const head = lines.slice(0, HEADER_LINES);
  if (!head.some((t) => /^[\s/*#@]*Plugin Name:\s*WP Rocket\s*$/i.test(t))) return null;
  for (let i = 0; i < head.length; i++) {
    const m = head[i].match(/^[\s/*#@]*Version:\s*(\d{1,2}(?:\.\d{1,3}){1,3})\s*$/i);
    if (m) return [i, m[1]];
  }
  return null;
}

export const rocketTitle = (version: string) => `WP Rocket ${version} doesn't have the November 19, 2026 fix`;
export const ROCKET_FIX = `Update WP Rocket to ${ROCKET_FIXED} or later. Attackers have used a hole in older releases (CVE-2026-125812) since November 25, 2026 to take over sites. It needs one of two settings that start switched off: lazy loading for CSS background images, or self-hosted Google Fonts. Those are kept in the site's database, so this file can't show them. If either was on, also look for administrators and files you don't recognize.`;
