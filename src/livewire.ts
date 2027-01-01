// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Livewire, the part many Laravel websites build their pages with, locked at a release from 4.3.2 up to 4.4.13. In those,
// anyone who can open a page with a paged list (the WithPagination trait) can run code on the server and read its APP_KEY,
// with no account (GHSA-cj62-77f8-5j8p, December 29, 2026). 4.4.14 closes it, and nothing short of updating does.
// Livewire 3 and 4.0.0 to 4.3.1 don't have this hole.
//
// composer.lock says which release was chosen, not which one a server runs, and the finding says so. Packages such as
// admin panels bring their own paged lists, so a project whose own code has none isn't called safe.
//
// Read on December 30, 2026 at Livewire's own advisory and Phoenix Security's account of it.

export const LIVEWIRE_FINDING = "Livewire without the December 2026 fix";
export const LIVEWIRE_FROM = [4, 3, 2];
export const LIVEWIRE_FIXED = [4, 4, 14];
/** How many lines below a package's name its version is looked for. */
export const VERSION_REACH = 7;

const FIXTURE = /(?:^|\/)(?:fixtures?|testdata|test-data|__snapshots__|mocks?|tests?|vendor|node_modules|examples?|samples?)\//i;
/** Whether a file is a PHP project's own lock file. */
export const readsComposerLock = (path: string) => /(?:^|\/)composer\.lock$/i.test(path) && !FIXTURE.test(path);

const before = (a: number[], b: number[]) => (a[0] - b[0] || a[1] - b[1] || a[2] - b[2]) < 0;
export function livewireLacksFix(version: string): boolean {
  const m = version.match(/^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/);
  if (!m) return false;
  const v = [Number(m[1]), Number(m[2]), Number(m[3])];
  return !before(v, LIVEWIRE_FROM) && before(v, LIVEWIRE_FIXED);
}

/** Livewire's release in a composer.lock, as [index of its version line, version]. Null where it isn't installed. */
export function livewireInLock(path: string, content: string): [number, string] | null {
  if (!readsComposerLock(path) || !content.includes("livewire/livewire")) return null;
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*"name"\s*:\s*"livewire\/livewire"\s*,?\s*$/i.test(lines[i])) continue;
    for (let j = i + 1; j <= i + VERSION_REACH && j < lines.length; j++) {
      const m = lines[j].match(/^\s*"version"\s*:\s*"([^"]{1,40})"/);
      if (m) return [j, m[1]];
      if (/^\s*"name"\s*:/.test(lines[j])) break;
    }
  }
  return null;
}

/** Whether a PHP file of the project has a paged Livewire list of its own. */
export const usesPaging = (path: string, content: string) =>
  /\.php$/i.test(path) && !FIXTURE.test(path) && content.includes("WithPagination") && /^\s*use\s+(?:\\?Livewire\\)?(?:[\w\\]+\s*,\s*)*(?:\\?Livewire\\)?WithPagination\b/m.test(content);

export const livewireTitle = (version: string) => `Livewire ${version.replace(/^v/i, "")} lets a stranger run code on the server`;
export const livewireFix = (paged: boolean) =>
  `Update to Livewire 4.4.14 or later (composer require livewire/livewire:^4.4.14 --with-all-dependencies), deploy it, and restart PHP. There is no other way to close this one (GHSA-cj62-77f8-5j8p). ${paged ? "This project has paged lists (WithPagination), which is what the hole needs, so anyone who can open one of those pages could use it." : "The hole needs a paged list (WithPagination) that a visitor can open. This project's own code shows none, but packages such as admin panels bring theirs."} If the site was online with this release and may have been a target, change its APP_KEY and every password and key in its settings after the update. This file shows the release that was chosen, not what a server runs now.`;
