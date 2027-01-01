// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// anacron, which runs a Linux machine's daily jobs, was shipped with a back door in Debian's packages 2.3-46 to 2.3-53
// (CVE-2026-159651, made public December 24, 2026). Run as root, it can be made to load an attacker's file placed on the
// machine. Fixed in Debian 2.3-53.1 and, on Ubuntu 26.10, 2.3-50ubuntu1.1. Debian 12 and 13 (2.3-36, 2.3-43) and Ubuntu
// 24.04 and 26.04 (2.3-39ubuntu2, 2.3-45ubuntu1) never had it: this is about testing and rolling releases.
//
// Read on December 26, 2026 at the post to oss-security that made it public, Ubuntu's USN-9926-1 and Debian's tracker.
export const ANACRON_BAD = [46, 53];
/** The name the finding carries. On the sharing list (share.ts). */
export const ANACRON_FINDING = "anacron with a back door (CVE-2026-159651)";
/** Whether a package version is one that carried the back door. Anything not written like Debian's own isn't judged. */
export function anacronBackdoored(v) {
    const m = v.trim().match(/^(?:0:)?2\.3-(\d{1,3})((?:[.+~a-z][0-9a-z.+~]*)?)$/i);
    if (!m)
        return false;
    const n = Number(m[1]);
    if (n < ANACRON_BAD[0] || n > ANACRON_BAD[1])
        return false;
    // 2.3-53.1 is the fix, and so is anything built on it (2.3-53.1ubuntu1, 2.3-53.2).
    if (n === 53 && /^\.[1-9]/.test(m[2]))
        return false;
    // Ubuntu 26.10 kept its own number: 2.3-50ubuntu1 has it, 2.3-50ubuntu1.1 and later don't.
    const u = m[2].match(/^ubuntu(\d+)(?:\.(\d+))?/i);
    if (n === 50 && u && (Number(u[1]) > 1 || Number(u[2] ?? 0) >= 1))
        return false;
    return true;
}
export const anacronTitle = (v) => `anacron ${v} carried a back door`;
export const ANACRON_FIX = "Update anacron to 2.3-53.1 or later, or 2.3-50ubuntu1.1 on Ubuntu 26.10. The back door runs an attacker's code as root, but the attacker must already have put a file on the machine, and no use of it was known when it was made public on December 24, 2026. Updating doesn't show whether it was used here, so where strangers or other people's programs could write files, treat the machine as possibly entered and rebuild it.";
/** The installed anacron in Debian's own package list, if it is one that carried the back door. */
export function anacronInstalled(status) {
    const lines = status.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        if (lines[i] !== "Package: anacron")
            continue;
        let version = "";
        let installed = true;
        for (let j = i + 1; j < lines.length && lines[j].trim(); j++) {
            const m = lines[j].match(/^(Status|Version):\s*(.+?)\s*$/);
            if (m && m[1] === "Status")
                installed = /\sinstalled$/.test(m[2]);
            if (m && m[1] === "Version")
                version = m[2];
        }
        if (installed && anacronBackdoored(version))
            return { line: i + 1, version };
    }
    return null;
}
const PINNED = /(?:^|[\s"'=/])anacron(?:=|_)(2\.3-[0-9a-z.+~]+?)(?=_(?:amd64|arm64|armhf|i386|riscv64|ppc64el|s390x)\.deb\b|["'\s\\;&|),]|$)/i;
/** Setup files that install one of those versions by number. Comments must already be gone. */
export function anacronPinned(lines) {
    const out = [];
    lines.forEach((t, i) => {
        const m = t.length > 2000 ? null : t.match(PINNED);
        if (m && anacronBackdoored(m[1]))
            out.push({ index: i, name: ANACRON_FINDING, severity: "high", title: anacronTitle(m[1]), fix: ANACRON_FIX });
    });
    return out;
}
