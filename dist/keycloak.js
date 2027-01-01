// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Keycloak, the sign-in server, set up from settings that name a release without the fix of December 15, 2026
// (CVE-2026-127227). Before it, somebody with any outside account the server accepts could be signed in as another
// person, an administrator included, with no password or second factor. The hole needs sign-in through an outside
// provider ("identity brokering"), so a project that also sets one up is rated higher.
//
// Read at Keycloak's 26.8.3 release post, CERT-EU 2026-029 and Red Hat's errata on December 23, 2026. Keycloak names
// 26.8.2 as affected and hasn't said how far back the hole goes, so an older release is "without the fix", never "open".
export const KEYCLOAK_FIXED = "26.8.3";
/** The name the finding carries. On the sharing list (share.ts). */
export const KEYCLOAK_FINDING = "Keycloak without the December 2026 fix";
/** How many lines below an image's name its tag may stand in a Helm values file. */
export const TAG_REACH = 5;
/**
 * Whether a version text is certain to be older than the fix. "26.7" is, whatever build it means. "26.8", "26" and
 * "latest" depend on the day they were pulled, so they aren't. Red Hat numbers its own builds: 26.4.19 and 26.6.10
 * have the fix, and its other lines aren't judged.
 */
export function lacksFix(version) {
    const m = version.match(/^v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?(?![\d.]*\d)(.*)$/);
    if (!m)
        return false;
    const [a, b, c] = [Number(m[1]), Number(m[2]), m[3] === undefined ? undefined : Number(m[3])];
    if (/redhat/i.test(m[4]))
        return c !== undefined && a === 26 && ((b === 4 && c < 19) || (b === 6 && c < 10));
    if (a !== 26)
        return a < 26;
    if (b !== 8)
        return b < 8;
    return c !== undefined && c < 3;
}
// The server's own image, wherever it is hosted: quay.io/keycloak/keycloak, bitnami/keycloak, jboss/keycloak, a private
// copy. keycloak-config-cli, keycloak-gatekeeper and the operator are other programs with versions of their own.
const IMAGE = /(?:^|[\s"'=/])(?:[\w.-]+(?::\d+)?\/)*keycloak(?:-x)?:(v?\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[\w.-]*)/;
const SETTING = /(?:^|[\s"'{,;])(?:KEYCLOAK|KC)_(?:SERVER_|IMAGE_)?(?:VERSION|TAG)["']?\s*(?:[:=]|\s)\s*["']?(v?\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[\w.-]*)/i;
// A default inside a reference: keycloak:${KEYCLOAK_VERSION:-26.2.0}.
const DEFAULT = /\$\{(?:KEYCLOAK|KC)_\w{0,20}(?:VERSION|TAG):?-(v?\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[\w.-]*)\}/i;
const DOWNLOAD = /\/keycloak\/releases\/download\/(\d{1,2}\.\d{1,2}\.\d{1,2})\/keycloak-\d/;
const DIST = /\bkeycloak-quarkus-dist[/:-](\d{1,2}\.\d{1,2}\.\d{1,2}(?:\.redhat-\d+)?)/;
const REPOSITORY = /^(\s*)(?:repository|image|name)\s*:\s*["']?(?:[\w.-]+(?::\d+)?\/)*keycloak["']?\s*$/;
/** The Keycloak release each line sets, where it sets one: [index, version]. Comments must already be gone. */
export function keycloakVersions(lines) {
    const out = [];
    for (let i = 0; i < lines.length; i++) {
        const t = lines[i];
        if (t.length > 2000 || !/keycloak|KC_/i.test(t))
            continue;
        const m = t.match(IMAGE) ?? t.match(DEFAULT) ?? t.match(SETTING) ?? t.match(DOWNLOAD) ?? t.match(DIST);
        if (m) {
            out.push([i, m[1]]);
            continue;
        }
        // Helm: repository on one line, tag beside it at the same depth.
        const r = t.match(REPOSITORY);
        if (!r)
            continue;
        for (let j = i + 1; j < lines.length && j <= i + TAG_REACH; j++) {
            if (lines[j].trim() && lines[j].match(/^\s*/)[0].length < r[1].length)
                break;
            const tag = lines[j].match(/^(\s*)tag\s*:\s*["']?(v?\d{1,2}\.\d{1,2}[\w.-]*)/);
            if (tag && tag[1].length === r[1].length) {
                out.push([j, tag[2]]);
                break;
            }
        }
    }
    return out;
}
/** True when a file sets up sign-in through an outside provider for a Keycloak realm: a realm export, or Terraform. */
export function setsOutsideProvider(path, content) {
    if (/\.tf$/i.test(path))
        return /^\s*resource\s+"keycloak_(?:oidc|saml|\w+_social|oidc_\w+)_identity_provider"/m.test(content);
    if (!/\.(json|ya?ml)$/i.test(path) || !/["']?identityProviders["']?\s*:/.test(content) || !/["']?realm["']?\s*:/.test(content))
        return false;
    return /["']?identityProviders["']?\s*:\s*(?:\[\s*\{[^]{0,2000}?"(?:alias|providerId)"\s*:|\r?\n\s*-\s[^]{0,1000}?(?:alias|providerId)\s*:)/.test(content);
}
const UPDATE = `Move to Keycloak ${KEYCLOAK_FIXED} or later. Red Hat's own builds have the fix from 26.4.19, 26.6.10 and Single Sign-On 7.6.15.`;
const WHY = "Before December 15, 2026, a hole (CVE-2026-127227) let someone with any outside account the server accepts be signed in as another person, administrators included. Keycloak hasn't said how far back it goes.";
export const keycloakTitle = (version) => `Keycloak ${version} doesn't have the December 15, 2026 fix`;
export const KEYCLOAK_FIX = `${UPDATE} ${WHY} It matters where people can sign in through another provider, such as Google or a partner's.`;
export const KEYCLOAK_FIX_OUTSIDE = `${UPDATE} ${WHY} This project sets up sign-in through an outside provider, which is what the hole needs, so do it today.`;
