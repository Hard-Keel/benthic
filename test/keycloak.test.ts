// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Settings that set a Keycloak release without the December 15, 2026 fix (CVE-2026-127227).
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFile, scanFiles } from "../src/scan.ts";
import { KEYCLOAK_FINDING, lacksFix, setsOutsideProvider, TAG_REACH } from "../src/keycloak.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const at = (path: string, src: string) => scanFile(path, src).filter((f) => f.algorithm === KEYCLOAK_FINDING).map((f) => [f.line, f.title.match(/^Keycloak (\S+) doesn't/)?.[1]]);

test("only a version certain to be older than the fix counts", () => {
  for (const [v, old] of [
    ["26.8.2", true], ["26.8.0", true], ["26.7", true], ["26.7.5", true], ["25.0.6", true], ["9.0.2", true], ["v26.1.0", true], ["26.3.3-debian-12-r4", true],
    ["26.8.3", false], ["26.8.4", false], ["26.8.10", false], ["26.10.0", false], ["27.0.0", false], ["26.8", false], ["26", false], ["latest", false], ["nightly", false],
    ["26.4.18.redhat-00001", true], ["26.4.19.redhat-00001", false], ["26.6.9.redhat-00002", true], ["26.6.10.redhat-00001", false], ["18.0.14.redhat-00001", false],
  ] as const)
    assert.equal(lacksFix(v), old, v);
});

test("it is found wherever settings set the server's version", () => {
  for (const [path, src, line, version] of [
    ["Dockerfile", "FROM quay.io/keycloak/keycloak:26.8.2 AS build\n", 1, "26.8.2"],
    ["Dockerfile", "ARG KEYCLOAK_VERSION=26.1.4\nFROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}\n", 1, "26.1.4"],
    ["Dockerfile", "ENV KEYCLOAK_VERSION 21.1.2\n", 1, "21.1.2"],
    ["docker-compose.yml", 'services:\n  sso:\n    image: "keycloak/keycloak:26.7"\n', 3, "26.7"],
    ["docker-compose.yml", "services:\n  sso:\n    image: quay.io/keycloak/keycloak:${KEYCLOAK_VERSION:-26.2.0}\n    environment:\n      KC_DB: postgres\n", 3, "26.2.0"],
    ["deploy.yaml", "    image: registry.acme.net:5000/mirror/keycloak:25.0.6\n", 1, "25.0.6"],
    ["values.yaml", "image:\n  registry: docker.io\n  repository: bitnami/keycloak\n  tag: 26.3.3-debian-12-r4\n", 4, "26.3.3-debian-12-r4"],
    [".env", "KEYCLOAK_VERSION=26.8.1\n", 1, "26.8.1"],
    ["install.sh", "curl -LO https://github.com/keycloak/keycloak/releases/download/26.5.0/keycloak-26.5.0.tar.gz\n", 1, "26.5.0"],
    ["main.tf", 'resource "docker_image" "sso" {\n  name = "quay.io/keycloak/keycloak:24.0.5"\n}\n', 2, "24.0.5"],
  ] as const)
    assert.deepEqual(at(path, src), [[line, version]], `${path}: ${src}`);
});

test("fixed, floating and unrelated versions are left alone", () => {
  for (const [path, src] of [
    ["Dockerfile", "FROM quay.io/keycloak/keycloak:26.8.3\n"],
    ["Dockerfile", "FROM quay.io/keycloak/keycloak:latest\n"],
    ["Dockerfile", "# FROM quay.io/keycloak/keycloak:26.8.2\nFROM quay.io/keycloak/keycloak:26.8.4\n"],
    ["docker-compose.yml", "    image: adorsys/keycloak-config-cli:6.4.0-26.1.0\n"],
    ["docker-compose.yml", "    image: quay.io/keycloak/keycloak-operator:26.1.0\n"],
    ["docker-compose.yml", "    image: registry.redhat.io/rhbk/keycloak-rhel9:26.4-12\n"],
    ["values.yaml", "image:\n  repository: bitnami/keycloak\npostgres:\n  image:\n    tag: 16.1.0\n"],
    ["package.json", '{ "dependencies": { "keycloak-js": "25.0.6" } }\n'],
    ["examples/docker-compose.yml", "    image: quay.io/keycloak/keycloak:26.0.0\n"],
    ["README.md", "Run `docker run quay.io/keycloak/keycloak:26.0.0`\n"],
  ])
    assert.deepEqual(at(path, src), [], `${path}: ${src}`);
});

test("a tag is looked for a pinned distance below the image's name", () => {
  const gap = (n: number) => `image:\n  repository: bitnami/keycloak\n${"  x: y\n".repeat(n)}  tag: 26.1.0\n`;
  assert.equal(TAG_REACH, 5);
  assert.equal(at("values.yaml", gap(4)).length, 1);
  assert.equal(at("values.yaml", gap(5)).length, 0);
});

test("sign-in through an outside provider in the same project raises it, and the text says why", () => {
  const compose = { path: "docker-compose.yml", content: "services:\n  sso:\n    image: quay.io/keycloak/keycloak:26.8.2\n" };
  const realm = { path: "realm-export.json", content: '{ "realm": "acme", "identityProviders": [ { "alias": "google", "providerId": "google", "enabled": true } ] }' };
  const f = (files: { path: string; content: string }[]) => scanFiles(files).findings.find((x) => x.algorithm === KEYCLOAK_FINDING)!;
  assert.equal(f([compose]).severity, "medium");
  assert.match(f([compose]).fix, /26\.8\.3 or later.*hasn't said how far back it goes.*It matters where people can sign in through another provider/);
  assert.equal(f([compose, realm]).severity, "high");
  assert.match(f([compose, realm]).fix, /This project sets up sign-in through an outside provider/);
  assert.equal(f([compose, { ...realm, content: '{ "realm": "acme", "identityProviders": [], "alias": "x" }' }]).severity, "medium");
  assert.equal(f([compose, { ...realm, path: "test/realm-export.json" }]).severity, "medium");
  assert.ok(setsOutsideProvider("idp.tf", 'resource "keycloak_oidc_google_identity_provider" "google" {\n'));
  assert.ok(setsOutsideProvider("realm.yaml", "realm: acme\nidentityProviders:\n  - alias: partner\n    providerId: saml\n"));
  assert.equal(f([compose]).risk, "exposed");
  assert.ok(KNOWN_ALGORITHMS.has(KEYCLOAK_FINDING));
});
