// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The permission card for each area: what it touches, what it reads, what it never does.
// Shown before an area runs. The answer is no unless the person says yes.

import type { AreaName } from "./share.ts";

export interface AreaCard {
  area: AreaName;
  title: string;
  touch: (targets: string[]) => string;
  read: string;
  never: string;
  cost: string;
  warning?: string;
}

const list = (t: string[]) => (t.length <= 4 ? t.join(", ") : `${t.slice(0, 3).join(", ")} and ${t.length - 3} more`);

export const CARDS: Record<"code" | "web" | "host" | "network" | "cloud", AreaCard> = {
  code: {
    area: "code",
    title: "Code and config",
    touch: (t) => `the files in ${list(t)}.`,
    read: "source code and infrastructure config, in memory, to find encryption, leaked keys and exposed settings.",
    never: "change a file, run any code, or send code anywhere.",
    cost: "Reads files only. No network connections.",
  },
  web: {
    area: "web",
    title: "Websites and public services",
    touch: (t) => `${t.length} address${t.length === 1 ? "" : "es"} (${list(t)}), each under a domain you proved you own with a DNS record.`,
    read: "the encryption each one offers when connecting, the same handshake a browser makes, and its certificate. For SSH addresses, the settings the server announces before any login.",
    never: "log in, test for vulnerabilities, send attack traffic, or touch any address you haven't proved.",
    cost: "About 6 connections per address, one at a time.",
  },
  network: {
    area: "network",
    title: "Network and connected equipment",
    touch: (t) => `the addresses in ${list(t)}: private ranges on your own network only, at most 1,024 addresses.`,
    read: "which of about 35 common ports answer on each device, the title, first words and links of any web page they serve, what printers and file servers tell everyone about themselves (model, firmware, and the names of NFS and rsync folders), the certificate on secure admin pages, and the router's list of automatic port forwards (UPnP), if it publishes one.",
    never: "log in, not even as a guest, try a password, open a shared folder, tell equipment to do anything, change a setting, or touch any address outside these ranges.",
    cost: "One connection at a time per device, a few a second. Usually a few minutes.",
    warning: "Some older industrial, medical or building controllers can misbehave even when gently connected to. List any under exclude in the scope file, or answer no and skip this area.",
  },
  host: {
    area: "host",
    title: "This machine",
    touch: () => "this computer only. One download: Hard Keel's patch list for this version of Linux or Windows, and the US cybersecurity agency's list of flaws under attack.",
    read: "the list of installed software and the running kernel or Windows build, compared here with that patch list. SSH and TLS settings, Windows encryption settings, the machine's own certificates, and the type and size of public key files. If it runs a web server: whether Microsoft's web server fixes are installed, the web folders' script pages and settings, and how each file that could be a database backup begins.",
    never: "change a setting, read a private key, or send the list of what is installed anywhere.",
    cost: "Reads local files and settings. The download is under 1 MB and shows only which version of the system was asked for. Use --offline to open no connection at all.",
  },
  cloud: {
    area: "cloud",
    title: "Cloud accounts",
    touch: (t) => `${list(t)}, through ${t.length === 1 ? "its" : "their"} own command-line tool${t.length === 1 ? "" : "s"} (aws, az, gcloud, oci) and the sign-in already on this machine.`,
    read: "the type and size of each key in the provider's key service (AWS KMS, Azure Key Vault, Google Cloud KMS, Oracle Cloud Vault), the key type of each certificate and certificate authority, the TLS settings of load balancers, CDNs, APIs, apps and file transfer servers, and whether databases, caches, storage and file systems require encryption in transit and at rest. On AWS, also which accounts can sign in with a password, whether each has a second step, and when it was last used.",
    never: "create, change or delete anything, use a key, read a secret or a private key, or ask for, store or send your credentials. Every call is a list, describe, get or show call.",
    cost: "A few dozen read-only calls per region, subscription or project. A whole AWS account usually takes a few minutes.",
  },
};

export function cardText(card: AreaCard, targets: string[]): string {
  const lines = [
    card.title,
    `  What I'll touch: ${card.touch(targets)}`,
    `  What I read: ${card.read}`,
    `  What I never do: ${card.never}`,
    `  ${card.cost}`,
  ];
  if (card.warning) lines.push(`  ${card.warning}`);
  return lines.join("\n");
}
