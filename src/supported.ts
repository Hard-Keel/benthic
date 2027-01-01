// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Which systems still get security fixes, and until when. A system past its date gets none, so no patch list can
// judge it. Dates were checked on January 1, 2027 against each maker's published schedule.

export const SUPPORT_CHECKED_ON = "2027-01-01";

/** Last day of free fixes, and the last day of the paid or longer program where there is one. */
export type Support = [ends: string, longer?: string, program?: string];

const PRO = "Ubuntu Pro (free for personal use on up to five machines)";
const DISTROS: Record<string, Record<string, Support>> = {
  ubuntu: {
    "14.04": ["2019-04-02", "2024-04-02", PRO], "16.04": ["2021-04-02", "2026-04-02", PRO], "18.04": ["2023-05-31", "2028-04-26", PRO], "20.04": ["2025-05-31", "2030-04-23", PRO],
    "22.04": ["2027-06-01", "2032-04-21", PRO], "24.04": ["2029-05-31", "2034-04-25", PRO], "24.10": ["2025-07-10"], "25.04": ["2026-01-15"], "25.10": ["2026-07-09"], "26.04": ["2031-05-29", "2036-04-23", PRO], "26.10": ["2027-07-15"],
  },
  debian: { "8": ["2020-06-30"], "9": ["2022-07-01", "2027-06-30", "paid extended support"], "10": ["2024-06-30", "2029-06-30", "paid extended support"], "11": ["2026-08-31", "2031-06-30", "paid extended support"], "12": ["2028-06-30"], "13": ["2030-06-30"] },
  rhel: { "6": ["2020-11-30"], "7": ["2024-06-30", "2029-05-31", "Red Hat's extended life support"], "8": ["2029-05-31"], "9": ["2032-05-31"], "10": ["2035-05-31"] },
  almalinux: { "8": ["2029-05-31"], "9": ["2032-05-31"], "10": ["2035-05-31"] },
  rocky: { "8": ["2029-05-31"], "9": ["2032-05-31"], "10": ["2035-05-31"] },
  centos: { "6": ["2020-11-30"], "7": ["2024-06-30"], "8": ["2021-12-31"] },
  "centos-stream": { "8": ["2024-05-31"], "9": ["2027-05-31"], "10": ["2030-05-31"] },
  sles: { "12.5": ["2024-10-31", "2027-10-31", "SUSE's long-term support"], "15.3": ["2022-12-31"], "15.4": ["2023-12-31"], "15.5": ["2024-12-31", "2027-12-31", "SUSE's long-term support"], "15.6": ["2025-12-31", "2028-12-31", "SUSE's long-term support"], "15.7": ["2031-07-31"], "16.0": ["2027-11-30"], "16.1": ["2028-11-30"] },
  "opensuse-leap": { "15.4": ["2023-12-07"], "15.5": ["2024-12-31"], "15.6": ["2026-04-30"], "16.0": ["2027-10-31"], "16.1": ["2028-11-30"] },
  alpine: { "3.15": ["2023-11-01"], "3.16": ["2024-05-23"], "3.17": ["2024-11-22"], "3.18": ["2025-05-09"], "3.19": ["2025-11-01"], "3.20": ["2026-04-01"], "3.21": ["2026-11-01"], "3.22": ["2027-05-01"], "3.23": ["2027-11-01"], "3.24": ["2028-06-01"], "3.25": ["2028-11-01"] },
};

const ESU = "Microsoft's paid Extended Security Updates";
/** Windows by build, servers and desktops apart: the same build number can end on different days. */
const WINDOWS_SERVER: Record<number, [name: string, ...Support]> = {
  6003: ["Windows Server 2008", "2020-01-14"], 7601: ["Windows Server 2008 R2", "2020-01-14"], 9200: ["Windows Server 2012", "2023-10-10", "2026-10-13", ESU], 9600: ["Windows Server 2012 R2", "2023-10-10", "2026-10-13", ESU],
  14393: ["Windows Server 2016", "2027-01-12", "2030-01-08", ESU], 17763: ["Windows Server 2019", "2029-01-09"], 20348: ["Windows Server 2022", "2031-10-14"], 25398: ["Windows Server, version 23H2", "2026-05-12"], 26100: ["Windows Server 2025", "2034-11-14"],
};
// Each desktop date is the later one, for Enterprise and Education. Home and Pro end a year earlier.
const WINDOWS_DESKTOP: Record<number, [name: string, ...Support]> = {
  7601: ["Windows 7", "2020-01-14"], 9200: ["Windows 8", "2016-01-12"], 9600: ["Windows 8.1", "2023-01-10"], 19045: ["Windows 10", "2025-10-14", "2028-10-10", ESU], 22000: ["Windows 11, version 21H2", "2024-10-08"], 22621: ["Windows 11, version 22H2", "2025-10-14"],
  22631: ["Windows 11, version 23H2", "2026-11-10"], 26100: ["Windows 11, version 24H2", "2027-10-12"], 26200: ["Windows 11, version 25H2", "2028-10-10"], 26300: ["Windows 11, version 26H2", "2029-10-09"], 28000: ["Windows 11, version 26H1", "2029-03-13"],
};

export interface SupportAnswer {
  name: string;
  ends: string;
  /** over: no fixes at all. paid: only through the longer program. soon: free fixes end within 90 days. */
  state: "ok" | "soon" | "paid" | "over";
  longer?: string;
  program?: string;
}

const SOON = 90 * 86_400_000;
function answer(name: string, [ends, longer, program]: Support, now: number): SupportAnswer {
  const past = (d: string) => now > Date.parse(`${d}T23:59:59Z`);
  const state = !past(ends) ? (Date.parse(ends) - now < SOON ? "soon" : "ok") : longer && !past(longer) ? "paid" : "over";
  return { name, ends, state, ...(longer && !past(longer) ? { longer, program } : {}) };
}

export function linuxSupport(id: string, release: string, name: string, now = Date.now()): SupportAnswer | null {
  const s = DISTROS[id]?.[release];
  return s ? answer(name, s, now) : null;
}

export function windowsSupport(build: number, server: boolean, now = Date.now()): SupportAnswer | null {
  const w = (server ? WINDOWS_SERVER : WINDOWS_DESKTOP)[build];
  return w ? answer(w[0], w.slice(1) as unknown as Support, now) : null;
}
