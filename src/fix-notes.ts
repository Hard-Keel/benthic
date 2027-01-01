// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// What each fix may interrupt, and how to take it back. Benthic changes nothing itself, so the person at the keyboard
// should know both before they type.

export interface FixNote { interrupts: string; undo: string }

const SSH: FixNote = { interrupts: "People and scripts that sign in the old way are locked out from the next sign-in on. Sessions that are open stay open, so keep one until a new sign-in works.", undo: "Delete the file you added, or put the old line back, and reload the SSH service." };
const PATCH: FixNote = { interrupts: "The package's own services restart, so visitors may notice a few seconds. Other programs keep the old copy until they restart.", undo: "On Red Hat's family and Fedora: sudo dnf history undo last. On Debian and Ubuntu: sudo apt-get install NAME=OLD-VERSION, while the old one is still offered. A snapshot taken before is surer." };
const KERNEL: FixNote = { interrupts: "The machine is away for the minutes a restart takes, and everything on it with it.", undo: "Choose the previous kernel in the boot menu. It stays installed." };
const WINDOWS: FixNote = { interrupts: "Windows usually needs a restart to finish.", undo: "Settings > Windows Update > Update history > Uninstall updates. The flaw is then open again." };
const FIREWALL: FixNote = { interrupts: "Anything that uses a port you didn't allow stops answering, your own remote sign-in included. Allow that first.", undo: "sudo ufw disable, sudo systemctl stop firewalld, or the switch in Windows Security." };
const PORT: FixNote = { interrupts: "Programs on other machines that use this service lose it. Look at who is connected first: sudo ss -tnp on Linux, netstat -ano on Windows.", undo: "Put the old listen address or firewall rule back." };
const INTRUDER: FixNote = { interrupts: "Cleaning up can destroy the traces that show what was taken. Copy or snapshot the machine first.", undo: "There is no undo worth having. Rebuild from a backup made before the break-in, and replace every password and key the machine held." };
const ADMIN: FixNote = { interrupts: "Jobs and services that run as this account stop. Look for them first: crontab -l -u NAME and systemctl list-units on Linux, Task Scheduler and Services on Windows.", undo: "Unlock the account again: sudo usermod -U -e '' NAME, or net user NAME /active:yes." };
const SMB: FixNote = { interrupts: "Old scanners, printers and Windows XP or Server 2003 machines may no longer reach shared folders.", undo: "Switch it back on the same way, for as long as it takes to replace the old device." };
const BOX: FixNote = { interrupts: "Computers and scanners that relied on the open way in have to sign in or be named. Scan-to-folder is the usual one.", undo: "Put the old setting back on the device's own settings page." };
const LEAK: FixNote = { interrupts: "Whatever still uses the key stops at once. Search for it in deploy scripts and scheduled jobs first, unless it is already being misused.", undo: "Add the new key, not the old one, for whatever stopped." };

const NOTES: [RegExp, FixNote][] = [
  [/^patch-(?:kernel-restart|restart-due)$/, KERNEL],
  [/^patch-old-copy-running$/, { interrupts: "Each program is away for the seconds its restart takes.", undo: "Nothing to undo." }],
  [/^patch-windows-/, WINDOWS],
  [/^patch-program-attacked$/, { interrupts: "The program closes while it updates.", undo: "Install the older version again from its maker. The flaw is then open again." }],
  [/^patch-(?:paid|none-yet)/, { interrupts: "Removing a package also removes what depends on it. The package manager lists that before it starts.", undo: "Install the package again." }],
  [/^patch-/, PATCH],
  [/^system-/, { interrupts: "Moving to a new version takes planning: settings and programs may need changes.", undo: "Keep the old machine or a full snapshot until the new one has run for a week." }],
  [/^ssh-/, SSH],
  [/^rdp-|^no-lockout$/, { interrupts: "People who connect the old way need the second step, or an up-to-date Remote Desktop app.", undo: "Switch the setting back from the machine itself." }],
  [/^firewall-/, FIREWALL],
  [/^service-open/, PORT],
  [/^(?:smb1-on|net-smb1)$/, SMB],
  [/smb-unsigned$/, { interrupts: "Devices from before 2008 may not know signing. Large copies can be a little slower.", undo: "Switch the requirement off again." }],
  [/^(?:admin-|account-|guest-on)/, ADMIN],
  [/^backup-/, { interrupts: "The backup job itself may lose its access. Run it once by hand afterwards and look at the result.", undo: "Give the old owner back: sudo chown OLDOWNER FOLDER." }],
  [/^share-/, { interrupts: "People who only had access through Everyone lose it.", undo: "Add the group back under the folder's Sharing tab." }],
  [/^(?:leaked-key|cloud-leaked-key)/, LEAK],
  [/^(?:intruder-|program-swapped|odd-preload)/, INTRUDER],
  [/^(?:odd-start-up|program-in-temp)$/, { interrupts: "If it is honest after all, whatever it does stops.", undo: "Switch the entry back on. Turn entries off before you delete them." }],
  [/^antivirus-/, { interrupts: "Scans may slow a busy database or build machine for a while.", undo: "Add back only the one folder that needs it." }],
  [/^cloud-(?:root-key|user-unused)$/, LEAK],
  [/^cloud-(?:root-no-mfa|user-no-mfa)$/, { interrupts: "People need their phone or security key from the next sign-in on. Programs that use access keys notice nothing.", undo: "Remove the device under Security credentials." }],
  [/^net-(?:old-firmware|abandoned-storage)$/, { interrupts: "The device is away while it updates, and some settings may go back to factory ones. Write them down first.", undo: "Most devices can't go back to older firmware." }],
  [/^net-(?:documents|nfs|rsync)/, BOX],
];

export const fixNote = (ruleId: string): FixNote | null => NOTES.find(([re]) => re.test(ruleId))?.[1] ?? null;
