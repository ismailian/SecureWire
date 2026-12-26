# Changelog

Each release's bullet lines become the "What's new" list in the app's update dialog
(`packaging/latest-json.py` → `site/releases/latest.json`). Keep them short.

## 1.4.1 — 2026-12-26

- Collapsed sections in the left panel show live usage: CPU %, disk space and network rates.
- Fixed: memory and session numbers froze while their section was collapsed.
- Fixed: Paste in the terminal's right-click menu works.

## 1.4.0 — 2026-12-09

- Windows servers: live metrics, services, Event Log, Windows Firewall rules, Files tab and actions over the same SSH connection (Windows PowerShell; nothing installed on the server).
- The welcome screen shows a Windows or Linux logo next to each saved host, learned on its first session.

## 1.3.1 — 2026-12-08

- The server's public IP is shown under its address in the Host section.
- Fixed: the Security section's text overlapped its header when no security tool was installed.
- Fixed: a gap before the first host tab in the top bar.

## 1.3.0 — 2026-12-06

- Crons section: see, add, edit, disable and delete cron jobs (yours, and root's with sudo).
- Startup section: autostart programs, /etc/rc.local and @reboot jobs, each can be disabled or deleted.
- A server that is powered off or gone is closed after 3 failed reconnects; the next host opens, or the Connect dialog.
- Transfers in the Files tab are easier to read: more room per row.

## 1.2.0 — 2026-11-29

- Manage the firewall (ufw): allow, deny, reject or rate-limit a port or an address, delete rules, enable or disable ufw, and pick the default for incoming connections.
- Block or unblock an IP in the firewall from the Traffic, Logs and Connections menus; allow a blocked port from the Listening sockets table.
- SecureWire warns before a change that could lock SSH out, and allows SSH first when it enables ufw.

## 1.1.1 — 2026-11-25

- Cleaner top bar: the command palette sits in the middle; the logo, the name and the Settings cog that did nothing are gone.

## 1.1.0 — 2026-11-24

- Files tab (Ctrl Shift E): browse the server; copy, cut, paste, rename, create and delete files and folders there.
- Upload and download over SCP on the same SSH connection: pick files or a folder, drag files in from the desktop, or paste files copied in Explorer.
- Update checker: SecureWire tells you when a new version is out, downloads it, checks its SHA-256 and installs it.

## 1.0.0 — 2026-11-16

- First release: terminal, live system, services, firewall, security and log panels over one SSH connection.
- Command palette, server actions with confirmation, tunnels, ~/.ssh/config import and jump hosts.
