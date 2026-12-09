# Decision Log

Short records of choices that shape the code. Add a new entry instead of editing an accepted one; mark superseded entries.

Format: **context → decision → consequences**.

---

### D-001 · UI toolkit: egui via eframe, `glow` renderer
- **Context:** Requirement is Rust + egui, low resource use, fast startup.
- **Decision:** `eframe` with the `glow` (OpenGL) backend, not `wgpu`. Reactive repaint mode (no continuous redraw).
- **Consequences:** Smaller binary and lower idle GPU/RAM than wgpu. All repaint must be requested explicitly when data arrives (`ctx.request_repaint()` from the net thread, throttled). If a platform lacks GL, revisit.

### D-002 · One SSH connection, many channels
- **Context:** The user wants "a stream of all this info from a single connection".
- **Decision:** Exactly one transport per host. Terminal tabs, collector, log tails and actions are separate SSH channels on it (`russh`).
- **Consequences:** One handshake, one auth, one `who` entry; channels are cheap (1 RTT to open). Must respect `MaxSessions` (default 10) — see protocol §1.

### D-003 · Agentless shell collector, not a deployed binary agent
- **Context:** A Rust agent on the server would be most efficient but requires upload, arch matching, updates, and trust.
- **Decision:** A small bash script sent as the exec command; it streams framed raw text. Nothing is written to the server.
- **Consequences:** Works on any Linux with bash + procfs. Slight per-sample overhead (bash builtins, ~zero forks on the fast tier). A binary agent can be added later behind the same frame protocol if needed.

### D-004 · Raw data over the wire, parsing in Rust
- **Decision:** The collector sends unprocessed `/proc` and command output; rates, percentages and deltas are computed client-side.
- **Consequences:** Remote script stays tiny and dumb; parsers are pure functions in `crates/core`, tested against captured fixtures from real distros. Bandwidth is slightly higher than pre-computed numbers (still < 1 KB/s).

### D-005 · Tiered, visibility-driven sampling
- **Decision:** Three tiers (fast 2 s / medium 10 s / slow 60 s) plus per-section on/off. Collapsed sections, hidden panels, unfocused or minimized windows reduce or stop collection via control commands on the collector's stdin.
- **Consequences:** The UI must report section visibility to the net layer every time it changes. "Data age" must be visible because some data is intentionally old.

### D-006 · Service status: Live (event) / Poll / Manual
- **Context:** The user called constant live status "overkill" but wants the option.
- **Decision:** Per-host mode. *Live* is event-driven (systemd's own journal messages about the watched units trigger one `systemctl show`), not a fast poll. *Poll* = batched `systemctl show` every 30 s. *Manual* = only on refresh/expand.
- **Consequences:** Live costs almost nothing when nothing changes. Requires journal read access; otherwise degrades to Poll 5 s with a visible badge.

### D-007 · Logs: one channel per backend
- **Decision:** All journal units in one `journalctl -f -o json` channel; all readable files in one `tail -F` channel; root-only files in one `sudo -n tail -F` channel.
- **Consequences:** At most 3 log channels regardless of source count. Changing sources restarts the affected channel. Journal resume by cursor makes reconnects lossless.

### D-008 · Fixed IDE layout with built-in egui panels (no docking crate in v1)
- **Context:** `egui_dock` / `egui_tiles` allow arbitrary docking but add weight and complexity.
- **Decision:** Fixed regions (left, right, bottom-under-terminal, central) using `SidePanel` / `TopBottomPanel`, resizable and toggleable. Sections inside panels are collapsible.
- **Consequences:** Users can't drag sections between panels in v1. Revisit with `egui_tiles` if users ask for custom arrangements.

### D-009 · Dark theme only in v1
- **Decision:** Ship one dark theme from tokens; all colors go through `theme.rs`.
- **Consequences:** Light theme later is a token table, not a refactor.

### D-010 · Icons: Phosphor
- **Decision:** `egui-phosphor` (regular weight; fill for status icons). The prototype uses the same set via `@phosphor-icons/web`, so names map 1:1.

### D-011 · Fonts: Inter + JetBrains Mono, embedded and subsetted
- **Decision:** Inter for UI, JetBrains Mono for terminal, logs, tables and anything numeric that must align.
- **Consequences:** ~300–400 KB added to the binary after subsetting. Both are OFL-licensed; include license files.

### D-012 · Terminal emulation: `alacritty_terminal`
- **Context:** Options: `vt100` (simple), `alacritty_terminal` (complete, maintained), `wezterm-term` (heavy).
- **Decision:** `alacritty_terminal::Term` for parsing and grid state; our own egui renderer (row-run galleys, damage-tracked). `egui_term` is a useful reference implementation.
- **Consequences:** Full xterm compatibility (htop, vim, tmux work). Parsing runs on the net thread; the UI locks the grid briefly per frame.

### D-013 · No secrets at rest
- **Decision:** Never store passwords or key passphrases. Prefer ssh-agent (Windows OpenSSH agent pipe, Pageant, `SSH_AUTH_SOCK`), then key files with passphrase prompt. Optional OS keyring (`keyring` crate) for key passphrases only, opt-in, off by default.
- **Consequences:** Password hosts prompt on every connect.

### D-014 · Privilege: `sudo -n` only — **superseded by D-017**
- **Decision:** Root-only reads (firewall, fail2ban, some logs, process names in `ss`) use `sudo -n`. The app never asks for or forwards a sudo password in v1.
- **Consequences:** Users wanting these features configure NOPASSWD for specific read commands (docs will give a minimal sudoers snippet) or connect as root. Unavailable features show "needs sudo" rather than failing silently.

### D-015 · Host key verification is mandatory
- **Decision:** Check against `~/.ssh/known_hosts` (and our own known-hosts file). Unknown → TOFU dialog with SHA256 fingerprint. Mismatch → hard stop, no one-click override.

### D-016 · Threading: UI thread + one current-thread tokio runtime
- **Decision:** egui on the main thread; one background thread running a `current_thread` tokio runtime for all hosts' SSH I/O and parsing. Message passing both ways; no shared mutable app state except the terminal grid (`Arc<FairMutex<Term>>`).
- **Consequences:** Two OS threads total at idle. If parsing ever shows up in profiles, move it to a small blocking pool, not the UI thread.

### D-017 · Privilege: sudo password asked once per session, kept in memory
- **Context:** Requiring NOPASSWD sudoers entries is friction; the user wants to type the sudo password once when the session starts and have it apply to every privileged command the app runs.
- **Decision:** After login, the probe checks `id -u` and `sudo -n true`. Root → no sudo. NOPASSWD works → use `sudo -n`. Otherwise show the **Sudo password** prompt (skippable). The password is verified once (`sudo -S -k -p "" true`), then held in client memory for the lifetime of the host session (survives reconnects, cleared when the host tab closes or on "Forget sudo password"). Every privileged command the app runs uses `sudo -S -p ""` and receives the password as the **first line of its stdin** — never in argv, never in an environment variable, never in a file. Details: `collector-protocol.md §9`.
- **Consequences:** Firewall, fail2ban, root-only logs and service actions work without sudoers changes. The password lives in memory as a `secrecy`/`zeroize` type, is never logged or persisted, and is never typed into the user's terminal tabs (the terminal stays the user's; their own `sudo` there prompts as usual). Wrong password: up to 3 attempts, then privileged features show "sudo not authorised" until retried from the status bar (avoids PAM faillock lockouts). Hosts with `Defaults requiretty` need a PTY for sudo — detected in the probe and handled by running privileged commands on a PTY channel.

### D-018 · App shortcuts use Ctrl+Shift
- **Context:** The mock used `Ctrl B` / `Ctrl J` / `Ctrl K`. In a terminal those belong to the shell: `Ctrl B` is the tmux prefix, `Ctrl K`/`Ctrl J` are readline keys.
- **Decision:** App shortcuts are `Ctrl Shift P` (palette), `Ctrl Shift B/R/J` (panels), `Ctrl Shift T/W` (tabs), `Ctrl Tab`. `F5` refreshes only when the terminal is not focused. Everything else goes to the shell.
- **Consequences:** ui-spec §6 updated; the HTML prototype keeps the old labels.

### D-019 · Terminal: steady cursor, no remote clipboard, paste is sanitised
- **Decision:** No cursor blink (zero repaints while idle). OSC 52 clipboard reads/writes from the remote are ignored. Pasted text has ESC stripped and is wrapped in bracketed-paste markers when the app asked for them. Plain `Ctrl C` copies only while a selection exists, otherwise sends SIGINT; `Ctrl V` pastes.
- **Consequences:** `Ctrl V` (literal-next) can't be sent to the shell. Bold renders as bright color (no bold monospace font loaded yet).

### D-020 · SSH tested against an in-process server
- **Context:** No local sshd, Docker or WSL on the dev machine; tests must not need a VPS.
- **Decision:** `crates/ssh/tests/support` runs a russh server with a fake shell; its host and client keys are generated per test run (no private keys in the repo; `dev_sshd` keeps a stable set in `target/dev-sshd-keys`). The integration tests drive the real actor through it: TOFU, known/changed keys, password, key file (plain + encrypted), slow host-key answer, PTY sizing, exit status, dropped connection + reconnect. `examples/dev_sshd.rs` exposes the same server on 127.0.0.1:2222 for manual GUI testing.
- **Consequences:** Real-shell behaviour (vim, htop, tmux) still needs a manual check on a real Linux host.

### D-021 · Host-key prompts don't count against the connect timeout
- **Decision:** The TCP connect is bounded by `connect_timeout` (15 s). The SSH handshake uses an idle deadline that re-arms while a host-key prompt is open and for `connect_timeout` after it closes. A late answer to an abandoned prompt is discarded and can never approve a later key. Each PTY channel has a generation number, so a reader from a dropped connection can't close the tab's new shell.

### D-022 · Collector travels on stdin (`bash -s`), not as a quoted argument
- **Context:** D-003 planned `exec bash -c '<script>'`, which depends on the remote login shell's quoting rules (fish and csh differ) and puts the whole script in `ps`.
- **Decision:** `exec bash -s securewire-collector F M S`, script streamed on stdin. bash executes it command by command, so lines written after its final `main "$@"` arrive in `main` as control commands. The probe uses `exec sh -s` the same way.
- **Consequences:** The script must end with the `main` call (unit test). The "no single quotes" rule is gone. Supersedes the transport detail of D-003.

### D-023 · The collector doesn't get the sudo password until a section needs it
- **Decision:** M2's sections need no privilege, so the password is verified and held by the actor but never sent to the collector. M3 (firewall, fail2ban) will pass it as the first stdin line (protocol §9).

### D-024 · Coalesce collector packets before waking the UI
- **Context:** Measured ~2.5 repaints/s with a 2 s tier — bash writes each section as a separate SSH packet, one wake each. Client CPU 1.15 %.
- **Decision:** The reader collects packets arriving within 30 ms and emits them as one batch. Result: ~1.3 repaints/s, client CPU 0.78 % with live metrics (budget < 1 %).

### D-025 · Privileged reads accept sudo's log lines, but keep them few
- *Superseded by D-029 (M5).*
- **Context:** Every `sudo` call is logged on the server. Reading the firewall and fail2ban every 60 s therefore adds log lines.
- **Decision:** One sudo call per section per tick (fail2ban jails batched into one `sudo sh -c`), only while the section is open; `ports` never uses sudo (process names only as root); `auth` uses sudo only when the journal isn't readable, every 5 minutes.
- **Consequences:** ≈ 2 sudo log lines per minute with Firewall and Security open. Documented in the protocol (§11).

### D-026 · Live service status = journal match on PID 1's messages about the units
- **Decision:** `journalctl -f -n 0 _PID=1 UNIT=…` on its own channel; output only triggers `NOW svc`, it isn't parsed. Without journal access and without sudo it degrades to a 5 s poll, shown in the UI.

### D-027 · Dialog windows: fixed width, height follows content
- **Context:** `Window::fixed_size` locked the height at the first frame, when lists were still loading; the list then showed two rows. Found during the M4 GUI check.
- **Decision:** dialogs use `min_width = max_width = width` and auto height.

### D-028 · Test SSH server owns its processes
- **Context:** `tail -F` / `journalctl -f` stubs outlived the tests and kept cargo's output pipe open, hanging `cargo test`.
- **Decision:** the in-process server records every process it starts and kills each tree when the connection ends and when the server is dropped (end of each test).

### D-029 · One sudo per session for the collector
- **Context:** On a real host (M5, Ubuntu 26.04 with sudo-rs) every privileged section called `sudo` each tick, and each call wrote three auth-log lines (the command, PAM session open and close). That flooded the very log users read for intrusions, and PAM made each call cost CPU.
- **Decision:** With privilege the client launches the whole collector under one sudo: `exec sudo -S -p "" -- bash -s securewire-collector … root`, password line first on stdin, then the script. `sudo_run` in the script just runs the command (root) or refuses (none). The NOPASSWD path is `sudo -n`.
- **Consequences:** One auth-log entry per collector start. The collector process runs as root. It is our own read-only script, fed only by the client, and sudo was already granted for these exact reads. A wrong or changed password means the collector exits at once ("Live metrics stopped") instead of reporting per-section errors. Relies on `sudo -S` reading the password unbuffered, which holds for sudo and sudo-rs and was verified on the real host.

### D-030 · Re-ask fail2ban only when its database changed
- **Context:** `fail2ban-client` is Python. One refresh (status plus one call per jail) measured ~400 ms CPU, the largest single cost in the collector.
- **Decision:** `f2b` re-runs only when `/var/lib/fail2ban/fail2ban.sqlite3` is newer than the last read (`find -newermt`, one cheap fork), on `NOW` (e.g. after a ban action), or every 10 minutes. Otherwise it repeats the last frame (`SAME`).
- **Consequences:** Bans show up within one slow tick. "Currently failed" counts can be up to 10 minutes old when fail2ban keeps them only in memory. The 24 h failed-login chart comes from the `auth` section anyway.

### D-031 · Tunnels are direct-tcpip channels on the same connection, bound to 127.0.0.1
- **Decision:** One-click tunnels listen on 127.0.0.1 only and carry each local connection as a `direct-tcpip` channel on the host's existing SSH connection. This is the same mechanism as ProxyJump. The target address comes from `ss` and must be an IP literal. Tunnels survive reconnects by using whichever session is current per connection.
- **Consequences:** Still one TCP connection per host (non-negotiable 1). Nothing on the server changes. Other machines on the LAN can't use a tunnel. UDP can't be tunnelled.

### D-032 · An exited shell closes its tab
- **Context:** Typing `exit` left a dead tab that said "press Enter to start a new one" (reported by the user).
- **Decision:** When the shell's channel ends, its tab closes (and the actor forgets the PTY, so a reconnect won't reopen it). With no tabs left, the terminal area shows "No terminal open" with a New terminal button. A lost *connection* is different: tabs stay and reopen on reconnect.

### D-033 · Access logs are parsed on the net thread
- **Decision:** For file sources whose name contains "access", the log channel also parses each line as an nginx/apache common or combined record (`core::logs::parse_access`) and sends `EventKind::Access` batches. The UI only aggregates them (per IP, per status class, last 2000 requests) for the Traffic tab.
- **Consequences:** No parsing in `update()` (non-negotiable 4). An access log has to be added as a log source before the Traffic tab appears.

### D-034 · Collector CPU budget is 0.5 % of one core
- **Context:** The M0 budget of < 0.1 % was a guess. On a real 2-vCPU VM (M5/M6) the collector costs 0.28 % in steady state with Live services and 0.47 % with 10 s polling. The 2 s fast tier (cpu, mem, net, disk I/O; no forks) alone is ~0.23 %: it is bash waking up and reading four `/proc` files. Meeting 0.1 % would mean a ~5 s fast tier, and the live charts would feel sluggish.
- **Decision:** Keep the 2 s fast tier. The budget becomes < 0.5 % of one core in steady state with the default sections visible. Unfocused and minimized windows still slow collection down (protocol §5), so a background SecureWire costs much less.
- **Consequences:** M6's perf pass is met. A section that pushes the steady state above 0.5 % needs its own tier or gate (as fail2ban got in D-030).

### D-035 · Packaging: Inno Setup on Windows, AppImage + .deb on Linux, .dmg on macOS
- **Decision:** The release workflow builds a portable zip and an Inno Setup installer for Windows (per-user by default, no admin needed; `packaging/windows/securewire.iss`), a tar.gz, .deb and AppImage for Linux, and a tar.gz plus a .dmg holding `SecureWire.app` for macOS. The version comes from the workspace `Cargo.toml`, and a tag must match it. The logo (`packaging/icons/securewire.svg`, plus a simpler variant for ≤ 32 px) is rendered to PNGs and a multi-size .ico that are committed; `build.rs` embeds the .ico and version info in the Windows exe.
- **Consequences:** No MSI: Inno Setup was already in use on the maintainer's machine and needs no WiX toolchain. The macOS app is ad-hoc signed, not notarized, so the first launch needs right-click → Open. Packages are not code-signed on Windows either (SmartScreen may warn).

### D-036 · Files tab: plain commands on the server, SCP to and from this computer, all on the one connection
- **Context:** The user wanted a themed file explorer to browse, upload and download, where copy/paste on the server uses normal commands and moving files to or from their own machine is an SCP transfer. A first version had a local pane next to the server pane; the user asked for one pane only, with native dialogs for Upload (pick files) and Download (pick a folder), and drag and drop.
- **Decision:** One server pane. Listings are `ls.sh` on an exec channel; copy/move/rename/mkdir/delete are `Action::Files` templates run as the login user (never sudo, and the sudo password never goes to their stdin); transfers speak the SCP protocol over `scp -t` / `scp -f` exec channels (no `scp`/`ssh` binary on the client, non-negotiable 1). Upload and Download use native dialogs (`rfd`) on a helper thread, which also reads the target folder's names for the clash check, so `update()` does no I/O. Drops from the desktop upload into the open folder or the folder row under the pointer. Removing or replacing data asks first with the exact command; new names don't.
- **Consequences:** The server needs the `scp` binary (OpenSSH ships it; BusyBox/Dropbear hosts may not); SFTP-only servers are not supported yet. No resume after a reconnect. Dragging files *out* of the app onto the desktop, or pasting server files into Explorer, is not supported (both need a delayed-render COM data object); Download covers it. On Windows, `Ctrl V` with only files on the clipboard gives egui no event, so the tab watches the V key (`GetAsyncKeyState`) while it has focus.

### D-037 · Update checker reads a feed on the website; downloads are SHA-256 checked
- **Decision:** On every start (release builds; not in `--demo`; `SW_NO_UPDATE_CHECK` turns it off, `SW_UPDATE_URL` points elsewhere) a helper thread fetches `https://securewire-app.pages.dev/releases/latest.json` with ureq (rustls on ring, HTTPS only). The feed has version, date, notes and, per platform, the direct GitHub release URL, SHA-256 and size; the release workflow generates it (`packaging/latest-json.py`) and it is deployed to the site **after** the release is published. The download streams to the cache dir (`.../updates/`); size and hash must match before anything runs. Windows: an Inno-installed copy runs the installer with `/SILENT ... /RELAUNCH=1` and exits; the installer starts SecureWire again, and every start deletes `updates/` (retrying while the installer still holds its file). A portable copy opens the installer normally. AppImage: replaced in place and restarted. macOS: the .dmg is opened. .deb / tar.gz: the release page opens.
- **Consequences:** One small HTTPS request per start to our own site, no identifiers sent (user agent `SecureWire/<version>`). A third thread exists for a few seconds at start (and during a download). The binary grows by the TLS stack. Packages are still unsigned, so the hash in the feed is the integrity check; the feed itself rests on HTTPS to Cloudflare Pages.

### D-038 · Firewall rules are managed through ufw, rebuilt from parsed parts, with an SSH lockout check
- **Context:** The user wants to allow and deny traffic from the app. Until now the Firewall section was read-only ("editing firewall rules" was out of scope for v1). Hosts run ufw (most Debian/Ubuntu VPS), firewalld, raw nftables or iptables, often with Docker's chains next to them.
- **Decision:** Edit rules only through **ufw**. Raw nftables/iptables stay read-only: their rules need table/chain/handle knowledge, aren't persistent by themselves and are often owned by another tool (firewalld, Docker), so editing them from here would be fragile. The collector adds `ufw show added` (one command line per user rule, IPv4/IPv6 twins merged, in the order ufw checks them) and the policy lines of `/etc/default/ufw` to the `fw` frame; an inactive ufw rides along after the kernel firewall's output so a fresh server can be set up before ufw is enabled. Each line is parsed into a `core::firewall::UfwRule` of validated parts (addresses parsed as IPs/CIDRs, ports, protocols, interface and app names checked; anything else → the row is shown read-only). Every command — `ufw [prepend] allow …`, `ufw delete …`, `ufw --force enable`, `ufw disable`, `ufw default … incoming` — is rebuilt from those parts with `shell_quote`; server text never goes back into a command. Delete is by rule (not by number), so a stale list can't delete the wrong rule; ufw matches a rule without its comment. "Block IP" uses `prepend`, because a deny below an allow for the same port never matches. Before a change runs, the app checks with the rules it knows whether a new SSH connection from this client (`$SSH_CONNECTION` from the probe) to sshd's port would still surely get in; if a change takes that away, the dialog says so in red. Enabling ufw while no rule surely admits SSH runs `ufw allow <port>/tcp && ufw --force enable`. ufw is Python (~0.1 s CPU per call), so like fail2ban (D-030) it is re-read only when its files change, on `NOW` (after every firewall action), or every 10 minutes.
- **Consequences:** Hosts without ufw can't be edited from the app (firewalld is not supported yet). The lockout check is conservative: rules it can't evaluate (interfaces, destination addresses, app profiles other than OpenSSH, unparsed lines) never count as letting SSH in, so it may warn when the connection would in fact survive. The existing connection survives any ufw change (ufw keeps established connections). ufw changes made in a terminal show up within one slow tick. Every generated command was run through ufw 0.36.2: each added exactly the rule ufw printed and each delete removed it.

### D-039 · A lost host is closed after 3 failed reconnects
- **Context:** After `poweroff` or a dead server the tab stayed on "Connecting… · Disconnected" forever, retrying in the background.
- **Decision:** Once a session that worked is lost, the actor retries with the usual backoff (1, 2, 4 s); the third failed connect ends it with `EventKind::Gone`. The app closes that host tab like the user would: the next host becomes active, or with no host left the Connect dialog opens with the reason. Host-key refusals, auth failures and a first connect that never worked still wait for the user (they need a decision, not a retry). A drop that reconnects within the three tries changes nothing.
- **Consequences:** A server that reboots slowly (> ~10 s to accept SSH again) closes its tab; reconnecting is one click in the Connect dialog (saved hosts are kept). Scrollback of that host is lost with the tab.

### D-040 · Crons and startup entries: one section, whole-crontab writes guarded by a compare
- **Context:** The user wants to manage cron jobs (add, edit, delete) and see/disable programs started at boot or login that are not services.
- **Decision:** One collector section, `cron` (protocol §17), feeds both the Crons and Startup sections (crontab `@reboot` jobs appear in both). The crontab left the `timers` frame. A crontab is changed by writing it back whole with `crontab -`, only if `crontab -l` still prints exactly what the client last read; both texts are single-quoted, never interpreted. Disabling a job comments it out with a fixed `# disabled: ` prefix, so ordinary comments (Debian's template has a commented example job) are never taken for jobs. Startup covers desktop autostart (`/etc/xdg/autostart`, `~/.config/autostart`; disabled per user with `Hidden=true`, the freedesktop way), `/etc/rc.local` (disabled with `chmod -x`) and `@reboot` jobs. The login user's things change as that user; root's crontab, system autostart files and rc.local need sudo.
- **Consequences:** `/etc/crontab` and `/etc/cron.d/*` are not shown or edited (system packages own them). Other users' crontabs are not listed. The confirm dialog shows the whole crontab twice (old and new) inside the command — long for big crontabs, but exact. A `%` in a command keeps cron's meaning (newline) — the dialog says so.


### D-041 · Windows servers: a PowerShell collector that speaks the Linux frame formats
- **Context:** The user connects to Windows hosts (Windows OpenSSH server). The terminal works, but every panel stayed empty ("bash is not installed"). They asked for full parity: metrics, services, Event Log, Windows Firewall, Files.
- **Decision:** Same rules as Linux: one connection, nothing written on the server. Windows PowerShell 5.1 (on every Windows since 10/2016) runs scripts streamed on stdin through a short `-EncodedCommand` bootstrap that works under cmd.exe, PowerShell or a POSIX default shell (protocol §18). The Windows collector prints the **Linux payload formats** (`/proc/stat`-like cpu, meminfo, `/proc/net/dev`, df, ps, `systemctl show`, ss …), so the decoder, pipeline, trackers, alerts and UI are reused unchanged; only the firewall gets its own `backend windows` body, parsed into the ufw model (block rules first, so first-match equals Windows' "block wins"). The platform is decided by the probe: the POSIX probe runs first; the PowerShell probe only if that fails or reports a MINGW/MSYS/Cygwin `uname`, and it answers only when `[Environment]::OSVersion.Platform` is `Win32NT`. Every Windows command is built in `core::windows` (tests assert none contains a Linux command). An elevated administrator is "root"; there is no sudo flow. The detected platform is saved per host (`platform` in hosts.toml) and shown as a logo on the welcome screen.
- **Consequences:** Cheap APIs only (performance counters, cached NetworkInterface objects, one `netstat -ano` per slow tick, COM for firewall and tasks); `Get-NetTCPConnection`/CIM are too slow for polling. Services poll every 10 s instead of Live. Not on Windows: fail2ban, crons and startup entries (shown as "Linux only"), reload service, ban IP, user names in the process list. Event logs do not resume by cursor after a reconnect (no backlog instead). Reject and Limit firewall rules don't exist on Windows and are refused.
