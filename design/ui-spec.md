# UI Specification

Companion to the clickable prototype in [`prototype/index.html`](prototype/index.html) (open it in a browser). When the prototype and this file disagree, **this file wins**; update both.

---

## 1. Principles

1. **The terminal is the hero.** It gets the largest area and keyboard focus by default. Everything else supports it — information you would otherwise type commands to get.
2. **Glanceable, then drillable.** Each section shows a one-line summary in its header (`5.1 / 7.8 GiB`, `1 > 80%`, `17 banned`) so the panel is useful even fully collapsed. Expand for detail; click for action.
3. **Calm by default, loud on problems.** Neutral grays everywhere; color is reserved for state (ok / warn / error / info) and the single teal accent for focus and selection. A failed service is the reddest thing on screen.
4. **Pay only for what you look at.** Hidden panels stop collecting; a collapsed section collects only what its header summary needs (see `collector-protocol.md §5`).
5. **Every number has a unit and an age.** Units: binary (KiB, MiB, GiB) for memory/disk sizes, decimal per second (KB/s, MB/s) for rates, `%` for utilisation. Tabular figures everywhere numbers update.
6. **Show the command.** Anything the app runs on the user's behalf can be revealed ("Read via `sudo -n ufw status verbose`"), and any action that changes the server shows the exact command before running it.
7. **Cheap to draw.** Flat fills, 1 px strokes, radius ≤ 4 px, no gradients, no blur, no animation except the live-dot pulse and a 1 s highlight on new log lines. Everything here maps to plain `egui::Painter` calls.

## 2. Layout

```
┌──────────────────────────── Top bar (38) ──────────────────────────────────┐
│ ◆ SecureWire │ host tabs … [+] │   [ ⌕ Command palette  Ctrl⇧P ]   │ ▯ ▭ ▯ ⚙ │
├───────────┬────────────────────────────────────────────────┬───────────────┤
│           │ terminal tabs                       PTY · ch #  │               │
│  SYSTEM   │                                                 │    WATCH      │
│  (left)   │               TERMINAL (central)                │   (right)     │
│  288 px   │                                                 │   312 px      │
│ 200–480   ├──────────────────── splitter ───────────────────┤  220–520      │
│           │ LOGS · ALERTS · PROCESSES · CONNECTIONS (bottom)│               │
│           │ 248 px, 120 … (window − 200)                    │               │
├───────────┴────────────────────────────────────────────────┴───────────────┤
│ Status bar (24): connection · address · host key · RTT … channels · tiers · overhead · sample age │
└─────────────────────────────────────────────────────────────────────────────┘
```

This follows the original sketch: side panels run full height, the bottom panel lives **only under the terminal**.

### egui construction order (it determines which panel owns the corners)
```rust
// egui 0.36 API — see crates/app/src/app.rs
Panel::top("topbar").exact_size(38.0)                     // 1
Panel::bottom("status").exact_size(24.0)                  // 2
Panel::left("system").resizable(true)
    .default_size(288.0).size_range(200.0..=480.0)        // 3
Panel::right("watch").resizable(true)
    .default_size(312.0).size_range(220.0..=520.0)        // 4
Panel::bottom("dock").resizable(true)
    .default_size(248.0).size_range(120.0..=max)          // 5  (max = window − 200, recomputed each frame)
CentralPanel::no_frame()                                  // 6  terminal
```
Panel visibility, sizes, collapsed sections, active bottom tab and log filters persist per host via eframe persistence.

### Minimum window
1024 × 640. Below 1280 px wide the right panel starts hidden (toggle still works). Below 800 px tall the bottom panel starts hidden.

## 3. Regions

### 3.1 Top bar
| Element | Behaviour |
|---|---|
| Host tabs | One per open host. Status dot = worst current state (green ok · amber warning · red error · gray disconnected). Hover shows `user@host:port` and the reason for the color. Middle-click / × closes (asks if terminals are running). Drag to reorder. |
| `+` | Opens **Connect** dialog. |
| Command palette | Centered in the bar (shifts aside rather than overlap the host tabs). `Ctrl Shift P`. Fuzzy over: actions (restart service, tail file, largest dirs, who's on port, ban IP, new terminal; with ufw: firewall add a rule, allow a port (`443/tcp from 10.0.0.0/24` → rule dialog), block an IP), hosts, services, log sources. Actions that need input open a small parameter prompt in the palette itself. |
| Layout toggles | Left (`Ctrl Shift B`), bottom (`Ctrl Shift J`), right (`Ctrl Shift R`). Teal when visible. |

### 3.2 Left panel — SYSTEM
Header: title, age of last fast sample, pause sampling, collapse all.

| Section | Header summary | Body |
|---|---|---|
| Host | `up 41d 6h` | OS, kernel, hardware (vCPU · RAM · virt), address, public IP (as the server sees it, protocol §4; hidden when unknown), privilege badge (`SUDO -n OK` / `NO SUDO` / `ROOT`). Static — fetched once. |
| CPU | `load 0.42 0.51 0.48`; collapsed: `7% · load 0.42` | Big % (user/sys/iowait/steal breakdown), 2-min sparkline (60 × 2 s), per-core mini bars (grid of 4 columns; > 16 cores → show top 8 busiest + "all cores" toggle). |
| Memory | `5.1 / 7.8 GiB` | RAM bar segmented used / cache, swap bar, legend with values. |
| Disk | Root mount: `12.3 / 40.0 GiB · 31%`. Any mount over 80 %: the fullest one, `/var 91%`, + `1 > 80%` badge | One row per real mount: path, used/total, bar (amber > 80 %, red > 90 %), I/O read/write rates. Click mount → palette action "Largest directories under …". |
| Network | primary interface name; collapsed: `↓ 1.2 KB/s ↑ 820 B/s` (interface on hover) | ↓/↑ rates, dual sparkline (rx filled info-blue, tx teal line), listening ports as chips — **one chip per port** (`22 sshd`), public first, local-only dim, a public port a deny-by-default firewall doesn't allow in amber; at most 12 chips, then `+n`. "All n sockets…" (and any chip) opens the **Listening sockets** dialog. Below: **TUNNELS** — one row per active tunnel: `127.0.0.1:13306 → 3306 mysqld`, copy, open in browser (web ports), close. |
| Sessions | `2 users` | `who` rows: user, tty, from, idle; your own session tagged `YOU`. Footer note linking failed-login count to Security. |

### 3.3 Center — TERMINAL
- Tab strip: one tab per PTY channel on the current host; title = remote window title (OSC 0/2) or `user@host`. `+` opens another PTY **on the same connection**; `Ctrl Shift T` new tab, `Ctrl Shift W` close, `Ctrl Tab` cycle.
- Right of tabs (dim): `PTY cols×rows`, `channel #n`, `TERM`.
- Rendering: monospace grid from `alacritty_terminal`; 256-color + truecolor; bold/italic/underline/inverse; mouse reporting; bracketed paste; selection with copy on `Ctrl Shift C`, paste `Ctrl Shift V` (and right-click menu). Scrollback 10 000 lines (configurable).
- Focus: terminal has focus on launch and after closing any dialog. Focused cursor = teal block; unfocused = hollow gray.
- Shell exit (`exit`, Ctrl D): the tab closes; with no tabs left the area shows "No terminal open · Ctrl Shift T opens one · [New terminal]" (D-032). A lost connection keeps the tabs.
- Disconnect: dim the grid, show an inline banner "Connection lost — reconnecting in 4 s · [Reconnect now]". Scrollback is preserved; a new shell starts after reconnect (we do not pretend the old shell survived). After 3 failed reconnects (server powered off) the host tab closes: the next host becomes active, or the Connect dialog opens saying why (D-039).

### 3.7 Center — FILES tab
- Opened with the folders button right of `+` in the tab strip, `Ctrl Shift E` (toggles between Files and the terminal), the palette, or `--files` on the command line. One Files tab per host, drawn first in the strip; closing it while transfers run keeps it open.
- One pane: the **server's** file system, starting in the login user's home. There is no local pane — this computer is reached through native dialogs and drag and drop (user request, D-036).
- One bar (40 px), icons only (16 px, 30 px hit area, BG3 on hover, tooltips name them), groups split by short LINE2 dividers: **Back · Up · Refresh** | **path field** (flex) | **Upload files** (accent icon) · Upload folders · Download · | New folder · Delete | Show hidden (accent when on). Upload/Download open native pickers on a helper thread, starting in the last local folder used (Downloads at first).
- Path field: BG0, 1 px LINE border (ACC_MID while typing), radius 4, 28 px high. Breadcrumbs at 13 px with 8 px either side of a caret separator; ancestors TX2 (BG3 on hover, full path as tooltip), the current folder TX0. When too long, the root stays and "…" replaces the middle. Click empty space in the field or the pencil at its right end to type a path (Enter goes, Esc cancels).
- Columns: icon, NAME (flex, clipped), SIZE (binary units, right-aligned), MODIFIED (UTC, `YYYY-MM-DD HH:MM`), and when wider than 640 px PERMISSIONS (`rwxr-xr-x`) and OWNER. Click a header to sort, again to reverse (Phosphor caret); folders always first. Rows 24 px via `show_rows`; hover BG2, selected ACC_DIM.
- Selection: click, Ctrl click, Shift click, Ctrl A, arrows; click on empty space clears it. Double-click a folder to open it, a file to download it (folder picker).
- Right-click a row: Open, Download…, Upload files into this folder… (folders), Copy, Cut, Paste, Rename…, Copy path, Open a terminal here (folders), Delete…. Right-click empty space: Upload files…, Upload folders…, New folder…, Paste, Open a terminal here.
- Clipboard: `Ctrl C` / `Ctrl X` put the selection on the browser's clipboard (and the paths on the system clipboard as text); `Ctrl V` pastes into the open folder with `cp` / `mv` on the server. Files copied in Explorer and pasted with `Ctrl V` are uploaded.
- Drag and drop: files or folders dropped from the desktop upload into the open folder, or into the folder row under the pointer (that row lights up ACC_MID). While dragging, an accent outline and a chip "Drop to upload to <path> (SCP)" show the target.
- Name clash dialog: Replace (red; overwrites files, merges folders) · Keep both (accent, default) · Cancel. Destructive server operations go through the Confirm dialog with the exact command.
- Status line (22 px): item count, selection count and size; on the right the clipboard state or a hint about dropping and pasting.
- Transfers strip (bottom, while there are transfers; ≤ 4 rows of 40 px): direction icon, label → destination, bytes / total · rate · current file, 160 px progress bar, cancel ✕; finished rows show ✓ / ⚠ / ✕ with a summary; "Clear finished".

### 3.8 Update dialog
On start the app fetches `releases/latest.json` from the website (D-037). A newer version opens a modal: "SecureWire x.y.z", date, "You have version a.b.c", a "What's new" list, size and how it installs, then **Download** (accent) · Close. Downloading: 6 px progress bar, `x / y MB · n %`, Cancel. Verified: "Download verified" + **Install and restart** (or Open installer) · Later. Errors in red with Retry · Release page · Close.

### 3.4 Bottom dock — LOGS · ALERTS · PROCESSES · CONNECTIONS · TRAFFIC
Tab headers are uppercase labels with count badges (Logs: error count since last viewed; Alerts: active alerts).

**Logs**
- Toolbar: source chips (`all` + one per enabled source, colored swatch; red dot if the source has unseen errors) · sliders button → **Log sources** dialog · level toggles `ERR WARN INFO DEBUG` · regex filter (invalid regex → plain substring, input border turns amber) · follow toggle · clear view.
- Rows: `HH:MM:SS.mmm` · source (colored) · level · message (single line, ellipsized; full text on hover; click row to expand multi-line). Error rows get a faint red tint. New rows highlight for 1 s.
- Scrolling up turns follow off; pressing End or the follow button turns it on.
- Click a row: copy the line, and one submenu per IP address the line mentions (see **IP menu** below).
- Must be virtualized (`ScrollArea::show_rows`) — only visible rows are laid out.

**Alerts** — derived client-side, never from a server agent:
| Rule (defaults, per host overridable) | Severity |
|---|---|
| Watched service `failed` or `inactive` when it should run | error |
| Disk mount > 80 % / > 90 % | warn / error |
| Memory available < 15 % / < 5 % | warn / error |
| CPU > 90 % sustained 60 s | warn |
| Service restarted (`NRestarts` increased) | warn |
| Public listener not covered by a firewall allow rule | warn |
| fail2ban ban rate > N/h | info |
Each alert has contextual buttons (Logs, Restart, Largest dirs, Show rule). Alerts clear automatically when the condition clears; a cleared alert stays greyed in the list for 10 min.

**Processes** — top 25 by CPU. Fixed columns; COMMAND takes the remaining width and truncates (full text on hover), so long command lines never widen the dock. Click the PID: copy PID, Terminate (`kill -TERM`, confirm), Kill (`kill -KILL`, confirm), `top -p` in a new terminal tab.

**Connections** — established TCP (proto, local, peer, state, process). Fetched on tab open + slow tier. Click the peer: Ban it (fail2ban, confirm), Block / Unblock it in the firewall (ufw, confirm), who's on the local port, copy.

**Traffic** — shown when an access-log source exists (nginx/apache `*access*` files). Summary: request count and 2xx/3xx/4xx/5xx chips. Left: **top clients** (IP, requests, 4xx/5xx count, last path), banned IPs dimmed. Right: **recent requests**, newest first (time, IP, status colored by class, method + path; referrer and user agent on hover), filterable to one client. Records are parsed on the net thread (D-033).

**IP menu** (Traffic, log lines): only this client's requests · log lines mentioning it (sets the log filter) · Ban / Unban in the fail2ban jail (`sshd` preferred; confirm) · **Block / Unblock in the firewall** (ufw: `ufw prepend deny from <ip>` / delete that rule; confirm; only when ufw can be edited) · copy.

### 3.5 Right panel — WATCH
Header: refresh all now, collapse all.

| Section | Header summary | Body |
|---|---|---|
| Services | Live switch + `+` | One row per watched unit: click (or right-click) a row for its actions — status dot, name (mono), sub-line `running · 41d` / `failed · exit 1 · 3m ago`, right column memory + pid/tasks. Failed rows have a red-tinted background and sort first. restart / reload / stop or start (confirm), follow its journal in a new tab, **tunnel each TCP port it listens on** (matched by MainPID, or by process name without sudo), status in terminal (types `systemctl status <unit> --no-pager` into the active terminal **without pressing Enter**), stop. Footer: current mode ("Live · state changes pushed by systemd", or "Checked 12s ago · refresh"). |
| Firewall | `UFW ACTIVE` / `NFT` / `INACTIVE` / `NO ACCESS` badge; amber `IPTABLES · ACCEPTS ALL` when active with an accepting default policy (raises an alert too); `+` (add a rule) when ufw can be edited | Default policies; with ufw active, click **Incoming** for a menu: deny / reject / allow by default (allow in red; confirm). **ufw rules** (D-038, protocol §16) in the order ufw checks them ("first match wins"): To, Action (green allow/limit, red deny/reject), From, and a trash button per row (confirm with `ufw delete …`); hover shows the rule as ufw prints it, comment included. Rules SecureWire can't read back safely are dim text with a hint to use a terminal. Footer: **+ Add rule…** · **Disable ufw…** (red) or **Enable ufw…**. ufw installed but off: amber dot "ufw is installed but off" + the kernel's own rules (read-only), then the ufw rules "applied once enabled". No ufw: the kernel rule table, read-only, with a note that rules are changed through ufw. Footer line: "ufw via sudo · re-read when its rules change · read 12s ago". |
| Security | `17 banned` | fail2ban jails with ban counts and rate badges; 24 h failed-login sparkline (48 × 30 min); top offending IPs with `BANNED` badge or a Ban button (confirm). |
| Scheduled | `9 timers` | systemd timers (next/last run). Collapsed by default; collected only when expanded. |
| Crons | `3 jobs` + `+` | One block per crontab (`CRONTAB · deploy`, and `CRONTAB · root` with sudo): schedule (mono, dim) and command per row; disabled jobs dim with `off`. Click a row: Edit… · Disable/Enable · Run now in terminal (typed, not run) · Delete… (red). **+ Add job…** opens the cron dialog (crontab, schedule with presets 5 min / hourly / daily / at boot, command). Every change goes through the confirm dialog with the exact command (protocol §17). Collapsed by default; collected only when expanded. |
| Startup | `4 items` | What starts at boot or login besides services: desktop autostart entries (name; `login` or `login · all users`), `/etc/rc.local` (its commands; `boot`), `@reboot` cron jobs (with the crontab's user). Disabled rows dim with `off`. Click: Disable/Enable · Delete… (autostart files; @reboot jobs) · Edit… (@reboot). Collapsed by default; shares the `cron` section with Crons. |

### 3.6 Status bar (left → right)
`🔒 user@host` (teal block, click → host menu: disconnect, reconnect, copy address) · `ip:port` · host-key state (`ed25519 · known host` / amber `new key` / red `KEY MISMATCH`) · `RTT n ms` (from collector `PING`) · sudo mode (`root` / `sudo (nopasswd)` / `sudo ✓` / amber `no sudo` → click to enter password, menu has "Forget sudo password") · spacer · `1 connection · n channels` (hover lists channels) · `tiers 2s · 10s · 60s` (click → settings) · `overhead ↓ x KB/s` (monitoring bytes only) · `sample n.ns ago` (turns amber if > 3 × fast tier).

## 4. Dialogs (egui `Window`, modal, centered, 640 px wide)

All dialogs: title bar with icon + title + host name, × close, body, footer with "Saved per host in hosts.toml" hint left, Cancel + primary right. `Esc` cancels, `Enter` confirms when focus isn't in a multiline field.

1. **Connect / Hosts** — list of saved hosts (status, `user@host`, auth method, Connect button); "New host" form: name, host, port, user, auth (`ssh-agent` · `Key file` · `Password` — prompted each time, never saved), jump host; footer button "Import ~/.ssh/config".
2. **Log sources** — discovered sources (journal units + readable files), each a toggle row with path and badges `JOURNAL` / `FILE` / `SUDO`; custom file path field; initial backlog (50/200/1000); memory cap (2k/10k/50k lines).
3. **Watched services** — filterable unit list with checkbox + current state badge; mode segmented control `Live (event-driven)` · `Poll every 30s` · `Manual`, with a cost explanation that changes with the selection.
4. **Host key** (blocking, first connect or mismatch) — fingerprint `SHA256:…`, key type, "Trust and remember" / "Connect once" / "Cancel". On mismatch: red, no trust option unless the user types the host name to confirm.
5. **Sudo password** (after login, only when the user isn't root and `sudo -n` fails) — "Some panels (firewall, fail2ban, root-only logs) and service actions need sudo on *host*." Masked field, Enter = verify, "Skip" = continue without. Wrong password: inline error, attempts left. Footer note: "Kept in memory for this session only — never saved." Re-open later by clicking the sudo item in the status bar.
6. **Confirm action** — exact command in a mono block, target host name in the title, primary button labelled with the verb ("Restart nginx"), destructive ones in error color. Firewall changes add a dim note (e.g. "ufw is off: the change applies once ufw is enabled") and, when the change could stop new SSH connections from this client getting in, a red-tinted warning box (protocol §16).
   Read-only actions (largest directories, who's on port) skip the confirmation; their output opens in an **output window** (exit status, copy, close). A destructive action with no output just shows a toast.
8. **Listening sockets** (840 px) — filterable table: proto, address, port, process (pid on hover), exposure (`public` / `local only`), firewall (`open` / `allowed` / `blocked` / `no firewall`), and per row **Tunnel** (TCP only), **Who**, and **Allow** for a public port ufw blocks (or while ufw is off) → Firewall rule dialog pre-filled. Footer: "Tunnels listen on 127.0.0.1 only and ride this host's SSH connection."
9. **Firewall rule** (560 px) — Action chips Allow (green) · Deny · Reject · Limit (red/green as they admit); Port (mono, "443 · 80,443 · 6000:6007 · empty = all") with tcp / udp / any chips; From (mono, "Anywhere · 203.0.113.5 · 10.0.0.0/24") with a "my address" link (the client address the server sees); Comment; "Put it first" checkbox (`ufw prepend`) and a faint line on first-match order. Below, live: the exact command in a mono block and the exact command line, or what is wrong with the fields (faint while the form is empty, amber after). Notes and the lockout warning as in the Confirm dialog. The primary button is the verb ("Allow 443/tcp", "Deny from 203.0.113.5"), accent, or error color when there is a lockout warning; it runs the command directly — this dialog is the confirmation. Opened from the Firewall section, the sockets table, and the palette.
7. **Settings** — *not built; the top-bar cog was removed until it exists.* Planned tabs: General (theme, UI scale, fonts), Collection (tier intervals, focus throttling on/off), Alerts (thresholds), Terminal (scrollback, font size, cursor style, copy-on-select), Keys.

## 5. States

| State | Treatment |
|---|---|
| Connecting | Host tab dot pulses gray; panels show skeleton rows (flat `bg-3` bars, no shimmer); terminal shows "Connecting to host… / Authenticating… / Opening channels…" lines. |
| Auth failure | Inline error in terminal area with the server's method list and a "Change auth" button. |
| Reconnecting | All values stay but dim to 60 % opacity; status bar shows countdown; host dot amber. |
| Section unavailable | Body replaced by one dim line: "ufw not installed" / "needs sudo · [Enter password]" + "Why?" tooltip. Header summary shows `—`. |
| Stale data | Any value older than 3 × its tier shows its age in amber in the section header. |
| Empty | Services with nothing watched: "No services watched · [Choose services]". Logs with no sources: same pattern. |

## 6. Keyboard map

| Keys | Action |
|---|---|
| `Ctrl Shift P` | Command palette |
| `Ctrl Shift B` / `Ctrl Shift R` / `Ctrl Shift J` | Toggle left / right / bottom panel |
| `Ctrl Shift T` / `Ctrl Shift W` | New / close terminal tab |
| `Ctrl Shift E` | Files tab (open, or switch between it and the terminal) |
| In the Files tab | `Ctrl C` / `Ctrl X` / `Ctrl V` copy / cut / paste files, `Del` delete, `F2` rename, `F5` refresh the pane, `Backspace` up, `Enter` open, `Ctrl A` select all, arrows move |
| `Ctrl Tab` / `Ctrl Shift Tab` | Next / previous terminal tab |
| `Ctrl 1…9` | Switch host tab |
| `Ctrl Shift L` | Focus logs filter |
| `Ctrl Shift C` / `Ctrl V` or `Ctrl Shift V` | Copy / paste in terminal. Plain `Ctrl C` copies only while a selection exists, otherwise it sends SIGINT. |
| `Shift PageUp` / `Shift PageDown` | Scroll terminal history |
| `F5` | Refresh all sections now — only when the terminal does **not** have focus (htop and mc use F5) |
| `Esc` | Close dialog / palette; return focus to terminal |

The terminal swallows all other keys while focused (so `Ctrl B` for tmux, `Ctrl C`, `Ctrl D`, `Ctrl R`, `Ctrl K` etc. reach the shell). App shortcuts use `Ctrl Shift` for that reason (D-018) and are the only ones intercepted. The prototype still shows the older single-Ctrl shortcuts; this table wins.

## 7. Prototype coverage

| Feature | In prototype |
|---|---|
| Full layout, resizable splitters, panel toggles + shortcuts | ✓ |
| Live-updating sparklines, per-core bars, status bar ticking | ✓ (fake data) |
| Services list, live switch, hover actions, failed state | ✓ |
| Logs: source chips, level filters, regex filter, follow | ✓ (fake stream) |
| Alerts / Processes / Connections tabs | ✓ static |
| Log sources, Watched services, Connect dialogs | ✓ |
| Command palette | ✓ (no parameter prompts) |
| Mock terminal (try `help`, `free -h`, `systemctl restart redis-server`) | ✓ |
| Host key dialog, Confirm dialog, Settings, connecting/reconnecting states | spec only |
