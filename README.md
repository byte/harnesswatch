# HarnessWatch

HarnessWatch shows public network connections from Claude, Codex and ChatGPT, Amp CLI, Google Antigravity, OpenCode CLI, Cursor and Grok. The foreground observer makes no network requests of its own and leaves app settings unchanged. It also checks selected local caches and logs for evidence of telemetry.

**Cursor and Grok are network-only candidates.** The dashboard, activity history, reports and rule previews recognize them without reading their workspaces or conversations. Exact names include `cursor`, `cursor-agent` and `grok` (with `.exe` on Windows). macOS also recognizes the Cursor desktop bundle and matching helpers. Some resolved versioned CLI layouts under `.grok/downloads` and `.local/share/cursor-agent/versions` are recognized. A bare `agent`, `node`, `Electron` or `agent-host` is ambiguous. Wrappers and custom locations can be missed. Names and installation paths cannot authenticate a vendor.

## Launch one CLI with privacy controls

`run` waits for a live socket observer, then starts a CLI from an absolute directory on your PATH. It uses the macOS event helper or the Linux/Windows sampler. Windows requires a native `.exe`. `--preview` only prints the requested controls. Pass the CLI's own arguments after `--`.

```sh
python3 harnesswatch.py run claude --privacy strict --preview
python3 harnesswatch.py run codex --privacy strict
python3 harnesswatch.py run claude --allow api.anthropic.com:443 --preview
```

`strict` is the default opt-out profile, **not a network lockdown**. By itself it changes only the child arguments and environment. The CLI can still save settings or send data. Older releases, managed configurations and client overrides may behave differently. Test with non-sensitive input first.

| CLI | Launch request |
|---|---|
| [claude](https://code.claude.com/docs/en/data-usage) | Disable telemetry, error reporting and nonessential traffic. This can also disable updates. |
| [codex](https://developers.openai.com/codex/config-advanced) | Disable analytics, feedback and OpenTelemetry log, trace and metric exporters. Additional `-c` and `--config` arguments are refused. |
| [grok](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/05-configuration.md) | Disable product analytics, Mixpanel, trace uploads and external OpenTelemetry. |
| [opencode](https://opencode.ai/docs/troubleshooting/) | Remove `OTEL_EXPORTER_OTLP_ENDPOINT` from the environment only. This does not disable sharing. |
| `amp`, `agy`, `cursor-agent` | No verified launch opt-out. The proxy and macOS guard are still available. |

### Experimental macOS launch guard

Use `--mac-guard` to deny direct TCP and UDP (including QUIC) for **one new CLI and its descendants**. This uses Apple's built-in `/usr/bin/sandbox-exec`. It needs no Developer ID, administrator access, third-party firewall or system extension. It leaves other sessions and system network settings alone.

```sh
python3 harnesswatch.py run claude --mac-guard -- --version
python3 harnesswatch.py run claude --mac-guard --allow api.anthropic.com:443 --preview
```

The first command allows no network exception. The second previews a launch with the built-in proxy. Remove `--preview` to run it. Repeat `--allow` for each required endpoint. Clients that ignore the proxy cannot connect directly to remote servers. Authentication callbacks, tools and local communication may break.

**The proxy exception is wider than its listener.** HarnessWatch listens only on `127.0.0.1`, but the macOS sandbox permits the selected TCP port on the Mac's other local IPv4 addresses too. Another local service on that port could receive traffic outside the proxy. Descendants can retain the exception after the listener closes. Omit `--allow` if this is unacceptable.

Apple deprecated `sandbox-exec`. Before executing the CLI, the launcher checks that macOS denies IPv4 and IPv6 TCP and UDP probes. If the sandbox is unavailable, the checks fail or a standard stream is a socket, the CLI does not run. A preview never tests enforcement. The guard cannot guarantee DNS privacy, stop requests delegated to other apps or system services, or separate telemetry from inference on an allowed host. It does not isolate files or protect against hostile code. Run `python3 -Bu verify_launch.py` to check the behavior with disposable loopback clients.

### Optional CONNECT allowlist

Without `--allow` there is no proxy. Repeat `--allow HOST:PORT` to allow several exact destinations, including any required login or model endpoints. Use brackets around IPv6 literals. The example above is illustrative, not a working login list. Remove `--preview` to actually launch. The authenticated loopback proxy accepts HTTP CONNECT only, checks the requested host and port before DNS, and relays opaque TCP bytes. It cannot separate requests to the same host, authenticate the upstream service or inspect TLS. It denies unlisted authorities and plain HTTP requests. No certificate or system proxy is installed.

The child and its descendants inherit HTTP(S) proxy variables with a temporary password. The launcher clears `NO_PROXY` for that launch and refuses to replace an existing HTTP(S) or ALL proxy environment. Do not use this to override a required network proxy. Clients can expose their environment or ignore it. When the main CLI exits, the listener and tunnels close. Detached helpers can outlive the launch.

**The proxy alone cannot stop direct sockets, DNS or UDP.** The independent observer prints same-family peer addresses to stderr, including local ones, and warns about possible bypasses. These can be other sessions or inbound sockets. Shared runtimes, short flows and some UDP sends can be missed. A silent watch or zero tunnels proves nothing about delivery. The launcher does not persist traffic, arguments or proxy credentials. Keep terminal output private.

## Live desktop dashboard

Run `python3 harnesswatch.py --dashboard` with Python 3.9+ and Tk 8.6+ on a graphical desktop. If your default Python lacks Tk and you already have a Tk-enabled Python 3.13 in uv, use the offline command below.

```sh
uv run --offline --python 3.13 python harnesswatch.py --dashboard
```

Use `--tray` in place of `--dashboard` to request a native status icon as well. On macOS this requires Aqua Tk and the Apple command line tools. The status item is built privately for this process. It shows only HarnessWatch health. Click it with the dashboard minimized to see heartbeat times, the active profile, recent alert groups, per-harness mute and watch controls. The same panel opens from **Quick controls** or Command/Ctrl + K, including when the status area is unavailable. Escape dismisses the panel. Closing the dashboard or choosing **Stop & close all** stops observation. Neither command installs a login item or background service.

Windows uses the [Explorer notification area](https://learn.microsoft.com/en-us/windows/win32/shell/notification-area) through ctypes. Run `py -3 harnesswatch.py --tray` in a regular desktop session. This adapter needs native Windows testing. Linux uses a [KDE-compatible status item](https://github.com/KDE/kstatusnotifieritem/blob/master/src/org.kde.StatusNotifierItem.xml) when the Python environment already provides PyGObject with Gio, a user-owned local D-Bus socket and a running StatusNotifier host. Use `python3 harnesswatch.py --tray`. No packages are installed automatically. The Linux adapter declines autolaunch and remote bus addresses. Its icon publishes collector state only. Activation can open Quick controls and cannot start or stop a watch directly. An unsupported desktop or a lost icon leaves the dashboard running with a fallback notice.

- **Connections** groups live records by harness, IP, port and protocol. Select a row for attribution, baseline changes and the latest 24 activity records. Totals cover all observations retained for the row. An empty list distinguishes filtered results from a lack of retained destinations. Look for UDP sockets without peers, unverified name matches or local evidence there. These hints cover the selected harness across the watch. Name matches alone never add a destination. Inbox keeps recent groups, so a notice count can outlast its alert. The inspector counts observed TCP attempts, establishments and closed states separately. A socket disappearing from a sample adds no confirmed closure. Linux UDP attempts show how many sizes were available. Windows decisions show only outcomes the OS reported. Sent and received show TCP growth after the first reading or Linux TCP socket I/O. The first readings may predate this watch. A dash means unknown. UDP socket totals stay off individual destinations. A Windows permit or a Linux attempt alone cannot demonstrate transfer.
- Select a harness in **Connections** to see its latest local check status and counts of new and historical records. These counts cover that harness across the watch, independent of peer filters. They cannot link a log entry to the selected connection. The desktop refreshes local check states on the collector heartbeat. Open **Coverage** for individual sources and gaps.
- **By process** splits Connections into observed owner groups. Press Return or double-click a destination to select its app, protocol and exact endpoint. Clear Find to remove the endpoint filter. You can also type `=127.0.0.1:443` for an exact match. Uncheck By process for the grouped destination totals. The inspector shows available parent links, the socket owner and the peer. A label such as `1/P4` means coverage interval 1 and process token 4 in this watch. These labels expire when the watch ends. Shared hosts can serve multiple clients. Missing ancestors and generic interpreters cannot establish an MCP relationship.
- In this view, choose a process, component, owner confidence, purpose, observed outcome or time since last activity. Version changed requires a comparable pin. Filters select whole groups. For example, Connected means the group contains an establishment observation. Its totals include all matching owner-group observations over this watch. Separate labels, provenance, Windows decisions or parent evidence can split one process into several rows. Up to 4,096 groups are kept in memory. Group omissions appear above the table. Rule previews apply to the proposed component or harness scope across the watch, including other processes and hidden rows.
- **Evidence** shows redacted local signals. Each Sift row identifies Claude Desktop or Chrome Default and distinguishes a generic title, an empty field, an absent field, an unknown state and a possible chat title. Only the last one triggers **Title risk**. The actual title stays hidden. History and newly discovered records are separate. File modification times and diagnostic timestamps can predate discovery. No signal is assigned to a connection by timing. Use `--network-only` to skip these checks or `--opencode-log` to limit them to OpenCode. Browser checks require `--chrome-default` on macOS.
- **Share log** on Evidence flags an OpenCode session share creation attempt, sync attempt or sync error, including historical records. **Title + share** means both kinds of evidence are present somewhere in the watch. Check the source column for history. A share sync may involve messages and code diffs. A log entry alone cannot confirm receipt. Removal, catalog checks and provider selection do not trigger this warning.
- Evidence puts flagged groups first, with new flags above historical ones. The tab badge covers the whole watch. When a harness, search or Changes only hides flagged groups, **Reveal** shows how many groups are hidden. It clears those filters and selects the first hidden flag. This leaves collection scope, settings and read status unchanged. Empty results distinguish disabled or incomplete local checks from a search with no matches.
- **UDP sockets** appear in Coverage by harness. **Socket only** means the OS showed a socket address that can be stale. **No peer** means it supplied no usable address. Select either row for first readings, growth and missing counters. Press Return on an unknown destination in Inbox to jump to that harness’s No peer readings. These totals cover the watch, including earlier alerts. The measurements cannot identify which datagram went where.
- **Coverage** shows watch-wide limitations and recent notices. The footer identifies how many gaps came from local checks. **Partial log** means the reader skipped some bytes for the selected harness. A successful later check cannot restore that missing history. These gaps stay visible in the inbox and count toward Degraded status. They leave the network graph intact. A gap in socket capture still marks the affected interval incomplete. A live heartbeat confirms collector activity. It cannot rule out missed connections. App counts are destination groups in memory before filtering.

- **Inbox** groups equivalent unread detections within 30 seconds. After **Mark all read**, the next occurrence starts a new group and follows the usual badge rules. A destination alert separates what was known at first detection from current totals across all retained owners for that harness, address, protocol and port. The totals can include other connections to the same endpoint. They cannot identify the recipient of a particular transfer. Changes to the service or recipient label start a separate alert group. Press Return or double-click a destination alert to see all observed owners at that exact endpoint for the harness. A local evidence alert opens its matching new-record group. It never guesses a destination. A coverage alert opens session coverage. It includes baseline changes, Windows decisions, new local records, coverage gaps and unresolved observations. History stays in Evidence. Select a harness to mute its future informational badges for this watch. Muting and Mark all read leave observation and network access unchanged. The count shows outstanding badges across all harnesses. Up to three informational groups per harness per rolling minute get badges. Coverage issues, new possible chat titles, new OpenCode share attempts or sync errors, upload threshold alerts and observed Windows blocks bypass this limit and mute. No system notifications are posted. The inbox keeps 256 groups and up to 20 recent event times per group. Older group omissions are shown in the tab.

- **Activity** starts a separate in-memory history for all harnesses when opened during a live watch. Pick a harness and a trailing range from 1 to 10,080 minutes. Upward bars show TCP growth sent and downward bars show growth received, or Linux socket I/O. Initial values, UDP attempts and intervals marked incomplete stay out of totals. Empty areas can mean no measurement. Amber marks bars with gaps or interrupted readings. A gap excludes its receipt second from measured growth. Healthy seconds in the same bar still count, so resizing preserves totals. Red ticks show observed OS blocks where available. Purple ticks mark the first sighting of each numeric app version in the displayed range (up to 512). The first sighting can predate an upgrade comparison. Click a bar or use left and right arrows to inspect matching destinations, available versions and recent flow IDs. Times use local monotonic receipt, so they can differ from socket event times.

Activity starts in memory. It keeps up to seven days or 16,384 one-second groups across apps, destinations, services and versions. Busy watches can rotate earlier. Closing Activity releases this view and leaves monitoring and separate reports alone.

### Keep a private activity history

1. In **Activity**, choose **Save history…** and a new local `.hwa` file outside cloud sync. Confirm to start a fresh graph and save future observations for **all harnesses**, including those hidden by filters. Nothing earlier is backfilled. The live graph remains bounded independently of the file.
2. **Stop saving** flushes the pending batch and switches to saved history. **Open history…** opens an existing file for review and expires old entries. It works during a watch or after Pause. Only **Record here** with confirmation resumes writing new observations. Close file returns to the memory graph. Closing Activity stops file writes and leaves retained data on disk.
3. In saved review, choose one harness and **Clear selected**, or **Clear all**. Confirm to remove the corresponding activity and derived graph data. A per-app clear preserves watch-wide gap markers and can leave empty slots. Clear all leaves only a 256-byte header. Reports, main Connections, rule drafts and pins stay separate. Delete the closed file in your file manager to remove it completely.

The unencrypted owner-only file stores receipt seconds, a per-recording tag, source, harness, numeric peer and protocol, numeric version when available, measured growth or socket I/O, first observation and OS block counts, gap indicators and up to 12 recent flow IDs per group. It omits custom labels, prompts, paths, titles, initial byte counters and diagnostic content. Review ranks numeric destinations and shows up to 500 recent groups per bar. A saved graph is offline and refreshes its range about once a minute. Exact times and peers can still be sensitive. Never share this file as an aggregate export.

Files rotate after seven days or 250 MiB, whichever comes first. If the clock moves back by up to five seconds, the writer groups new observations at the latest saved second until wall time catches up. A larger rollback stops saving. Check the clock and reopen the file once it catches up. Expiry runs while open and on reopening. A closed file can retain older data until then. There is no background cleanup service. The writer batches about once a second. Even when idle, the file worker rechecks the open file’s owner, permissions and link count. A failed check closes the file and discards the saved graph. Live observation continues. Reopen the file after resolving the problem. These periodic checks cannot prevent access to data already exposed by a permissions change. An abrupt exit can lose recent activity. A failed write, invalid file, changed permissions or more than 16,384 pending groups can interrupt saving. Check the status before relying on a recording. A damaged file may be unreadable. Slot checksums detect accidental corruption and provide no authenticity guarantee. A separate private local volume is recommended. Windows requires local NTFS. Close the activity file before opening it elsewhere.

Use Command on macOS or Ctrl elsewhere with 1–4 for tabs, F for Find, P for Pause or New watch, and W to stop and close. Pause ends collection and leaves the results on screen. New watch clears the view and starts a new session. `--seconds` also leaves results open. Only `--save` requests a report and disables New watch to protect that file. Use `--baseline` to enable Changes only.

Use **F6** or **Shift+F6** to cycle between Find, the table and the detail pane. Command/Ctrl + I focuses the details. While focused, the inspector holds a reading snapshot for the selected row. Escape returns to the table and resumes updating the details. The live header, alerts and collection continue. Stronger selection contrast and keyboard focus outlines are on by default.

Press **Command/Ctrl + R** to open a short reading dialog with the current health and selected row. A screen reader may speak the same private destinations and labels shown in the dashboard. The dialog limits the summary to 640 characters and marks truncation. Dismiss it to resume dashboard updates. Observation runs independently. On the tested Mac the dialog exposed native accessibility text even though the main Tk controls did not. Full screen-reader navigation remains unverified.

The window retains up to 2,048 peer groups, 16,384 flow references, 256 evidence groups, 24 recent events per peer and 100 recent notices. Evicted groups and flow references increase the omitted count. The window refreshes every quarter second independently of capture. It has no background mode, login item, firewall control or plaintext interception. The desktop runtime has been exercised on macOS and in a virtual Linux display.

## Temporary native TCP guards

These separate experiments deny **one numeric TCP endpoint**. They never import dashboard rules or start with a watch. An IP may serve both inference and analytics. Neither guard stops UDP/QUIC, an alternate destination, an already connected stream or a proxy reaching the destination on the client's behalf.

### Linux: one launch and its descendants

Use an ordinary account on a disposable Linux 5.14+ system with a writable, root-controlled unified cgroup v2 hierarchy and cgroup BPF. Review the source before using sudo. Build in a private directory, never install setuid or grant ongoing sudo access to a writable binary. No libbpf, daemon or system firewall change is required.

```sh
mkdir -p .build
gcc -O2 -Wall -Wextra -Werror linuxguard.c -o .build/linuxguard
sudo -v
python3 verify_linuxguard.py .build/linuxguard
sudo -- .build/linuxguard 127.0.0.1 8080 -- /absolute/path/to/cli
```

The supervisor attaches connect filters to a fresh cgroup before creating the child inside it. Setup failure (including an inherited connect hook on a required family) refuses launch. The CLI runs with the invoking UID, primary GID and home directory, no supplementary groups or capabilities, and `no_new_privs`. Other environment variables follow sudo policy. Existing processes stay outside. Normal exit or a handled termination kills remaining descendants and removes the group. A supervisor crash can leave a group and filtered descendants behind. This is not a sandbox against hostile code or externally supplied sockets.

### Windows: temporary rule for a dedicated executable path

Use Windows 10 1903+ with Visual Studio x64 C tools and the Windows SDK. The guard previews by default. It requires an absolute, canonical, local NTFS path to a recognized dedicated CLI, a numeric unicast IP and a duration of 1–60 seconds. It rejects general interpreters, links and ambiguous paths. It neither launches the executable nor requests elevation.

```powershell
.\build-windowsguard.cmd
python -Bu verify_windowsguard.py
.\.build\windowsguard.exe 'C:\Tools\opencode.exe' 192.0.2.1 443 30
```

Adding `--apply` to the last command requires existing Windows Filtering Platform (WFP) rights. **Every user and profile running that executable path is affected**, including simultaneous sessions. WFP matches its application ID, not a signer, file hash or PID. The guard requests a dynamic session for new TCP connections only. Expiry or process termination ends the session. Exit 77 means the necessary rights or service were unavailable. Run `python -Bu verify_windowsguard.py --apply` only on a disposable test host to exercise temporary filters against a copied loopback sender.

## Experimental Linux and Windows watches

Use Python 3.9+ as the same user as the harness. These development commands need no native helper.

```sh
python3 harnesswatch.py --capabilities
python3 harnesswatch.py --seconds 30 --save session.jsonl
python3 harnesswatch.py --review session.jsonl
```

On Windows, use Python 3.9+ from a regular user session. Start with console output. File operations require a fixed local NTFS drive. The Windows implementation requests protected current-user access at creation, exclusive new names and refusal of reparse points. [Windows Server 2025 checks](VALIDATION.md#native-windows-sampling-and-private-reports) verified private report creation, frozen pins, junction refusal and activity file reopening. Other-user access and desktop use still need qualification.

```powershell
py -3 harnesswatch.py --capabilities
py -3 harnesswatch.py --seconds 30 --save session.jsonl
py -3 harnesswatch.py --review session.jsonl
```

By default Windows samples public IPv4 and IPv6 TCP peers. The adapter compares the process token user with the observer, rejects processes starting after table collection began and checks liveness after reading the executable path. A shared ChatGPT process remains a shared host. If one TCP endpoint pair has conflicting process IDs in a table, the sampler reports unresolved ownership and withholds that peer. A conflict seen only during the counter recheck withholds the bytes and keeps the earlier sighting. UDP remote addresses are unavailable with this adapter.

When Windows exposes the TCP bind time, the sampler uses it to distinguish new connections on reused ports. It reads TCP data bytes only when Windows already collects EStats for that connection. Collection is [off by default](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rw_v0). HarnessWatch never enables it. Check the EStats reading count for coverage. Zero readings means bytes are unknown. Readings include retransmissions. In a controlled Windows run, the sampler matched 16/16 held TCP connections and missed all 16 opened and closed between samples. All held connections had stable bind times, but none supplied comparable byte readings.

Linux samples public TCP and connected UDP peers in the current network namespace. It matches socket inodes against the current user's file descriptors and rechecks process lifetime, executable, credentials and namespace. An executable name is a candidate, even if its owner is established. Generic interpreters and wrappers may be invisible. A controlled Ubuntu 24.04 guest test caught all 1,523 sockets held through a full sweep but only 1,586 of 4,000 sends overall. All 800 sockets lasting under 10 ms escaped sampling. Treat this mode as partial visibility. Real vendor sessions remain unqualified.

Linux keeps up to four descriptors per candidate holder and socket within a sweep. When one disappears, another must still match the same socket inode in that process. Multiple candidate processes for one socket remain ambiguous. The reader can miss the socket if all four descriptors change before confirmation.

Linux also asks the local kernel for TCP data byte counts on those matched sockets. Within its 100 ms query budget, it checks the descriptor after each successful read and reconfirms process identity for each batch of up to 16 queries. An owner mismatch discards that owner's pending readings. The first reading may include earlier traffic. Only comparable readings contribute to growth, and sent bytes include retransmissions. Check the TCP_INFO reading count for gaps. A blocked, stale or missing reading leaves bytes unknown. Closed or reused descriptors during lookup are reported as gaps. Busy UDP tables get one extra pass for previously held sockets missing from the first pass. Sampled UDP byte counts remain unavailable on both systems.

When a TCP socket changes holder between consecutive samples, HarnessWatch compares the endpoints and the available OS identifier (Linux socket cookie and inode, or Windows bind time). A matching socket with a different observed owner starts a new flow with a coverage warning. The new owner’s first counters are withheld because they can include the earlier owner’s traffic. Later comparable readings can show growth. The check cannot establish an ownership change across a missing observation, different socket identifier or gap in capture.

Each experimental sampler polls once per second. Short sockets, permission restrictions, process races and shared descriptors can leave gaps. Neither sampler can establish direction, per-datagram recipients, complete byte totals or request fields. Both ports default to network observation only. The optional OpenCode log reader below works alongside either collector. Add `--include-local` for a single watch to include loopback and LAN peers and record source ports when available. This can expose private addresses in terminal scrollback and saved reports. A proxy, VPN, resolver or VM can hide the final destination. Guest, container, WSL and remote workspace ownership are unsupported. Keep reports from different environments separate and avoid counting forwarded traffic twice.

With `--include-local`, a separate status line counts bound UDP sockets without a visible peer by app and address family. Windows counts all matching UDP bindings. Linux counts sockets with no remote endpoint in its table. Counts appear when they change and private review shows peaks. Dashboard **Coverage** shows the latest matched count and peak for each observed harness and address family. If the table becomes unavailable, the peak remains visible and the latest count is marked unavailable. Shared ChatGPT host bindings stay separate from Codex. An idle socket and a socket that just sent data can look identical. These counts add no peers, transfers or bytes to the totals.

On Windows and Linux the sampler keeps reading while the terminal is slow. Up to three completed snapshots can wait for display. If a newer snapshot replaces an older one, the monitor reports the number skipped and starts a new coverage interval. A skipped snapshot can contain any number of connections. A three-second wait without a fresh sample warns, and a ten-second stall stops the watch with a failure. The last sample time, age and interval appear in private status records. A recovered reader starts a fresh interval.

### Optional OpenCode CLI log

On Linux or Windows add `--opencode-log` to a watch to check one file while monitoring all seven families. The default macOS watch already includes OpenCode. On macOS the flag narrows local checks to just this log. For a one-time scan use the second command. On Windows replace `python3` with `py -3`.

```sh
python3 harnesswatch.py --opencode-log
python3 harnesswatch.py --scan --opencode-log
```

The reader checks the [default CLI log](https://opencode.ai/docs/troubleshooting) at `~/.local/share/opencode/log/opencode.log` under the current home directory. It skips custom locations, archives, credentials and session databases. It groups model provider selections, failed model catalog requests, reported upgrades and session sharing activity. HISTORY means retained evidence and LOG indicates newly detected records. Neither verifies a transmission. Only fixed signal categories, times and counts reach the evidence summary. Private reports can also include network peers.

**Installer reported upgrade success** means OpenCode logged a successful installer exit. In the inspected 1.18.30 build this can follow a manual or automatic upgrade. It does not identify the download host, confirm the running version or tell us when OpenCode checked for updates. The reader recognizes the observed unquoted log format with a numeric three-part target. It omits the installation method, target and installer output. A configured trace exporter could send additional data. The reader does not check tracing settings or verify trace delivery.

A watch rechecks roughly every ten seconds. Each read covers up to 8 MiB and reports skipped ranges, unreadable files and unrecognized formats. The default Mac watch and the scoped reader both reopen the OpenCode log each time. When a replacement appears, the reader rechecks the previously open handle and reads its remaining complete lines once. It never searches for archives. The replacement starts as history. A warning covers missed rotations, an unsafe old file or writes after that last read. A failed reopen releases the prior handle without reading it. The reader rejects symlinks and multiple hard links, checks ownership and requires a fixed NTFS drive on Windows. On POSIX it also refuses group or other writes to the log. A missing log leaves the live network watch running. A one-time scoped scan returns 1 when the check is unavailable. A successful read leaves version compatibility unqualified. Windows native testing and real Linux and Windows installations remain pending.

### Interrupted watches

A GAP marks an interruption. A new interval clears old process associations. RECOVER means the reader is responding again. Missing events can still be unknown. On Linux and Windows, clock checks compare wall time and elapsed time. Private review shows whether a separate sleep clock was available. A sweep interrupted by a clock change is discarded so the next sample cannot turn an unobserved interval into a transfer.

In Linux event mode a missing heartbeat warns at three seconds and stops the watch at four. A clean stop requires a final loss count immediately before the helper’s end marker. Missing counters flag incomplete coverage. A queued event from before a detected clock change displays reader receipt time. Linux also starts a fresh interval after reported loss. The Windows audit reader drops an affected batch, closes the old subscription and checks policy again before resuming with future events only. Policy changes, unstable recovery and interruptions while stopping fail visibly.

### Linux event mode

On a test system with the optional observer provisioned, use one foreground watch for all seven families. Rebuild older helpers to include Cursor and Grok.

```sh
python3 harnesswatch.py --backend events --capabilities
python3 harnesswatch.py --backend events
```

TARGET shows a TCP connect or UDP send attempt at a kernel hook. Failed connects can appear. Repeats group for 30 seconds. Use `--verbose` to see every attempt or `--save` for private review. The kernel reads the current executable name at the hook, so the process can exit before display. Exact candidates are `claude`, `codex`, `amp`, `agy`, `antigravity`, `opencode`, `cursor`, `cursor-agent` and `grok`. A matching name can be impersonated. Renamed binaries, scripts, shared workers, helpers, earlier connections and failures before the hook can be missed.

With a current Linux helper, **By process** and `--verbose` distinguish repeated executions and the sending or receiving task's control group. In `1/P4/G7`, 1 is the coverage interval, P4 identifies one execution and G7 identifies a Linux control group within the interval. G? means the group is unknown. Executing even the same file again starts a new process label. A group move changes the group label while the process label stays the same. The main table still groups by destination. These numbers cannot identify a container, authenticate an app or link separate watches. Older helpers lack this distinction.

When LIVE shows **TCP state tracking**, the summary separates tracked outbound attempts, established connections and closures. Use `--verbose` to see CONNECTED and CLOSED for individual attempt numbers. A closure without observed establishment can mean a refusal or a missed transition. Establishment alone says nothing about what the server received. Existing and inbound sockets have no attempt to follow.

The current Linux and macOS event helpers also recognize the [Claude Code native installation layout](https://code.claude.com/docs/en/setup). A numeric three-part filename immediately below `.local/share/claude/versions/` supplies a candidate version for private review and baseline comparison. Linux event mode accepts up to 14 characters and macOS up to 31. Paths stay out of reports. This is path evidence only. A lookalike installation can impersonate Claude and hard-linked binaries may appear under another name. Replay never infers an installation from a supplied path.

Linux sampling recognizes the kernel’s ` (deleted)` suffix on a running executable after replacement. This normalization applies only to `/proc` process lookup. On macOS a missing executable path can leave only a process name. A plausible three-part version or recognized helper name can trigger an unresolved-owner warning. It cannot establish ownership by itself.

TCP_IO shows positive socket writes and reads, including activity on connections opened before the watch. A read identifies the process receiving data. It says nothing about who initiated the connection. TARGET can show attempted UDP data bytes for each destination. Coalescing can change counts. Totals keep TCP writes, TCP reads and UDP attempts separate. These measurements exclude traffic outside the measured hooks and do not establish delivery, wire size or content. Missing measurements remain unknown.

Check the LIVE line for byte and TCP state coverage. Older helpers can lack version recognition or byte readings. If optional TCP hooks fail during setup, a new helper can still show attempts and UDP sizes. The watch cannot supply a complete socket inventory or lifecycle. Only same-user candidates in the current network namespace enter the local pipe. This includes numeric endpoints, source port, process ID, start time, inode, execution generation and current task cgroup ID on newer helpers, and a temporary key based on hook time and thread ID. The key stays out of reports. The reader filters local peers before queuing. Reports substitute session process numbers and omit source ports unless local scope is requested. GAP warns of detected loss. A quiet watch cannot establish full coverage.

**Isolated Linux x86-64 testing only.** Use `CLANG=clang-18 sh build-linux.sh` with Python 3, Clang's BPF target, libbpf 1.x development files and Linux headers. This creates a new `harnesswatch-events` binary with embedded tracing code. It never installs anything or assigns privileges. The CLI requires a root-owned regular executable at `/usr/libexec/harnesswatch-events` with no set-ID bits. The entire path must be root-owned without symlinks or group or other writes. Run the CLI as an ordinary user in the initial user namespace. The three target hooks, kernel BTF and tracing permission are required. The [guest test](VALIDATION.md#linux-event-source) used sensitive BPF and performance monitoring capabilities for the disposable binary only. Production packaging and privilege review are outstanding. Never grant privileges to Python. Missing prerequisites stop explicit event mode. The default sampler remains unprivileged.

### Windows event mode

Use this mode to look for short connections when the machine **already records** filtering platform decisions. First check availability, then start a foreground watch.

```powershell
py -3 harnesswatch.py --backend events --capabilities
py -3 harnesswatch.py --backend events --seconds 30
```

This explicitly selects a local, future-only subscription to Windows Security events 5156 and 5157. The watch requires existing permission to query connection audit policy, enabled success auditing and access to the Security channel. It stops if these checks fail. It never enables auditing, requests elevation or changes firewall rules. The default watch continues to use snapshots.

A DECISION line shows an outbound target that Windows permitted or blocked. The two outcomes are grouped separately. Block visibility depends on failure auditing. Audit records can include TCP and UDP targets, but do not prove an established connection, bytes sent, a particular datagram or server receipt. This mode has no startup socket inventory. Existing traffic, delayed decisions and processes that exit before attribution can be missed. The subscription receives connection records for other processes too. The reader discards them locally, withholds unverified destinations and retains no event XML, path, PID or account identity in reports. Add `--include-local` for loopback and LAN targets. Native Windows validation is pending.

On stop, Windows allows 750 ms for delayed decisions and checks for an empty queue before finishing. It discards decisions dated after the stop request. A queue still busy at the two-second deadline triggers an incomplete watch warning. Records arriving after the last read can still be missed.

## macOS quick start

Use macOS with Python 3.9+ and Apple's command line tools for native events. Run as the same user as the apps. No administrator privileges, proxy, certificates, background service or third-party Python packages are needed.

```sh
git clone https://github.com/byte/harnesswatch.git
cd harnesswatch
./harnesswatch.py --prepare
./harnesswatch.py --backend events --fields
```

**Wait for LIVE events before starting the task.** The collector subscribes to socket sources. Creation and removal callbacks can expose connections lasting much less than a second. Counter refreshes and health checks run about once per second. Independent local evidence scans start after readiness and repeat about every ten seconds. After LIVE events, Control-C or the end of `--seconds` requests a final refresh. Collection continues through that refresh (usually about one extra second), then queued output drains before totals. Allow the output consumer to catch up. A second interrupt forces an incomplete stop. If the reader waits four seconds without a fresh update, the CLI warns and exits unsuccessfully.

- `--prepare` is optional. It compiles the helper into an owner-only, ignored `.build` directory. The cache key includes the native source digest, build flags and architecture. Run it again when native code changes. Without a matching prepared build, each launch compiles into a private temporary directory.
- `--backend events` requires the native provider. A failure to attach stops the watch with an unsuccessful exit. A heartbeat delay over five seconds warns while the reader keeps draining callbacks. This warning keeps open connections linked to later byte counts. An actual interval reset clears those links. The watch stops on provider exit. After 15 seconds without an initial heartbeat or 30 seconds without another heartbeat it drains immediately readable data for up to four extra seconds. A pulse already more than five seconds old at pipe receipt triggers a warning even on the first read. It contributes loss counters but cannot start a timed watch, signal readiness or clear the warning. Socket events in the same read are still processed. Notices give the last known heartbeat and elapsed time when available. Missing flow counts remain unknown.
- `./harnesswatch.py` uses auto mode. It tries events first. If the provider cannot start, the CLI explicitly announces a gap before trying the one-second sampler. There is no automatic downgrade during an active event session.
- `--backend sampled` explicitly selects numeric nettop. Polling can miss entire connections between samples. Use `--capabilities` to check event availability or `--backend events --capabilities` to require a successful probe. A sampled probe checks kernel access for the current process and reads an actual nettop header and process row.

New private journals identify the collector as `M1.1`. The `capabilities` value combines the source mode and the event ID of the latest STATUS with a coverage snapshot. For example, `events-3` refers to event 3 in that session. Startup, fallback and later health updates can carry different snapshots. Review checks these links before pinning or exporting. Older reports remain readable with their original, less precise references. These checks detect structural errors and do not authenticate a file.

The capability table uses **verified** for a feature actually seen in this probe. An idle protocol stays **untested**. A sampled row describes the limits of the adapter. A successful probe cannot guarantee completeness, authentication or future availability. Saved STATUS events carry capability snapshots, including the final session observations. Hold, deny, retry, termination and plaintext inspection are unavailable.
- The default live display groups repeated socket sightings for 30 seconds by app, component, protocol and peer. Coverage gaps reset grouping. Baseline changes, new identity evidence and diagnostic signals remain visible. A peer sighting alone cannot establish a successful connection. Use `--verbose` for each socket, TCP attempts, connected states, byte changes, close states and source removals. Saved reports include these even without verbose output. With `--include-local`, FIRST records also include the local port and `--verbose` displays it. `--include-local` explicitly includes LAN and loopback addresses for the live session. Select `--backend sampled --include-local` for local observations without the native event helper. macOS auto mode still refuses a silent change of backend for a local watch. The default covers public endpoints and counts unresolved activity separately.

With native events and `--verbose --include-local`, FIRST displays millisecond timings. Age estimates socket age at the first description when macOS supplies creation time. Pipe measures native emission to completion of the pipe read. CLI measures from that read to preparing the line. The latter two durations use the same Darwin monotonic clock (`native_callback_ns`, `pipe_read_ns`, `cli_ready_ns` in private FIRST records). They exclude terminal rendering. Socket age may include time before the watch. These times cannot locate a specific request inside a connection.

The helper queues up to 4,096 frames of at most 4 KiB each for a dedicated pipe writer. The kernel callback never waits for a full pipe. CLI output and report writes have a separate reader with a 4,096-event limit. Output waiting over 500 ms produces a lag notice when the terminal can receive it. A recovery notice follows when queue delay falls below 100 ms. Sustained stalls can still exhaust the queue and pipe. Sequence gaps remain visible.

The default macOS watch shows **not found** for an optional log, database, storage directory or desktop cache that has never been available. It keeps checking and leaves the live network status alone. This state contributes no successful read and says nothing about whether the app is installed. A source that disappears after discovery, an unsafe path or a permission failure still raises a gap. Explicit scans, `--opencode-log` and the requested Chrome cache still report missing requested sources as gaps.

With local evidence enabled, the summary names checks that are pending, not found, stale, unavailable, denied or incomplete. The private review shows the age of the last successful check for each of four logs, the Codex Statsig database, Claude marker files, Claude storage and the Sift cache. An absent optional marker can still be checked successfully. A check counts as current for 15 seconds from its start after it succeeds. A slow pass can already be stale at completion. A failed retry leaves the previous success time intact. The older `evidence_scan_age_s` describes worker completion only. Use `diagnostic_reads` for per-source success. Even a full set of current checks cannot rule out other transmissions.

The dashboard’s **Coverage** tab uses the same heartbeat for the diagnostics summary and the individual source rows. Select a source for its last attempt and last successful read. The summary retains a partial log warning even after a successful retry. A readable source confirms access only. OpenCode-only checks retain the version qualification warning. The sampled macOS capability probe lists enabled local checks as untested until a read occurs.

Live collectors check reader freshness on their next heartbeat or sampling loop. A reader with no completed pass within 15 seconds of startup, or whose last completed pass began over 15 seconds ago, raises one evidence GAP. RECOVER means a recent pass completed. Check individual source status for access errors and retained gaps. A reader stall does not interrupt the network totals.

During live monitoring, a large cache inventory is read in passes. Each pass budgets about three seconds for file reads after enumerating the directory. New and changed entries take priority on the next pass. Pending history remains HISTORY even if it finishes later. Progress and incomplete scans are visible. The one-shot `--scan` still reads the full inventory before returning. Slow filesystems or high load can exceed these timings.

The native adapter uses the private macOS NetworkStatistics framework, loaded dynamically in a separate process. Apple can change this interface. A successful heartbeat demonstrates that the event source is responding. It cannot establish complete traffic coverage. See [validation and limitations](VALIDATION.md).

For a short macOS diagnostic, run `python3 -B verify_apps.py --quick`. It checks the event helper against two snapshots of existing public TCP connections without launching apps or sending prompts. It prints counts, roles and available numeric versions. [Read the exit codes](VALIDATION.md#process-level-passive-comparison) before interpreting a match. This check cannot see payloads or establish what happened between snapshots.

The helper requests up to 4 MiB on its own NetworkStatistics receive socket. Check the actual size with `--backend events --capabilities`. It does not modify system defaults. A system delivery GAP means macOS failed to deliver one or more statistics messages to a listener on this Mac. It cannot identify the listener, affected apps or number of missing connections. Reports keep these per-stage counters separate from helper pipe loss. Missing diagnostics or a low buffer limit cannot establish full coverage.

### Optional dedicated tools on macOS

The default watch ignores unrelated executables. For a dedicated native tool or Model Context Protocol (MCP) server, you can supply a small local JSON file with `--tool-map tools.json` for one watch. In **By process**, pick a Component to isolate its connections. The inspector shows the observed chain, such as OpenCode → Tool child bridge → MCP docs → destination. A mapped role is an inference from your declaration and the live parent chain. It cannot establish what request caused the traffic.

```json
[
  {"app":"OpenCode","binary":"example-bridge","image":"11111111-1111-4111-8111-111111111111","kind":"tool","alias":"bridge"},
  {"app":"OpenCode","binary":"example-server","image":"22222222-2222-4222-8222-222222222222","kind":"mcp","alias":"docs"}
]
```

Replace the examples with the executable filename and its Mach-O UUID for the running architecture. Use only dedicated binaries you recognize. Keep aliases generic, up to 24 ASCII letters, numbers, underscores or hyphens, starting with a letter. Aliases appear in private reports and pins. Do not supply vendor configs, paths, commands or generic runtimes. Each filename and alias must be unique. The maximum is 32 entries and 16 KiB.

This option requires Mac events and disables automatic fallback. The collector checks the current user's socket image, executable name and live process identities. A declared tool must have a recognized direct harness parent. A declared MCP server can also sit behind one matching declared tool. Other chains, missing or changed images, already exited parents and unsupported layouts can be missed. No process arguments, environment, project paths, executable filenames from the map or MCP messages go into reports. The UUID and parent relationship are evidence of the observed executable and its current ancestry, with no signature or protocol verification. Tool observations are ineligible for rule drafts and decisions. Other platforms do not support this option.

## Review and compare locally

```sh
./harnesswatch.py --backend events --seconds 60 --profile work --workload build --save run.jsonl
./harnesswatch.py --review run.jsonl
./harnesswatch.py --review run.jsonl --pin build-v1.jsonl
./harnesswatch.py --backend events --profile work --workload build --baseline build-v1.jsonl
./harnesswatch.py --review run.jsonl --preview-share
./harnesswatch.py --review run.jsonl --share counts.json
```

Live `--save` sessions use one writer thread. Up to 512 already-redacted rows can wait in memory, each limited to 64 KiB. A slow drive can make the file lag the display. At shutdown HarnessWatch waits up to four seconds for the writer. Offline scans and replay write synchronously.

A write failure, full queue or oversized row retires the report with a warning. Live observation continues and the command exits unsuccessfully when stopped. On the dashboard, **Report incomplete** appears in the sidebar, footer and Inbox. Open **Coverage** for the reason. A report failure on its own leaves the in-memory activity graph intact. A storage timeout at shutdown leaves final write status unknown. Start a new session with a fresh filename after fixing the storage problem. New reports carry contiguous event numbers and a final STATUS marker. A readable prefix without that marker can be previewed but cannot be pinned, shared or used as a baseline. A torn JSON row can prevent even preview. Earlier files retain their original behavior. Completion concerns the writer only and cannot rule out capture gaps or guarantee durable storage.

Private review separates first socket readings from later measured growth in both directions. TCP readings are grouped by peer. UDP readings are grouped by app, address family and whether an address was available. A reported UDP socket address may be cached even when subsequent datagrams went elsewhere. A first reading can include earlier activity and repeat after a gap. An unknown value means there was no usable reading for that field. A measured zero is shown as zero. Continued UDP sockets skip duplicate initial counters and changes spanning peers appear separately by app. Older sampled and replay reports can contain only the first peer sighting. The breakdown stays out of pins and counts exports.

Review lists first and last observation times, address, port, transport, sightings, known parent families, identity evidence, app version and destination context. Use short non-sensitive labels for profile and workload. A pinned reference is created read-only (0400 on POSIX) from a single live report. It includes known image and version, collector, profile, workload and scope. Create a new name for each revision. Select an older reference to roll back. Pinning never creates a rule or changes trust. The owner can still remove or change a local file.

Report, annotation, replay and baseline inputs must be regular files. Use the original location if a shortcut or symlink is refused. Directory traversal uses open directory handles and the reader verifies that the file it opened matches the one it checked. CSV baselines also accept an optional UTF-8 byte-order mark.

HarnessWatch reads a JSONL reference once at startup. It indexes pinned destinations by app, address, port and protocol. An exact match uses the stored combination of attributes, and a changed match compares only variants of that peer. Reference files with many distinct destinations can take longer to load before LIVE appears.

When you supply exact `--context` annotations in both watches, a **different address for pinned host label** notice identifies an address the pin did not associate with that name. A **new host label on pinned address** notice can also appear when the port changes. Matching requires the same platform, collector type, harness, component, profile, workload and local/public scope. Host labels use exact ASCII names, ignoring case and one final dot. Across addresses, operator and purpose labels are compared only for the same port and TCP or UDP transport. These differences describe your annotations. They cannot establish a DNS change, transfer a rule or identify a service behind a proxy. Accepting a new address adds a separate pin entry.

The comparison calls out transport, port, address, application and available context changes. It also flags previously unseen combinations of known attributes, such as a known executable image paired with a different known version. Distinct new images at one peer get separate notices. A private reference also records whether local evidence was enabled and a separate set of allowlisted detector outcomes by app. A new outcome can appear even when every peer is known. It is compared once for history and once for fresh local observations. Neither establishes which connection carried the request. Older references and network-only runs cannot supply a detector comparison. An expired name is unavailable. A missing attribute cannot prove a service has changed. Offline replay cannot be pinned. The original `--baseline` still accepts saved JSONL and CSV with columns `app,remote_ip,port` and app labels `Claude`, `Codex`, `Amp`, `Antigravity`, `OpenCode`.

### Accept individual changes

In the dashboard, open **Quick controls → Review pins** or press Command/Ctrl + B. Choose a completed private JSONL watch made with `--save`. To revise an existing reference, choose **Compare to pin…**. Without a comparison, include at least one destination for a first pin. A new pin includes the watch’s coverage and diagnostic states. A revision keeps the existing coverage and unselected variants.

**Export counts…** previews the exact JSON before asking where to save it. This counts all events in the completed watch as opened, including status and gap records. The filter, comparison pin and selections do not change the totals. The new private file contains only the schema number and counts by event type. Nothing is uploaded. For other reports, use `--review FILE --preview-share`.

Review the proposed action and any coverage gaps. Use Space, Return or **Include** to select individual changes. Filtering keeps earlier choices selected. **Clear choices** resets all pages. **Save new pin…** confirms the selection count, rechecks the input files and refuses to overwrite. The comparison reads files offline. An active watch continues independently. Selecting a pin never changes network permissions or the current watch.

To keep a change under review, select an unaccepted destination during comparison and choose **Note / snooze…**. Add a short private label, an inclusive local end date, or both. Choose **Save new pin…** even if you include zero observations. Use that file with `--baseline` on a later watch. To remove a note or snooze, compare with that file, clear both fields on the same change and save another revision. Including the change also removes its note. Only use trusted pins. A pin can contain up to 128 notes in plaintext. Avoid secrets. Matching notes appear in private comparisons, live terminal output and the dashboard. They stay out of watch files and aggregate exports.

A snooze only quiets the informational destination badge. The Inbox still records the observation. The next matching observation after local midnight following the chosen day can alert again. Matching requires the same platform, collector, watch scope, endpoint, recorded app and owner attributes, parent labels and destination context. Shared hosts and weak owner matches cannot be snoozed. Separate version, Windows decision, coverage, upload and local evidence alerts keep their usual behavior. This control never accepts a change or alters a rule.

Preview a completed live journal against a structured pin from the same platform, collector source, profile, workload and public/local scope. The preview lists each candidate as `Change ID`. To keep specific changes, copy their IDs into a second command. Replace `ID` with the value shown and repeat `--accept-change ID` for additional choices.

```sh
./harnesswatch.py --review run.jsonl --baseline build-v1.jsonl
./harnesswatch.py --review run.jsonl --baseline build-v1.jsonl --accept-change ID --pin build-v2.jsonl
```

A destination choice covers the whole observed combination of executable and destination attributes. With exactly one old and one observed variant at the same endpoint, component and owner method, the preview offers a replacement. Otherwise it offers an addition and retains prior variants. A pin covering multiple builds may leave the version comparison ambiguous. Each selection ID is tied to the normalized comparison inputs. Re-run the preview if either set of observations changes.

Local signals can be selected independently when diagnostic scopes and check states agree. A new Sift source includes its displayed indicator set. Newly observed indicators for an existing structured set have separate choices. No title value enters the pin. A possible chat title still raises an Inbox warning after acceptance. Collector coverage and diagnostic state references remain unchanged. Selecting changes never grants network access.

Use the new file with `--baseline` on the next watch, or choose the original to roll back. The new pin includes an expected row count to catch incomplete writes. Old CSVs, event journals as references and pins lacking platform or scope metadata remain usable in their original modes. To update these selectively, first create a structured pin from a current complete watch.

For macOS bundles, the event helper reads a numeric version from a regular, single-link `Info.plist` up to 256 KiB. It rejects symlink paths, missing content and invalid labels. It rechecks the file for each new socket and caches up to 32 version results in memory by device, file identity, size, modification and change times. An unreadable version stays unknown. On-disk metadata can change while an earlier build is running.

Version comparisons use one explicitly selected pin. When both watches have verified event collectors on the same platform, HarnessWatch compares numeric version metadata for the same app, component, profile, workload and public/local scope. A transition can appear even when the address or port changed. CLI and private review group the differences by app and version pair. The desktop shows the transition in the inspector and Inbox. Changes in destination, service labels, ownership labels and executable identity remain separate. A different version may be a rollback or a second installation. Timing cannot show that a version caused the change.

Missing or ambiguous versions, shared hosts, unsupported identity methods and incompatible pins cannot establish a transition. Separate coverage warnings still apply. Signals from logs and caches remain independent because they may come from another installation. No automatic version selection, approval or volume anomaly inference occurs.

Private review shows the final collector status, reported loss counters and peak gap measurements when recorded. New pins retain the operating system and feature states, including Linux TCP and UDP byte sources and Windows permit and block coverage where applicable. They omit reason strings and loss counts. A later watch flags a different platform, a different collector or a lost platform-specific source at startup. It compares observed protocols at shutdown. Older pins without platform data still compare the features they recorded. A protocol missing from a short session may simply have been idle. Counts-only sharing omits these details.

New pins from sessions with diagnostic status also retain the final check states without read times, including the optional Chrome check when selected. During comparisons, a status update can flag a newly inaccessible or stale source even if all peers are familiar. Review shows the last snapshot against the reference. These differences describe observation coverage. A slow read or a permission change can cause one without any change in what the app sends.

A new pin from a watch with structured Sift evidence also records the set of nonempty field categories, title presence, possible chat-title warnings, unmapped field presence and cached response evidence. It omits raw titles, field values and individual parameter names. The comparison calls out additional indicators even when every peer is known, once for history and independently for new cache observations. An existing title warning stays visible even if it was present in the pin. An older pin without that breakdown cannot establish which categories are new. A difference means the reference lacked that evidence. It does not date the change or prove a new transmission.

`--preview-share` prints just the JSON that `--share` would save for the same input. It creates no file. Both operations count rows by allowlisted event type, including coverage notices. A row can summarize many observations. Counts can reveal activity volume. No addresses, app names, hostnames, timestamps, field values or notes are included. Neither operation sends anything. Reports, pins and peer annotations use UTF-8 JSON lines up to 64 KiB and 32 nested containers. Duplicate keys, nonfinite values and non-integer schema versions are rejected. Output files refuse overwrites and symlink traversal. The private JSONL contains session-scoped process tokens, executable image UUIDs where available, app version, network addresses, timestamps, evidence summaries and user-supplied labels. Keep it on the machine.

### Optional upload alert

Add `--upload-alert 1048576` to a live CLI watch, dashboard or complete private live journal review for a 1 MiB threshold. The default is off. The threshold applies separately to each harness over the whole watch, across its observed peers. A new watch starts at zero. Example with the desktop view

```sh
python3 harnesswatch.py --dashboard --upload-alert 1048576
```

Each harness gets one alert at its first crossing. It appears in the terminal or as a priority Inbox group even if informational badges are muted. Only TCP sent growth or Linux TCP writes count. Initial readings, UDP, unresolved transfers and interrupted send measurements are excluded. When only a TCP receive reading is missing, continuous send growth still counts. The transfer stays marked incomplete. Private review requires an explicit `receive_only_gap` marker for this case and skips older ambiguous interruptions. Short connections with only a first reading can contribute nothing. The threshold concerns measured volume alone. It cannot establish sensitive content, a specific recipient or receipt. The setting is never saved. Review recalculates against the threshold supplied for that review.

### Preview a policy without applying it

The watch, dashboard and offline probe never block traffic. On macOS 15+ with Xcode, `./build-macos.sh` builds the separate [native companion and embedded system extension](ENFORCEMENT.md). The default build is preview-only. Live loopback trials require Apple provisioning and have not been verified.

On the desktop, select a row in Connections and choose **Preview rule**. The proposed rule starts with the current harness, latest component, available version and executable image, current profile, protocol, literal IP and port. An unavailable version or image is explicitly unrestricted. You can widen the address to a containing CIDR, enter a port range such as `400-500`, or include all components and versions. Press Return or Refresh to recalculate. Editing disables saving until the next valid preview.

The window shows a snapshot across that harness’s matching protocol, address and port scope. It compares the proposal against an allow default and explains indeterminate cases. It keeps counts for up to 4,096 distinct combinations of scope and evidence in memory per watch. Additional unmatched groups contribute to the omitted count. Refresh takes another snapshot. The optional **Save private draft** action creates a new, non-expiring HarnessWatch JSON file with the selected scope for the CLI. It refuses overwrites. This is separate from a firewall import.

Preview works on a live CLI watch or a complete current-format private live journal. It never contacts a firewall. Keep the draft private. This example considers one OpenCode CLI destination on the work profile, using a documentation address.

```json
{
  "schema": 1, "version": 1, "default": "allow", "isolate": [],
  "rules": [
    {"app":"OpenCode","component":"cli","profile":"work","protocol":"tcp4",
     "ip":"192.0.2.1","port":443,"action":"deny"}
  ]
}
```

```sh
python3 harnesswatch.py --profile work --network-only --preview-rules draft.json
python3 harnesswatch.py --review session.jsonl --preview-rules draft.json
python3 harnesswatch.py --review session.jsonl --preview-rules draft.json --compare-rules earlier.json
```

The simulation uses only attributes available on the **first** socket record, Linux outbound attempt or Windows OS decision. It never reclassifies a connection from a later attempt, DNS hint, log or cache. Byte updates and TCP state transitions cannot add more decisions. Missing direction, startup inventory, weak ownership, shared hosts, sampled sockets and uncertain UDP peers are indeterminate. A matched app is still inferred. A numeric rule can affect multiple services on a shared address.

- For eligible outbound observations in the collector’s user scope, an app named in `isolate` would be denied first. Then the first matching rule in the recorded profile wins, followed by the first global rule (`profile` equal to `*`), then `default`. Each action and default must be `allow` or `deny`. Rules are numbered by file order. There are no transaction grants.
- Required keys in each rule are `app`, `action`, `profile`, `protocol` (`tcp4`, `tcp6`, `udp4`, `udp6`), `port` (one integer or inclusive pair) and exactly one destination condition. Use `ip` for a literal or canonical network. Optional exact qualifiers are `component`, `version`, `image` and `root` (observed ancestor family). Omitting a qualifier broadens the match. Optional `enabled` is boolean and `expires` is a zoned ISO timestamp evaluated at the observation time.
- Alternative conditions `host`, `suffix`, `service`, `purpose` and `party` can express intent. Current adapters cannot verify these at authorization. A potentially applicable rule with unavailable evidence stops evaluation as indeterminate. No condition is translated into an address-wide match.
- Matched counts explicit winners including isolation. Changed counts different **known** results against an allow default or the supplied earlier policy. Comparison unknown counts pairs with either side indeterminate. Unresolved records and gap notices appear separately. Missing observations cannot be simulated. Review refuses replay, historical scans, legacy inputs and incomplete journals. Outcomes remain separate from saved observations.
- Use one JSON object with no duplicate or extra keys, at most 128 rules and 128 KiB, and a positive integer version up to 999999. Invalid drafts fail before capture. Warnings cover broad rules, identical or contained scopes with earlier winners, conflicting actions and expiry. They are advisory.

### Export one disabled OpenSnitch proposal on Linux

For a completed Linux watch, supply the **absolute executable path** you want the proposal to target. The first command previews candidates. The second requires the exact ID you chose from that preview. Use an actual regular executable in place of the example path. Run as your normal Linux user.

```sh
python3 harnesswatch.py --review run.jsonl --opensnitch /opt/tools/opencode
python3 harnesswatch.py --review run.jsonl --opensnitch /opt/tools/opencode --export-deny ID proposed.json.disabled
```

This creates a **new outbound deny proposal** for [OpenSnitch 1.8.0](https://github.com/evilsocket/opensnitch/tree/v1.8.0/daemon/rule). The file is private, contains your Linux UID and selected path, ends in `.json.disabled` and sets `enabled` to false. HarnessWatch never installs it, contacts a firewall or changes your settings. The [OpenSnitch rule format](https://github.com/evilsocket/opensnitch/wiki/Rules) uses a list of conditions. The proposal requires all five to match — current user, case-sensitive path, one numeric address, one port and one protocol. The observed endpoint alone cannot prove which executable initiated the connection. Check the path independently. The scope includes every profile and future build at that path, indefinitely, including other services on the same IP and port.

Only recognized Linux candidates with an unspecified profile are eligible. Supply a canonical path without symlinks to an executable ELF file. Scripts and generic interpreter paths are unsupported. Annotated destinations, parent or image constraints, mismatched Claude versions and ambiguous address families are excluded. Policy translation, app-wide blocking, automatic import and fallback to IP-only rules are unavailable. If the journal or executable changes, preview again. Keep proposals away from active rule directories. See [what the importer test covers](VALIDATION.md#opensnitch-disabled-proposals).

### Network hints

The **Range hint** column compares the peer address to 194 public IPv4 and IPv6 ranges from [Google](https://www.gstatic.com/ipranges/goog.json), [Cloudflare IPv4](https://www.cloudflare.com/ips-v4), [Cloudflare IPv6](https://www.cloudflare.com/ips-v6) and [Fastly](https://api.fastly.com/public-ip-list). Select a row for the matched prefix, confidence and snapshot date. Find can search these labels. Narrow windows keep sighting times in the inspector.

These are low-confidence infrastructure hints. A provider can serve unrelated customers. A match cannot identify a hostname, recipient, request, physical location or purpose. A dash means no match in this limited snapshot. A label can disagree with your annotations. The bundled snapshot was collected on 2026-12-31 UTC. After 30 days the table shows Outdated and the inspector flags the stale snapshot. There are no automatic updates or lookups.

The CLI, desktop and Inbox show the same hints. Private review and replay use the installed snapshot at display time, which can differ from conditions during capture. The hints never enter saved journals, pins, policy or counts-only exports.

### Optional destination annotations

No DNS, WHOIS or cloud enrichment runs. Host, operator, service, recipient and purpose remain unknown from a numeric socket alone. To add your own unverified local context, pass `--context peers.jsonl` with one object per exact app, address, port and protocol. Example using a documentation-only address

```json
{"app":"Amp","ip":"192.0.2.8","port":443,"protocol":"tcp4","host":"sample.example","operator":"Example","service":"Example","recipient":"unknown","purpose":"unknown","expires":"2027-01-01T00:00:00Z"}
```

Use an explicit expiry with a time zone. Annotations expire locally, remain separate from historical address hints and grant no permission. Avoid putting secrets or customer names in labels.

### Optional offline service catalog

Find searches the visible columns and inspector text, including purpose, attribution and services. Recognized local signals have purpose hints. For example, an OpenCode provider selection suggests inference and a share sync record suggests synchronization. Either can occur without successful delivery. Signal labels stay separate from socket observations.

To add your own advisory classifications, create a JSONL file with one matcher per line. Use non-sensitive labels. This example matches the exact host in an OpenCode catalog failure record.

```json
{"schema":1,"version":1,"app":"OpenCode","match":"exact","host":"models.dev","service":"Model catalog","purpose":"updates","party":"unknown","confidence":"low","rationale":"Catalog GET failure record","reviewed":"2026-12-31","expires":"2027-06-30"}
```

```sh
python3 harnesswatch.py --preview-catalog services.jsonl
python3 harnesswatch.py --dashboard --catalog services.jsonl
```

Preview reads the file offline. A watch loads one complete version at startup. To roll back, close and restart with the previous file or omit `--catalog`. HarnessWatch never installs the catalog. These display labels stay out of reports, pins and policy. An explicit `--context` annotation can supply a host for a specific socket. A recognized diagnostic can supply a host for that record alone. There is no lookup by IP or time. Matching a host leaves the actual recipient unverified.

- Use `exact` or `suffix`. Suffix includes the domain itself and subdomains at a dot boundary. Use ASCII DNS labels without wildcards. All matching entries appear together. Disagreement on purpose or party is flagged. Expiry uses the UTC date at observation. Expired entries are marked stale.
- Purposes are `inference`, `authentication`, `sync`, `telemetry`, `crash reporting`, `fraud prevention`, `updates`, `tool`, `other` and `unknown`. Parties are `first-party`, `third-party`, `shared infrastructure` and `unknown`. Confidence is `low`, `medium` or `high` as supplied by the catalog author.
- The file limit is 1,024 entries of 2,048 bytes each. Use a single positive version up to 999999. Service and rationale accept 1–100 ASCII letters, digits, spaces, dots, underscores or hyphens starting with a letter or digit. Duplicate matchers, future reviews and malformed entries reject the entire file.

## Reading the output

| Label | Meaning |
|---|---|
| NEW | First observation of an app, public IP and port combination absent from your baseline. Cloud addresses can rotate. |
| KNOWN | The combination appears in the baseline. This does not establish safety. |
| PEER | First sighting in this run without a baseline. |
| FIRST | First observed socket and peer association, including repeated destinations. Startup inventory may predate capture. |
| ATTEMPT / CONNECTED | TCP states or counters reported by the provider. A short connection may appear after the handshake or only at closure. |
| TRANSFER | Byte counter growth. A missing or reset counter leaves the delta unknown. |
| TOTAL | Per-app socket totals for peers in scope. Initial sent and received counters stay separate from growth. An unknown growth value means no comparable pair of readings was available. A measured zero only describes the intervals compared. |
| CLOSED / END | Reported closed state or removal of the tracked source. Native UDP also expires after 60 seconds without an update. Sampled END is always an estimate. An estimated end does not establish a graceful shutdown. |
| UNKNOWN | UDP activity without a usable destination. Initial counters and subsequent growth stay separate from peer totals. A final STATUS line summarizes these readings by harness, including interrupted measurements. Local traffic is possible even in a public-only watch. Use `--verbose` to see individual changes. |
| UNVERIFIED | A name hint survived, but the owner could not be verified. The warning explains what evidence was missing. The destination stays hidden and the event cannot enter peer baselines. |
| HISTORY | Evidence already on disk when the watcher started. |
| CACHE | A new or changed Claude cache file matching a Sift pixel key. A matching GIF, HTTP 200 and Sift certificate are stronger evidence than an address alone. |
| LOG | Newly visible log records. Database writes may appear late. HTTP 202 means accepted for processing. A 503 is an error response. |
| MARKER | A local trace of a device check. This alone cannot establish delivery. |
| RECOVER | A previously unavailable source has resumed. Earlier gaps remain. |
| STATUS | Includes idle apps with no observed public sockets. A quiet interval cannot establish privacy. |
| GAP | An unavailable source, partial observation or other coverage problem. |

The IP hints are historical DNS matches and may be stale. The script does no active DNS lookups. A new IP does not mean a new recipient. A new request to an old IP can carry different data. The watcher prints a peer label once per app/IP/port per run. Each attributed native flow with a known peer has its own FIRST record. Local evidence is checked independently, including for known destinations.

## What data was visible?

### Claude in Chrome on macOS

The browser check is **off by default**. Add `--chrome-default` for one invocation to include Chrome’s Default profile in addition to the normal harness checks.

```sh
./harnesswatch.py --backend events --chrome-default --fields
./harnesswatch.py --scan --chrome-default --fields
```

This reads only the fixed Chrome Default HTTP cache on macOS. It enumerates metadata and checks simple-cache headers and up to 88 bytes of each candidate key for the resource prefix. It processes the full key only for the exact Anthropic pixel path prefix with a recognized partition or no partition. It requires a single HTTPS Claude page URL, a numeric GIF path, and the expected fields before checking response markers. It does not open the history or cookie databases, inspect unrelated response bodies, install an extension or attribute arbitrary Chrome sockets to Claude. Other browsers, profiles and nonstandard paths are outside this check. Incognito, evicted and uncached requests may leave no evidence.

Browser results are labeled **Chrome Default**. Browser title values stay redacted even with `--reveal-titles`. Desktop and Chrome evidence have independent health and field comparisons within the same pinned reference. A change in profile coverage is visible when comparing against a new pin. Large browser inventories can take minutes to finish and increase CPU and memory use. Stop with Control-C. A partial scan can miss matching entries.

### Claude Desktop

The desktop and Chrome readers check a 24-byte cache header and at most 88 bytes of each key before looking for the rest of an Anthropic pixel key. The exact host and path prefix must fit in those 88 bytes. An unfamiliar or longer partition prefix can leave a pixel undetected. The readers refuse hard-linked entries and report a coverage gap. Control characters and literal spaces in the resource URL invalidate it.

The Claude cache view shows the host, HTTP/pixel/certificate evidence and categories found in the retained Sift query. Use `./harnesswatch.py --fields` for parameter names or `./harnesswatch.py --scan --fields` for history alone. Missing and empty titles are distinguished. Familiar generic page titles appear on screen. An unfamiliar title triggers a **SENSITIVE** warning because it could contain a conversation name. The warning alone cannot establish that it did.

To view those titles deliberately, use `./harnesswatch.py --scan --reveal-titles` in a private interactive terminal. Values can remain in terminal scrollback. The preview escapes control characters and limits repeated values to four titles of 200 characters each. JSONL reports omit every title value, including generic titles.

The dates shown for Claude Sift are the modification times of matching cache files. Codex Statsig dates come from matching diagnostic rows, with missing or invalid timestamps excluded from the range and marked separately. Neither range proves the first or last transmission, continuous tracking, or how long a service retained data. Review combines batches by date for each evidence group and labels discovery separately. Older reports may have partial dates or no source time.

Private `--review` separates historical evidence from newly observed records. For new reports, it reconstructs the Sift field categories, sensitive-title warning, cached outcome and cache file modification range from allowlisted data. `--fields` adds recognized parameter names. The review also distinguishes Statsig POST, acceptance and failure records, Clearcut status codes and Amp send failures. Older reports can lack the structured breakdown. Review never prints the saved free-text detail. Counts-only exports exclude the breakdown, and pins keep signal types without values.

A cache key documents request parameters. A matching successful response adds evidence of an exchange. Neither establishes how the service used or retained those fields. Cache file times indicate local changes. The watcher does not attach cached requests to concurrent sockets. Codex, Amp and Antigravity diagnostics show only the specific logged requests, responses or errors listed below. Unknown encrypted data stays unknown.

## Other ways to run

```sh
# Check retained evidence once, without monitoring network traffic.
./harnesswatch.py --scan

# Watch only network counters for about one minute.
./harnesswatch.py --network-only --seconds 60

# Run the offline test suite.
python3 -B -m unittest -v
```

Saved event reports contain times, app labels, remote addresses, ports, counters and evidence summaries. They omit raw URLs, query values, account identifiers, prompts, full process arguments and raw log lines. Treat them as private. They are created with owner-only access and cannot overwrite a previous report. The baseline never updates itself.

For offline replay, use `./harnesswatch.py --replay recording.jsonl` with an existing socket recording. Each line must be a JSON array in the form `[timestamp, "process.pid", protocol, local_port, remote_ip, remote_port, bytes_in, bytes_out]`, with an ISO 8601 timestamp and a protocol such as `tcp4`. Files created by `--save` are event summaries for use with `--baseline`. Replay uses only the recorded basename as a candidate. A path string cannot establish installation. Replay reports stay offline and name-only even if a peer is KNOWN. Each input row must fit in 64 KiB and byte counters must be unsigned integers or decimal strings.

## Detection coverage

The macOS evidence readers check for current-user regular files and open directories under the home folder without following links. For Claude's relative `Cache → Cache.noindex` layout, they open the named sibling directly. Redirected storage, including a linked log directory, can leave evidence unavailable. SQLite reopens a path internally, so metadata checks cannot eliminate every replacement race.

- **Claude Desktop** checks the main Chromium Cache_Data for Sift GIF requests, main.log for Umber Finch worker starts, and the app directory for three Umber Finch records. It recognizes exact Glistening Summit next/last keys in LevelDB tables and write batches. Values and text mentions cannot trigger a match. These keys can be historical or deleted. A new discovery can reflect file compaction. Files over 16 MiB, damaged records and unsupported formats produce a coverage gap. Earlier versions could flag plain text in raw logs, so treat older traces as unconfirmed. A loader in a JavaScript bundle is not an activation signal.
- **Codex** checks the local logs_2.sqlite Statsig adapter for event POSTs, response statuses and network errors. WAL reads require existing sidecars. A write-denied and network-denied macOS sandbox-exec helper serves both WAL and rollback-journal reads and exits on shutdown. Every scan reopens the database, reads a new snapshot and releases the read lock before returning aggregates. A failed worker can restart on a later scan. Missing sidecars, nested sandbox restrictions, lock contention or timeouts produce a GAP. The next successful read reports recovery. The monitor never forces a checkpoint. HTTP status counts describe log records and may include duplicates.
- **Amp** checks `~/.cache/amp/logs/cli.log` for telemetry failures and structured startup and user-message records. In **Evidence**, select **Startup send logged** to see the environment flag and counts of skills, tools, guidance files and MCP servers. **User message send logged** means the client reported sending a single text block. The monitor does not save the text, model, thread or request identifiers. **Startup serialization logged** shows the local size of a single-frame startup message. Size is separate from measured network bytes. Counts and sizes are ranges across matching records in one read. Records can repeat and cannot identify a recipient, prove delivery or establish that skill files or environment variables were transmitted. Encrypted headers remain unavailable.
- **OpenCode** matches the exact CLI executable name `opencode` (`opencode.exe` on Windows). The bounded log reader checks `~/.local/share/opencode/log/opencode.log` on macOS by default. Linux and Windows require `--opencode-log`. A structured catalog GET failure identifies either `models.dev/api.json` or `models.opencode.ai/api.json` from the request target, even when both errors mention models.dev. Successful refreshes can be silent.
- **Title generation started** and **Build agent inference started** in Evidence identify separate OpenCode 1.18.30 log records. A title call may include the prompt. A Build call may include local instructions, paths and skill metadata even in an empty folder. Neither label indicates a public share, a Claude Sift title or a confirmed transfer. A single prompt can produce both entries and two runtime selections. Do not add them up as network requests. The monitor does not turn on body capture.
- **OpenCode runtime selections** are grouped into two categories based on the 1.18.30 request builder. Provider IDs starting with `opencode` can attach project, session, request and client headers. Other providers can receive session identifiers. Either path can include a parent session ID. Selection counts describe local log records. They cannot verify a request, the actual headers or the operator. Provider and model values stay private. The reader separately flags share creation, sync starts, sync errors and removal attempts. These entries can warn of potential message and code diff sharing. They cannot confirm the recipient, uploaded fields, successful delivery or removal. Each notice includes the earliest and latest matching UTC log timestamps in that read. Private review distinguishes those times from discovery. Titles, share links and IDs stay out of the notices. No automatic session database, configuration or credential inspection. Other catalog hosts, log formats, desktop wrappers and plugin traffic may go unidentified.
- **Antigravity** checks the desktop language server log for Clearcut response statuses. Both macOS feeds label the exact `Antigravity.app/Contents/Resources/bin/language_server` layout as a language server. Outside bundles only `.gemini/antigravity/language_server` and `.gemini/antigravity/bin/language_server` are standalone server candidates. Other layouts may go unrecognized. A lookalike directory or a language server under an arbitrary project directory no longer matches. These path hints cannot verify the publisher. It cannot infer the contents or account settings from network traffic.
- **Event attribution** checks the kernel path, process lifetime, user and executable identity. Only matching applications are forwarded. App family remains inferred. Bundle hosts can be shared, and an unrelated CLI with a matching basename can look similar. A parent appears only when the monitor also saw a matching parent. The in-memory parent index expires after 60 seconds without a new sighting and allows 15 seconds for a late match. It drops stale edges on image replacement. For another socket from an already observed process, the helper can reuse its same-user check for up to 15 seconds only when PID, kernel lifetime and nonzero socket image UUID all match. A name alone never recovers an endpoint. For previously observed owners the helper also watches for executable changes and rechecks identity before reporting changed counters. On an identity break it ends attribution and withholds subsequent bytes on the inherited socket. The app's connection is left open. The helper caps concurrent process notification queues at 64 and warns when it must rely on live identity checks alone. A process can still finish before its first identity check. No code signature, business purpose or recipient is verified by an IP address.
- **Fast CLI exits** can also be matched while macOS still supplies an exit snapshot. For a candidate CLI, the helper now requests the lifetime and user information before the path lookup, which can race with process cleanup. It still requires an actual exiting snapshot and a missing process for exit attribution. This requires a matching PID, kernel lifetime, start time evidence, real and effective user IDs, nonzero executable UUID matching the socket and exact CLI name (`amp`, `codex`, `claude`, `opencode` or `agy`). A live path for that same CLI name and image must have been observed in the preceding 15 seconds. Only the image is corroborated across launches. The current process keeps its own lifetime, parent and credentials, with unknown version. FIRST and review label this inference separately. Once macOS discards the process record, this method cannot recover it. Unsupported cases remain unverified.
- **Codex Computer Use** is included in Codex for both macOS backends. The `Codex Computer Use.app/Contents/MacOS/SkyComputerUseService` layout gets the **Computer use helper** label. This is a path inference. A connection alone cannot identify the data sent.
- **Bundle functions** on the macOS event backend are optional inferences from recognized layouts. The CLI, By process component list, Inbox and private review can identify a desktop executable, bundled helper, bundled CLI or the ChatGPT Sparkle updater. A generic updater name or launch argument is insufficient. The updater remains a shared host. The display hint never narrows a rule, changes a pin or proves the purpose of a connection. The observer retains no additional executable paths.
- **Shared hosts and relays** stay separate from individual requests. In the ChatGPT bundle the exact executable names `Codex`, `codex`, `codex-code-mode-host`, `Codex (Aperitif)` and `Codex (Aperitif Renderer)` identify candidate helpers. Other components are shared hosts. A matching directory name or command argument cannot identify a helper. When the app connects to a local proxy, use `--include-local` to observe that hop. The proxy's separate downstream socket cannot be assigned to the app from the connection alone.
- **Unverified owners** appear under Monitor in the Inbox. The CLI and inspector distinguish a missing process snapshot, an exit before verification, an exit snapshot that failed checks, and a missing recent match for the CLI image. Different hints and reasons form separate alerts. Return opens Coverage. Offline review counts the reasons. A missing snapshot alone cannot tell us when the process exited or which app made the connection.
- **Missing image IDs** appear explicitly on FIRST and in review. An all-zero executable UUID provides no image evidence. Current-user path and process lifetime can still identify a candidate. Missing IDs are stored as null and cannot authorize post-exit recovery.
- **Sampled activity** tracks adjacent observations using the app, process start, component, protocol and socket addresses. The local address is used in memory only. A missing tuple, counter decrease or component change ends that comparison. END is an estimate, including when an incomplete sample could explain the disappearance. A return gets a new FIRST. A stale sample or clock gap clears comparisons. The final STATUS includes the number of samples, last header interval and sample age. Between snapshots, short connections can vanish and a reused tuple with increasing counters can look continuous.
- **macOS sampling** retains a socket sighting when nettop leaves either byte column empty. The missing direction stays unknown until two comparable readings arrive. The opposite direction can still show growth. Sampling uses numeric nettop rows, kernel executable paths and recent process start times. In a repeated local hour the sampler picks the occurrence closest to receipt time. Both feeds require the real and effective user to match the watcher for attribution. The sampler rechecks PID, user and start time after a second path lookup. It compares available kernel process and image IDs in memory. If these change on a continuing socket tuple, or the harness family changes under the same PID and start time, the sampler shows a gap and starts a new flow. It withholds the byte increase spanning that change and measures growth from the next comparable reading. A change between snapshots can still escape detection, especially if the executable ID is missing or unchanged. Sampling cannot establish initiator direction. Malformed rows, interruptions, source loss and scanner outages generate coverage notices. Missing data remains unknown.
- **Replay** marks exact name-only matches as candidates. Legacy bare language_server rows are unresolved without supporting path evidence. Replay is offline and never starts the live collector.
- **UDP socket reuse** can put several destinations on one set of counters. macOS can retain the first IPv4 destination after the sender switches and omit the remote address entirely for IPv6 sendto. FIRST displays any reported socket address with a warning. UDP TRANSFER reports growth without attaching an IP or port, even when the displayed address stayed the same. This applies to both native and sampled observations. Review applies the same limit to older records. A new peer or a return after a 60-second idle end starts a fresh flow. Continued socket readings are marked in FIRST records. Growth across those intervals appears as a socket-level TRANSFER without a peer address. A filtered peer or a switch between visible and unavailable addresses breaks the comparison. For an addressless socket, growth can continue across an estimated idle end while its native identity and coverage interval remain intact. Individual datagram destinations can still be missing.
- **Clock gaps** are checked before each native event, including socket updates that arrive before the next heartbeat. The sampled fallback checks at header receipt. A change in elapsed versus awake time above 250 ms or a wall-clock shift above three seconds, plus measurement uncertainty, starts a fresh interval. A clock read spanning 250 ms or longer is isolated. The watch drops stale counter comparisons and process links and reports a GAP. The number of missing flows is unknown. Smaller clock changes can go unnoticed.
- **Totals** separate first sent counters from growth observed later. The initial event inventory is coalesced before counting growth. A sequence gap or clock discontinuity starts a new interval. Never add initial counters to deltas to estimate an exact upload.
- **Log format** For Claude, Antigravity, Amp and OpenCode, a batch of complete lines needs a known header or a recognized signal. A batch containing only continuation lines can trigger a warning. One recognizable header does not validate every line. The watcher also reports malformed or oversized signal candidates. After either warning, a quiet file or an unfinished line leaves the check unavailable until a recognizable batch with no skipped candidates arrives. After an unknown format, the first recovered batch is historical. Checks for other sources and the network watch continue.
- **Log rotation** Each poll reopens the fixed paths for Claude, Antigravity, Amp and OpenCode. On macOS the reader rejects multiple hard links, files without owner read permission and files writable by other users. If a replacement opens safely, the reader tries one final read of the previous handle after checking it again. Only the prior file’s tail can produce new alerts during a rotation. Existing records in the replacement are history. A failed reopen releases the previous handle without reading it. Later writes to rotated files can be missed.
- **Log evidence** requires a recognized record. Amp requires one top-level JSON message, Antigravity requires a client logger prefix and a valid HTTP status, and Claude requires the timestamped worker message. Matching text in another field or conversation can otherwise cause false alerts. Recognized candidate lines over 256 KiB and malformed Amp candidates generate gaps. A read starts on a complete line within the last 8 MiB. The reader checks up to 128 bytes at its previous read position using a session-only tag. A detected in-place rewrite starts a fresh historical pass. A rewrite that preserves that boundary can escape detection.
- **Limits** include ephemeral processes, log rotation, format changes, disappearing caches, proxies, shared hosts, provider restrictions and missing kernel events. A first successful read per source is historical. The watcher drains open logs on rotation, with an 8 MiB per-read limit. Compaction can repeat local markers. The monitor cannot block connections. It does not start at login or run when closed.
