# Platform validation

## macOS launch guard without Developer ID

On Apple Silicon macOS 27.3.1, `python3 -Bu verify_launch.py` and `/usr/bin/python3 -Bu verify_launch.py` exercised the real launcher under an ordinary user account. With `--mac-guard --allow`, the listed tunnel returned `OK` and the unlisted one failed without reaching its receiver. Forcing the same test client to ignore the proxy reached the unlisted receiver without the guard. With the guard, curl exited 7 and the receiver accepted nothing.

In each run, a disposable CLI and its child each tried TCP connect, UDP connect and UDP sendto using IPv4, IPv6 and IPv4-mapped IPv6, both with and without a proxy exception. All 36 attempts returned permission errors. No receiver saw traffic, the CLI's exit status 37 survived, and independent senders delivered to all four receivers. Separate checks refused an unrestricted bootstrap and socket-backed stdin.

The proxy listens on IPv4 loopback only. A separate local test found that the sandbox's `localhost` exception also permitted the same port on another IPv4 address assigned to the Mac. These tests do not establish vendor compatibility, DNS isolation or control over traffic delegated to other services.

## Launch-only controls and CONNECT filtering

`python3 -Bu verify_launch.py` ran on Apple Silicon macOS and x86-64 Linux. It copies the system client under a test name and uses only loopback. The listed receiver got the expected request without proxy credentials and the child returned the response on stdout. The unlisted receiver accepted no connection through the tunnel. An intentional direct request to that same receiver succeeded and produced a possible bypass warning with zero tunnels. The check holds connections for two seconds to cross a sampling interval.

`test_privacy.py` covers child settings, argument boundaries, redaction, exit codes, preview, invalid authorities, authentication, denial before DNS and incomplete-request cleanup. These checks verify launch requests and cooperative proxy behaviour. They do not show that installed vendor versions honor the settings, prevent telemetry to shared hosts or use a proxy for every request.

## Cursor and Grok attribution

On Apple Silicon macOS 27.3.1, `python3 -Bu verify_proxy.py` checked 37 controlled clients and matched all 24 expected owners with no additional matches. The cases include Cursor's desktop and renderer layouts, the dedicated CLI names, selected versioned runtimes and misleading names. `verify_sampled_cli.py` matched 11 images and excluded 10 on Linux, and [matched nine and excluded eight on Windows](https://github.com/byte/harnesswatch/actions/runs/53218382254). In a Linux virtual display, selecting each harness showed only its held loopback peer. The Evidence view reported network-only coverage and both mute controls worked.

The optional Linux tracing helper compiled but the orb kernel returned ENOMEM before verification on both old and new builds. In a disconnected Debian 6.12.123 x86-64 RAM guest the verifier caught a variable stack offset in the Grok suffix check. With the index bounded, the same guest loaded R5ST. A UID 1000 sender made one UDP loopback attempt per image. The reader identified `cursor`, `cursor-agent`, `grok`, the Grok download, a versioned Grok agent host and a versioned Cursor Node runtime, in order. Bare `agent`, `node` and `grok.bak` produced no matches. These fixtures test classifiers, not vendor identity or the completeness of installed layouts.

## Temporary native TCP guards

`verify_linuxguard.py` on Linux 6.1.190+ denied ten connects from the launched client and its detached child across IPv4, IPv4-mapped IPv6 and native IPv6. The target receivers accepted none. Alternate addresses and ports, UDP and outside-group clients delivered their bytes. The verifier checked UID, GID, home, capabilities, normal exit, termination and cleanup.

The [Windows WFP run](https://github.com/byte/harnesswatch/actions/runs/53218005497) built both x64 programs with MSVC. `verify_windowsguard.py --apply` saw two WSAEACCES results with zero accepts for each of IPv4 and IPv6. The same executable name at another path, other ports, another IPv4 address and UDP remained usable. Delivery returned after an eight-second expiry and after forced termination. All tests used disposable loopback clients, no vendor accounts or external destinations.

## Native Windows sampling and private reports

The [Windows Server 2025 run](https://github.com/byte/harnesswatch/actions/runs/53155711479) used Python 3.13 on a hosted x64 runner. Of 45 targeted tests, 43 passed and two POSIX-only checks skipped. The Windows checks created and read local NTFS reports, refused overwrites and writes to frozen pins, and refused both reads and new reports through a working directory junction. Activity creation, exclusive access, rotation, reopening, clock changes and corrupt-file rejection ran against real files. A second read handle was correctly denied while the archive was open, so the rollback test now snapshots the closed file. This does not establish cross-account isolation or all reparse-point behaviour.

`python -Bu verify_sampled_cli.py` used temporary copies of the system curl executable with the CLI names for Claude, Codex, Amp, Antigravity and OpenCode, plus an unrelated `amp-notes` control. All five matched the receiver's corresponding source ports and the control stayed out. Private CLI review succeeded. This exercises production name attribution, not vendor authenticity. Run on an isolated machine: it temporarily records a real three-second network-only watch including local addresses. No report is uploaded. The same check passed on Linux.

`python -Bu verify_portable.py --attempts 8` selected the verifier interpreter. For each of IPv4 and IPv6, Windows matched all eight held TCP sockets with stable bind times, missed all eight opened and closed between samples, and reported no extras. EStats supplied 0/8 comparable readings in each family. Exit 2 warns about missing optional byte coverage; a socket mismatch fails the job. Both UDP binding checks distinguished an open socket from a closed one but could not distinguish idle from sending or identify the peer.

The [Windows workflow](.github/workflows/windows.yml) runs on Python, Windows guard and workflow changes on main or by manual dispatch. Only the dedicated guard test requests temporary WFP filters, on the hosted runner. It does not change auditing or counters. Actual vendor sessions, enabled EStats, live Security events and the interactive desktop remain unverified. Run `py -3 -B verify_windows_tray.py` from an Explorer desktop with Tk to check notification-area registration and callbacks separately.

## Owner attribution, heartbeat continuity and watch health

On Intel macOS, `python3 -B -W error::ResourceWarning -m unittest -q` ran 439 tests, with 438 passing and one skipped. Four targeted regressions first reproduced missed bundle and deleted-image attribution, missing owner warnings and the 50-byte dashboard freeze. Tests also cover both occurrences of a repeated hour, a delayed sample crossing the rollback, midnight, small and large recording clock steps, repeat blocked decisions after acknowledgement, missing sources, unsafe paths and subsequent loss. Linux process tests used substitute procfs entries. Linux and Windows reader resets were exercised in Python. Native Linux, BPF and Windows were outside this run.

- `python3 -B verify_display.py --attempts 100 --client computer-use` used a disposable client in the Codex helper layout. The local receiver saw 100 attempts with 100 FIRST, ATTEMPT, CONNECTED and END records, zero extras and no notices. The installed helper was absent during the passive check. These were controlled clients, with no evidence about current vendor traffic.
- A separate disposable helper held a single TCP loopback socket open. Both macOS path lookups labeled the helper. After 50 measured bytes, the test paused the event reader for 6.1 seconds. The feed reported one late heartbeat and resumed after 6,810 ms. A further 1,000,000 bytes reached the receiver. The peer and Activity graph both totaled 1,000,050 bytes. A warning can still indicate missed observations on other sockets.
- A running test executable under a disposable Claude versions directory lost its path after unlinking. The sampled lookup went from one owner to zero. Four new loopback connections produced four native unverified notices with destinations withheld. Sampled unresolved rows were tested separately with parser inputs.
- The first Activity window run timed out before readiness. After `python3 -B harnesswatch.py --prepare`, `uv run --offline --python 3.13 python -Bu verify_activity.py` completed all phases including permission failure, invalid file and offline review. The receiver got 100 bytes on 100 connections. The saved and live graphs agreed on 64 bytes of growth. Initial readings account for the remaining 36 bytes.

## Unknown log formats and recovery

On 7e45e46 an unfamiliar complete line still left Claude, Antigravity and Amp checked. An invalid Amp telemetry record made its reader unavailable for just one poll on an otherwise idle file. The four log readers now check each new batch for a known header or signal. They retain the byte position and keyed boundary check across format failures. They do not retain the unknown line. Idle polls, partial writes and truncation to an empty file cannot clear a record warning. A recognizable batch can include unrecognized lines. This is a format check, not full schema validation.

On Intel macOS 14.7.8, the installed Claude, Antigravity, Amp and OpenCode logs yielded ten historical groups, then zero duplicates in the next read. All four checks succeeded. Temporary files exercised embedded headers, unrelated continuations, partial lines, truncation, recovery, redaction and skipped candidates. `python3 -B -W error::ResourceWarning -m unittest -q` ran 427 tests with one Windows skip. The 53 tests in test_events passed after refining the verification tool’s warning categories.

Two executions of `python3 -B verify_display.py --attempts 100 --with-evidence` used a controlled loopback client named amp with the ordinary local checks running. Each displayed 100 of 100 receiver-confirmed TCP connections with all three states and zero extras. Both exited 2 with an explicit log history limit. The first also reported an incomplete scan whose cause the old test filter could not distinguish. The filter now separates Claude storage gaps from shutdown interruptions. The second reported only the history limit and measured attempt to FIRST output at 1.032/37.464/56.187 ms p50/p95/p99. Neither run qualifies sustained load or a vendor client.

## Reopening active diagnostic logs

On 26af297 the Amp reader classified a pre-existing record in a replacement file as new. It also accepted another event after a second hard link appeared on the open file. The three default macOS log readers now share the OpenCode reader’s rotation procedure. They distinguish a final read of the prior handle from history in the replacement. Revoked access discards the handle. A failed check on an old file does not prevent a safe replacement from being scanned.

On Intel macOS, two consecutive bounded reads of the installed Claude, Antigravity, Amp and OpenCode logs recognized ten historical groups, then no duplicate groups. All four previous handles closed. The 76 tests in `test_evidence`, `test_harnesswatch`, `test_logsignals`, `test_opencode` and `test_amp_signals` passed. Real temporary files exercised rotation, loss of owner read permission, group and other write access, new hard links and recovery. The installed logs were read without modification. A change between the final access check and a read can still escape detection.

## Amp startup and text-message evidence

The macOS log reader previously recognized only an Amp telemetry failure. In each of two authorized prompt tests in separate empty folders on Intel macOS, Amp CLI 0.0.1798761652-g8d5bf2 logged both send and completion rows with the same send direction. Matching direction alone would count both. The reader now requires the exact send message, level, logger, type and supporting fields. It handles the executor's separate single-frame serialization record independently.

A bounded read of the installed CLI log, restricted for comparison to the two test intervals, produced one context send, one user text send and one serialization record per interval with zero skipped candidates. The context rows each reported 39 skills, 23 tools, environment present, no guidance files and no MCP servers. The two serialization records reported 185,214 and 185,222 bytes. Neither a receiver nor the full message bodies were available for those frames. The monitor did not join on identifiers or attribute a socket to the records.

An Aqua Tk exercise fed the installed reader's three redacted historical groups into a live macOS event watch. A separate disposable client on IPv4 loopback made 100 TCP connections and the receiver confirmed 100 one-byte writes. The dashboard matched all 100 flows and bytes, rendered the three historical groups and their timestamps, and generated zero new evidence alerts from history. No new vendor prompt was needed for this check.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 422 tests with one Windows-only skip. Tests include nested and duplicate fields, invalid timestamps, partial lines, completion and receive rows, numeric limits, redaction, private review, pins and shareable counts. Other Amp versions and platforms remain unqualified.

## Activity file access during idle review

On acd6ea6, adding a second hard link to a disposable open activity file allowed another saved graph to load. After 1.3 seconds the worker still reported Review. Rechecks now run on the open handle during idle passes, before batches, when reading rows and before clearing. They cannot detect every transient change or revoke another process’s access.

On Intel macOS, `uv run --offline --python 3.13 python -Bu verify_activity.py` used two controlled clients and a loopback receiver. The first 100 one-byte connections produced 100 saved flow sightings and 73 bytes of growth matching the live graph. The remaining bytes were present in initial readings. After clearing one harness and adding ten connections for the other, changing the test file to read-only caused the Aqua window to clear the graph and details and show file unavailability. The live session remained active. Restoring the test file to mode 0600 and explicitly reopening it recovered all 50 retained flows. Clear-all, malformed input and paused review also passed. The exercise forwards the dashboard’s quiet flag and filters out unrelated traffic.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 418 tests with one Windows-only skip. The idle mode change and new hard link used real temporary files. Windows handle and access control checks used test doubles. Native NTFS behavior is unverified.

## Upload alerts with missing receive counters

On e811b19, three TCP readings with sent counters of 0, 70 and 100 and receive counters of 20, unavailable and 25 produced 100 bytes of sent growth in both the sampled and native flow trackers. The upload threshold counted zero. Both trackers now mark only a missing receive observation with an intact send delta. Counter decreases, lost ownership and missing send measurements receive no exception. A reviewed journal must contain an explicit consistent marker. Older records retain the conservative threshold behavior.

A native macOS test with the helper restricted to its parent sent 70 and 30 bytes on one IPv4 loopback TCP socket after observing an initial zero. The receiver confirmed 100 bytes. The same live events fed a control reader and a second reader with only the receive value withheld at 70 sent bytes. Both measured 100 sent bytes and alerted once at 100. The missing observation was deliberate. This does not establish how often an OS counter is unavailable.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 415 tests on Intel macOS with one skip and no failures. The volume checks include sampled IPv6 and native IPv4 records, interrupted directions, alert deduplication, contradictory imported markers and review of current and older journal rows.

## macOS first-read backlog

On d34eaf5 a pipe containing a seven-second-old heartbeat and a fresh heartbeat returned two ordinary pulses. The reader checked the age only after a watchdog warning. A delay before the first read or while waiting for a read could therefore appear healthy.

`python3 -B -m unittest -q test_events` passed 53 tests, including late first reads, retained host-wide delivery counters, a delayed read returning a fresh pulse, final refresh and timeout recovery. A direct native test on Intel macOS 14.7.8 used the observer process filter and 16 disposable connected IPv4 UDP sockets. After the pipe became readable, the test waited 1.5 seconds, sent one byte per socket to a loopback receiver and waited another 5.4 seconds before consuming. All 16 datagrams arrived. The reader matched all 16 sources and removals, with zero extras and zero reported pipe drops. Two stale pulses produced one late warning (6,910 ms) and one recovery (6,911 ms) once a heartbeat within the five-second limit arrived. This validates a delayed reader. It does not identify the fate of earlier missed events or improve UDP recipient visibility.

## OpenCode inference records and catalog hosts

On Intel macOS, a bounded read of the retained OpenCode 1.18.30 log over one authorized empty-directory prompt found one title stream, one Build stream and two runtime selections. No candidate in that window was skipped. A separate, process-scoped diagnostic during the original test confirmed two successful inference POSTs. Both bodies included the test prompt. The larger body contained local environment and skill metadata. This evidence applies to that test. The normal collector reads no bodies and cannot establish delivery, tie a log row to a socket or infer downstream recipients. No raw capture or private labels are included here.

`python3 -B -W error::ResourceWarning -m unittest -q test_logsignals test_opencode test_services test_reports test_dashboard` passed 114 tests. Cases include incomplete writes, invalid ID shapes, redaction, distinct catalog hosts, misleading URL suffixes, report review, pinning and keeping ordinary inference separate from sharing and Sift alerts. The newer catalog **failure** format is fixture-tested. A successful catalog GET during a live session cannot validate a failure record.

With the installed log, `--scan --opencode-log --save` and `--review` both exited 0 and showed both new labels without observed session, provider, model or home-path values. A passive Aqua Tk watch using Python 3.13 and `--dashboard --opencode-log --backend events` retained 15 peer groups across harnesses. Both label searches showed historical records with unverified delivery. An unmatched search explained the active filter. The bounded log scan also showed partial history. No additional vendor launch was needed. The new formats have no native Windows or Linux vendor qualification.

## Empty Connections view

`python3 -B -m unittest -q test_dashboard test_inbox` passed 42 checks. They include separate retention of process and destination groups, UDP binding peaks, unverified owner notices, no cross-app disclosure and no promotion of name hints to peers.

`uv run --offline --python 3.13 python -Bu verify_dashboard.py --share-log` exercised Aqua on Intel macOS. The initial OpenCode view showed a local history warning without a visible destination. Two controlled clients then made 100 loopback TCP connections and delivered 100 bytes. The dashboard saw 100 attempts and 100 establishments, split the two owners evenly and explained the empty results of the version and UDP filters. The watch remained degraded with partial fixture log reads. A rotated **fixture** verified the share warning. Neither the executable names nor the fixture establish a vendor transmission.

## Offline suite isolation across hosts

Five CLI tests now select the macOS adapter they mock. Previously the host OS could select a live Linux or Windows collector and run indefinitely during an offline test. The macOS parser imports Unix terminal support only when starting nettop. Discovery with pty, tty, termios, fcntl, resource, pwd and grp unavailable found all 405 tests on macOS. This does not qualify Windows.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 405 tests with no failures on Intel macOS 14.7.8 (one skip) and in a loopback-only Ubuntu 24.04 x86-64 guest (Python 3.12.3, kernel 6.8.0-31, UID 1000, nine skips). Include native.m in a source-only test copy because the helper cache test reads it.

In that guest, `python3 -Bu verify_portable.py --attempts 25` matched 25/25 held sockets and missed 25/25 deliberately between-sample sockets for each of TCP and UDP on IPv4 and IPv6. Both TCP families verified initial counters and growth. Unconnected UDP sends reached both receivers without a destination being assigned by the sampler. On macOS, `python3 -Bu verify_exec.py --sampled` matched both executable transitions. Each receiver got 18 bytes, with 3 initial bytes, 10 withheld during the transition and 5 subsequent bytes. These are controlled clients, separate from vendor traffic.

## Conflicting Windows TCP owners

Offline IPv4 and IPv6 fixtures supplied a second process ID at the same endpoints in a different TCP state. The state is part of the Windows EStats input, so the former exact-key check could miss the conflict. Compared with dbf6e9a on the same fixtures, candidate rows fell from four to zero when both processes matched, and from two to zero when only one matched. Both cases previously accepted two counter readings. The new code reports four and two unresolved candidate rows respectively, makes no EStats calls for those rows and reuses the first buffered table to check for conflicts.

When the conflict first appeared during confirmation, both earlier peer sightings were preserved. The two previously accepted readings were withheld with two unresolved notices. Tests include both row orders, module and PID-only tables, same-PID duplicate rows, state changes and negative owner checks. The host suite `python3 -B -W error::ResourceWarning -m unittest -q` ran 405 tests with one Windows-only skip. These are fixture results on macOS. No Windows API call, native timing or live Windows process change is established by this check.

## TCP counters across sampled owner changes

On a disconnected Ubuntu 24.04 x86-64 guest (kernel 6.8.0-31, loopback only), `python3 -Bu verify_exec.py --sampled` exercises the production sampler as an ordinary user. This check requires a local C compiler, readable process information and TCP_INFO counters. Disposable Amp-to-Amp and Amp-to-OpenCode clients keep the TCP tuple, socket inode, cookie, PID and process start across exec. Each receiver verified 3 bytes before exec, 10 after exec and 5 more after the next reading.

The guest fed the same real sample rows into the accounting code at 5e7c0fb and the revised code. In both trials, 5e7c0fb summed first readings of 3 and 13 to 16 and added 5 bytes of growth with no warning. The second first reading counted the original 3 again. The revised sampler kept only the initial 3, showed one ownership gap, withheld the 10 spanning exec and measured 5 later bytes for the second image. No change to connection timing, permissions or application settings. The guest ran 43 tests in `test_linuxdiag`, `test_portable` and `test_windows` with one skip.

Intel macOS 14.7.8 passed the same two live scenarios with nettop and the existing kernel image checks. The 67 focused host tests in those three modules plus `test_collector` ran with one skip. Windows owner changes at a stable bind time were exercised with fixtures only. None of these results establish vendor behavior, detection of same-file re-execution by the samplers, or native Windows qualification.

## Why an owner was withheld

On Intel macOS 14.7.8, `python3 -Bu verify_exit.py --count 100 --after-reap` matched 99/100 immediate waits and 100/100 delayed waits on receiver-confirmed UDP loopback traffic. The reference launch matched. The cold launch, different-image client and additional already-reaped control were withheld. The helper returned two Amp name hints without recent image corroboration and two without a live or exit snapshot. It did not expose addresses or raw process IDs in those notices. There were no incorrect owners or extra records. Exit 2 reflects the missed immediate send. Name hints are aggregated across candidates. They cannot establish a one-to-one mapping to a missed send.

The optional control stops only the verifier's disposable observer before one extra client runs. The parent receives the datagram and collects the client's exit before resuming the observer. A subsequent four-pair check of the timestamp guard required a new missing-snapshot callback after resume. All eight regular sends matched. The additional client was withheld with one new missing-snapshot notice. The test demonstrates how an owner can become unverifiable even when the kernel still reports a socket. It does not explain the separate sustained-load TCP losses.

An Aqua Tk check with Python 3.13 used a network-only event watch, one disposable OpenCode-named executable and the same delayed-lookup control. The receiver confirmed one byte. The dashboard went from live observation to degraded coverage, showed the missing-snapshot explanation in Inbox, withheld the destination and opened Coverage on Return. These tests launched no vendor applications. `python3 -B -W error::ResourceWarning -m unittest -q` ran 401 tests with one skip and no failures, including reason grouping, older events and rejection of unexpected report labels.

## Controlled identity checks

Commit 98cc01e moved the process identity lookup into the macOS adapter but dropped an entry point used by two verification scripts. The verifier now reuses the adapter lookup on the test child before socket creation and fails explicitly if it is unavailable. This reference is independent of the native event helper, though it shares the sampled adapter's interpretation of the kernel structure.

On Intel macOS 14.7.8, `python3 -Bu verify_exit.py --count 40` matched 39/40 immediate waits and 40/40 delayed waits. No extra sockets or incorrect matches were observed. One live reference matched, the cold and changed-image controls were withheld, and three name-only notices could not be assigned to individual sends. Exit 2 reflects the unresolved immediate send. `python3 -Bu verify_proxy.py` checked 20 clients and found all 15 expected owners without issues. These are controlled loopback tests. `python3 -B -m unittest -q test_verify_apps` passed seven tests, including both clients' identity lookup paths.

## Sampled executable changes

On Intel macOS 14.7.8, `python3 -Bu verify_exec.py --sampled` runs two disposable clients through the live nettop fallback. Each trial keeps the same PID, process start and TCP socket across an executable change. A receiver verifies 3 bytes before the change, 10 after it and 5 later. On 0e6d06b, the same-name case yielded a single first reading of 3 and two increases of 10 and 5 with no identity break.

With the kernel process lifetime and image checks, the Amp-to-Amp and Amp-to-OpenCode trials each had two process tokens, one identity break, first readings of 3 and unknown, and a 5-byte increase for the second image only. All 18 bytes reached the receiver. The 10 bytes between observations cannot safely be assigned by sampling. These were controlled loopback executables. No vendor was launched. Tests also cover a changed image during lookup, zero UUID, disappearing identity evidence, redaction, both byte directions and the new peer summary.

After the lookup change, `python3 -Bu verify_apps.py --quick` matched 110/110 checks across 55 distinct public TCP tuples in two snapshots. Claude had 2, Codex 21, Amp 29 and Antigravity 3. There were no unstable observations, source notices or observed verifier/helper Internet sockets. Exit 2 reflects three missing Antigravity UUIDs and no stable OpenCode process. A matching process snapshot cannot detect every intervening executable change. `python3 -B -W error::ResourceWarning -m unittest -q` ran 396 tests with one skip and no failures.

## Unchanged cache inventory

On macOS 14.7.8, Intel Core i9-9880H, Aqua Tk with Python 3.13, a 24.032-second passive minimized timing probe on fee537e ran normal diagnostics with per-reader thread timing. After the first 10.015 seconds, combined CPU averaged 1.922% of one core including 0.882% for helpers. Two warm desktop cache scans used 56.83 ms of thread CPU. Sampled RSS peaked at 104.582 MiB. The dashboard retained 60 flows with all eight checks completed and a partial log history notice. No test connections were generated for that measurement.

On the same host, 20 alternating pairs of incremental desktop cache scans compared fee537e with ordered metadata reuse using Python 3.13. Both started with a fully checked index of 16,470 installed files across 23 batches. Every resulting index agreed and no entry content read was required. Thread CPU p50/p95/p99 per scan went from 28.668/34.604/34.616 to 26.077/29.500/30.627 ms. The reader still enumerates the whole directory and checks all batch fingerprints. It skips the merge and per-file comparison only with a complete matching index and no pending reads. The 64-batch limit disables whole-index reuse for large inventories. This measures unchanged metadata only. At ten-second intervals the median difference amounts to roughly 0.026 percentage points of a core. The 1% ten-minute budget remains open.

`uv run --offline --python 3.13 python -Bu verify_display.py --attempts 1300 --with-evidence --client opencode` used the production event CLI with normal local diagnostics, a disposable OpenCode-named executable and a TCP loopback receiver. At 99.99 attempts/s and peak one-minute load 2.13, the receiver and FIRST, ATTEMPT, CONNECTED and END observations each counted 1,300 with no extra connections. Attempt to FIRST stdout p50/p95/p99 was 1.071/2.065/23.411 ms. Exit 2 reflected one truncated log history notice. The test involved no vendor request from the controlled client and cannot qualify OpenCode traffic or ten-minute latency. The 54 focused tests in `test_harnesswatch`, `test_chrome` and `test_collector` passed.

## Antigravity language server attribution

The installed Intel macOS 14.7.8 Antigravity bundle has a running executable at `Contents/Resources/bin/language_server`. Both macOS adapters now recognize that exact layout for the optional function label. The standalone path classifier previously accepted any directory beginning with the Antigravity prefix beneath `.gemini`. The narrower standalone cases are candidate layouts exercised with controlled clients only. Replay still cannot establish ownership from an imported path.

`python3 -Bu verify_proxy.py` used 20 real loopback clients with a relay and independent downstream receiver. The event collector matched all 15 expected owners and the sampled process classifier matched every expected role. Both rejected the generic name, a prefix lookalike and a nested project. A misplaced binary in the bundle retained its bundle attribution without the function hint. The downstream relay was never assigned to a harness.

`python3 -B -m unittest -q test_collector test_reports test_portable` passed 88 tests, including a function change on a reused sampled tuple. The macOS helper passed Clang syntax checking. The SQLite adapter fixture needed its own macOS write-denial sandbox and passed outside the enclosing workspace sandbox.

## Sampled UDP bindings in Coverage

On a disconnected Ubuntu 24.04 x86-64 guest (6.8.0-31, loopback only), a disposable OpenCode-named Python process held 128 IPv4 and 128 IPv6 UDP sockets with no remote peer in procfs. Half of each group sent one byte to a loopback receiver. The two receivers confirmed all 128 sends. The other 128 sockets were idle. Default sampling returned no bindings. With local scope enabled the sampled collector, dashboard model and private review peak calculation agreed on 128 per family. After closing only the senders the latest counts fell to 64 each and both peaks remained 128. No peers, byte readings or network alerts were inferred.

`python3 -B -m unittest -q test_dashboard test_portable` passed 50 tests in the guest. On Intel macOS 14.7.8 the same suites plus `test_reports` passed 94 tests. Aqua Tk at 900 × 585 rendered fixture counts of 128 then 64 and a permission denial with the peak preserved. Windows table behavior and the shared-host case have fixture coverage only. Neither Linux desktop rendering nor a native Windows run is established here.

## UDP measurements without a recipient

On Intel macOS 14.7.8, `python3 -Bu verify_sendto.py` confirmed 138 bytes at two loopback destinations across six IPv4 and IPv6 sockets. Each receiver pair saw A → B → B in sends of 5, 7 and 11 bytes. The two connected sockets showed A → B → B. Unbound IPv4 reported A → A → A. Bound unconnected IPv4 and both unconnected IPv6 cases had no usable address. The two groups of sockets accounted for 69 bytes each. All 12 changes withheld the peer. The comparison adds first readings and growth only because the verifier created the sockets from zero.

A separate 900 × 585 Aqua watch used an OpenCode-named disposable IPv6 UDP sender with a loopback receiver. The receiver confirmed 100 one-byte datagrams. An unknown-destination Inbox alert showed 5 bytes at first sight and 95 bytes of growth. Return opened the matching Coverage row. The private STATUS and offline review independently agreed with those figures. No test address appeared on these records or in Connections. The private report was temporary. No vendor traffic or per-datagram attribution is established.

`python3 -B -m unittest -q test_events test_dashboard test_reports test_inbox` passed 131 tests. Cases include an addressless idle end, changing family metadata, a counter decrease, a filtered interval, a coverage break and isolation across apps and socket groups.

## Bundle metadata on the macOS event queue

On Intel macOS 14.7.8, Core i9-9880H, `python3 -Bu verify_baselines.py --metadata` received one byte on each of 1,011 loopback TCP connections from one disposable Amp-named client. The production helper matched the receiver’s source ports and all expected versions. This included 1,000 unchanged XML reads, a same-length edit with restored modification time, binary replacement, malformed data, an invalid root, rejected text, an oversized file, symlink, hard link, FIFO, missing file and recovery. Invalid metadata yielded unknown. This is a sequential test of native attribution, independent of any vendor traffic.

An isolated Objective-C timing comparison alternated three sets of 500 warm reads per installed bundle. All versions agreed with the previous Foundation lookup. Median process CPU in milliseconds per set fell from 86.07 to 8.73 for Claude, 141.18 to 8.46 for ChatGPT and 36.10 to 8.43 for Antigravity. The prior lookup timing excludes its label validation. A temporary counter-only profile of the serial callback body measured 30.572 ms across 507 callbacks before the first pulse on e0e63b9 and 19.666 ms across 512 after the change. These were separate passive watches with different background traffic. This does not establish a steady-state idle improvement or qualify the ten-minute target.

`/usr/bin/clang -Wall -O2 -fobjc-arc -fsyntax-only native.m` passed. `python3 -B -W error::ResourceWarning -m unittest -q test_events test_versions` passed 54 tests.

## Evidence flags under filters

On Intel macOS 14.7.8 a passive Aqua event watch at 900 × 585 selected Claude in Evidence after the desktop cache check. All 22 retained Sift entries had generic titles. The rendered table and inspector agreed on the redacted category. No possible chat-title or share flags appeared. This does not exclude activity outside the retained sources. No browser scan or vendor launch was used.

`uv run --offline --python 3.13 python -Bu verify_dashboard.py --share-log` matched 100 real loopback TCP connections and 100 receiver-confirmed bytes across two disposable clients. Share evidence was a controlled rotated log, independent of the traffic. At minimum window size the watch showed both hidden groups under combined harness, change and search filters. Reveal cleared the filters, focused the new group and left the history group separate. A history-only search hid one group and the action recovered that exact group. The native reading dialog arguments were checked with a test double. Full screen-reader qualification remains open.

`python3 -B -m unittest -q test_dashboard test_inbox test_reports` passed 80 tests, including possible title fixtures, empty and partial reads, canary exclusion and Inbox navigation.

## Event collection at stop

In a disconnected Ubuntu 24.04 x86-64 RAM guest with kernel 6.8.0-31, an ordinary user ran the R5ST helper with tracing capabilities inside the guest. A disposable Python client named opencode sent 100 one-byte UDP datagrams on loopback after readiness, immediately before the reader requested shutdown. The receiver counted 100 bytes, the reader saw 100 matching targets and 100 attempted bytes and the last record was a loss snapshot. This checks the reader and helper protocol, not a vendor application.

`python3 -Bu verify_linuxevents.py --attempts 1000 --rate 100` matched 4,000/4,000 TCP and UDP targets across IPv4 and IPv6 including 800/800 under 10 ms. No duplicates, extras or gaps. All 4,000 write or send counts and 2,000 TCP read counts matched. All 2,000 established and 2,002 closed states matched, including two refusals. These results apply to the event helper on this kernel. The sampled fallback has separate limits.

`python3 -B -m unittest -q test_linuxevents test_windowsaudit` passed 33 tests on macOS and in the Linux guest. Linux fixtures reject absent, stale and out-of-order final counters and cover split final loss reports. Windows fixtures exercise a full batch followed by delayed decisions on both sides of the cutoff, an empty final read and a persistent backlog. Native Windows queue timing and Security log delivery remain unverified.

## Inbox transfer evidence

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` exercised the Aqua Inbox with a live network-only event watch, two disposable OpenCode-named clients and a TCP loopback receiver. One destination alert displayed 100 observed flows. The inspector agreed with the connection view on 34 bytes of first readings and 66 bytes of subsequent growth. Each client accounted for 50 receiver-confirmed bytes. The jump to both owners, keyboard reading, pause, restart and unavailable collector paths passed. No genuine OpenCode traffic is implied.

`python3 -B -m unittest -q test_inbox test_dashboard test_activity test_services` passed 45 tests. Fixtures include Linux TCP writes following attempts, recipient changes, expired annotations, peer eviction, app and protocol separation and local evidence without a destination.

## Linux duplicate descriptors and TCP counter load

On Ubuntu 24.04 x86-64, kernel 6.8.0-31, a disconnected RAM-only guest ran as UID 1000 with two CPUs, 1,536 MiB RAM and loopback only. No event hooks were attached. `python3 -B -m unittest -q test_linuxdiag test_portable` passed 28 tests on both macOS and the guest.

An OpenCode-named test interpreter duplicated a live TCP descriptor. The test closed the last enumerated alias between holder discovery and the table read. The receiver confirmed another byte through the surviving descriptor. The sampler from 42b3a96 withheld the peer and byte reading and reported a descriptor change. The updated sampler found one peer with one measurement and no change notice. Tests also reject multiple candidate owners, all aliases lost, changed lifetimes and access failures.

The same guest held 200 IPv4 and 200 IPv6 loopback connections with both ends in the test process. The clients sent one byte and received two. Three alternating pairs of snapshots each saw 800 socket endpoints. All measured byte pairs were consistent with those transfers.

| Reader | TCP_INFO readings per pass | Full sweep time in ms |
|---|---|---|
| 42b3a96 | 711, 643, 594 | 138.42, 136.59, 138.06 |
| Batches up to 16 | 800, 800, 800 | 79.53, 78.75, 82.96 |

Under churn, `python3 -Bu verify_sampling.py --attempts 1000 --rate 100` returned **2, inconclusive**. The sampler withheld a closed or reused descriptor. It counted 1,586 of 4,000 receiver-confirmed sends over 15 samples with no duplicate FIRST, extra endpoint or receiver error. It obtained 1,913 of 1,992 TCP readings and needed no UDP table recovery. This test used a controlled interpreter. It cannot qualify a vendor installation or establish visibility between sweeps.

| Transport | Under 10 ms | 10–99 ms | 100–499 ms | 500–999 ms | 1 s or more | Held through a full sweep |
|---|---:|---:|---:|---:|---:|---:|
| TCP4 | 0/200 | 0/200 | 50/200 | 150/200 | 200/200 | 380/380 |
| UDP4 | 0/200 | 8/200 | 40/200 | 142/200 | 200/200 | 380/380 |
| TCP6 | 0/200 | 10/200 | 47/200 | 142/200 | 200/200 | 381/381 |
| UDP6 | 0/200 | 0/200 | 50/200 | 147/200 | 200/200 | 382/382 |

## Diagnostic summary consistency

On Intel macOS 14.7.8 the Aqua dashboard with `--backend sampled --opencode-log` displayed 14 live peer groups. The first read of the installed log showed a checked source, partial history and unqualified version compatibility. A test-only permission exception on the second poll updated the selected source, inspector and overall diagnostics row to permission denied. The inspector retained the last successful age and displayed the newer attempt. The exception canary was absent from notices. The test changed no permissions and did not launch OpenCode. It cannot establish behavior under a real OS permission change.

`python3 -B -m unittest -q test_dashboard test_opencode test_events test_collector test_reports` passed 152 tests, including stale and denied reads and preservation of prior capability snapshots.

## Evidence stalls on event and sampled feeds

On Intel macOS 14.7.8 two concurrent 21-second passive watches used the production event and nettop collectors with a controlled reader that slept 16.4 seconds on its first pass. No harness was launched. The test used real sockets and no application files. Times below are seconds from each reader's start.

| Feed | First pass ended | Next pass ended | Evidence GAP | RECOVER | Observations at warning → recovery |
|---|---:|---:|---:|---:|---:|
| Native | 16.403 | 17.413 | 15.957 | 17.959 | 176 → 183 |
| Sampled | 16.405 | 17.414 | 15.048 | 17.567 | 765 → 915 |

Each watch reported exactly one gap. Neither treated completion of the stalled pass as recovery. Observation counts include repeat samples and differ by adapter. This exercises warning timing and continued capture, not delivery of individual diagnostic records.

`python3 -B -m unittest -q test_collector test_opencode test_events test_evidence test_portable test_windowsaudit test_linuxevents` passed 150 tests. These include duplicate warning suppression, the 15-second boundary, recovery, legacy completion ages and the portable OpenCode timer. Linux and Windows runtime timing remains unverified.

## Bounded Claude cache reads

On Intel macOS 14.7.8, Core i9-9880H, a 23.027-second minimized watch with per-reader timing on 4f13466 measured 1,502 and 599 ms of thread CPU for two startup pixel batches and 26 and 29 ms for the subsequent passes. The combined desktop and helpers averaged 1.885% of a core after the first ten seconds, including 0.832% in helpers. There were 23 intervals, peak one-minute load 2.78, 62 retained flows, eight checked sources and one skipped log prefix. A separate six-second instrumented helper saw 171–174 callbacks and only 3–4 ownership checks per second. No cadence was changed.

The updated desktop reader checked the same 16,470 installed Claude cache entries as 4f13466, alternating read order per 256 files with Python 3.13. All results agreed, including 22 matching Sift entries. Across 64 full batches, CPU fell from 534.367 to 426.992 ms total and from 8.651/10.160/12.087 to 7.113/8.722/9.728 ms p50/p95/p99 per batch. These are warm filesystem reads with one shared inventory. They exclude the partial final batch, directory enumeration, live UI and network collection. No ten-minute idle qualification follows from this comparison.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 366 tests with one Windows-only skip. New tests exercise prefix bounds, long titles, unsafe characters, hard-link refusal before reads and recovery as history. Browser coverage in this run used fixtures only.

## OpenCode installer records

The installed 1.18.30 CLI logs `upgraded` after a zero installer exit and before invoking a version check. Its automatic update path can check the latest version without emitting this record. The unquoted message was invisible to the earlier quoted-message prefilter. The new signal has an updates purpose with no inferred endpoint. It cannot establish a running version, network delivery or tracing state.

On Intel macOS 14.7.8 an Aqua watch with `--dashboard --opencode-log --backend events --save` searched Evidence for “upgrade”. One history group contained all 14 matching records independently counted in the current 8 MiB tail. The inspector showed the date range, purpose and source uncertainty. Private review reproduced the result. No installer output fields were present. The temporary report was discarded. This short watch recorded 51 network first sightings, none for OpenCode. No vendor process was launched. The skipped log prefix, other installations and live vendor upgrades remain unqualified.

`python3 -B -W error::ResourceWarning -m unittest -q test_opencode test_logsignals test_services test_reports test_dashboard test_pin_review` passed 112 tests. Coverage includes split records, unquoted messages, hidden installer data, embedded mentions, invalid times, lookalike fields and no catalog host attribution.

## Counts-only export preview

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_baselines.py --selective --desktop` opened the Aqua review window at 740 × 540. Three live network-only watches used a disposable Amp-named client and a TCP loopback receiver. With a row selected and a filter active, the preview matched an independent tally of every event in the second watch. The 0600 file matched the preview plus a newline. Cancellation skipped the file picker, a collision preserved the pin, and a failed write kept the selection and hid the path. The verifier drove real controls and workers with scripted dialog answers and file choices. Native dialog rendering and other operating systems remain unverified.

`python3 -B -m unittest -q test_pin_review test_reports` passed 58 tests including replacement of the original report between preview and save. Pin changes still require rechecking the inputs.

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_privacy.py --desktop` denied outbound IP traffic to the observer and its children. Sandbox controls rejected IPv4 and IPv6 TCP connects, UDP connects and UDP sends. The six-second passive dashboard watch recorded 55 first sightings across 13 peer groups. The counts-only preview matched the new 0600 export byte for byte. The private pin, overwrite refusal and malformed replay controls passed. This covers the tested processes and operations only.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 361 tests with one Windows-only skip. Cases covered no output file for preview, title and diagnostic canaries, incomplete journals, duplicate object keys, boolean and floating-point schemas, nonfinite numbers, escaped brackets, wide objects and the depth limit. Python 3.14.4 accepted 2,000 nested arrays before adding the explicit pre-decode check.

## Report failure during capture

A disconnected Ubuntu 24.04 6.8.0-31 x86-64 guest used a dedicated 64 KiB tmpfs, initially empty. A separate probe confirmed ENOSPC. The live Linux event CLI used the desktop session model without Tk and wrote a private report there. The controlled receiver confirmed 155 one-byte UDP sends from a disposable OpenCode-named client. All 155 attempts were counted, including five sent after the warning. The model showed one storage gap, stayed degraded and returned status 1 on stop. The report retained 50 contiguous complete rows, was readable for preview and failed normal completion validation. The filename canary stayed out of the session snapshot.

A separate Activity test filled the same disposable filesystem with synthetic rows after releasing the report file. The writer detached on ENOSPC. In-memory observation accepted the next 37-byte update and the archive reopened with 255 complete slots. This does not establish recovery for torn sectors, other filesystems or Windows.

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_dashboard.py --report-failure` limited only the test process and children to 4 KiB files after preparing the helper. Aqua showed **Report incomplete** in the sidebar and footer, an important inbox item and a Coverage notice without the filename. After the warning, 100/100 real loopback sends and establishments appeared with 100 bytes in the degraded watch. The command under test exited 1. The verifier passed. `python3 -B -W error::ResourceWarning -m unittest -q` ran 358 tests with one Windows-only skip.

## Connection inspector totals

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` exercised a live Aqua event dashboard with two controlled loopback clients and a receiver. The inspector showed 100 attempts and 100 establishments while retaining the latest 24 events. The observer received no explicit TCP closed states, so no closure count was inferred. 100 bytes matched across first readings and growth. Pause, restart, keyboard inspection and unavailable input passed.

A separate stopped dashboard at 900 × 585 displayed controlled fixtures for 27 Windows permits and one block, two Linux UDP attempts with just one known length (zero bytes), and a Linux TCP write of 417 bytes with reads unknown. No initial socket readings appeared for these sources. This checks presentation only. `python3 -B -m unittest -q test_dashboard test_activity test_inbox test_linuxevents test_windowsaudit` passed 66 tests.

## Linux execution and cgroup attribution

On a disconnected Ubuntu 24.04 x86-64 guest, kernel 6.8.0-31, the current R5ST helper read the [Linux exec generation](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c#L1302) of the group leader and [current cgroup ID](https://docs.ebpf.io/linux/helper-function/bpf_get_current_cgroup_id/) at the observed hook. The guest had loopback only. Only its temporary helper held BPF and performance capabilities, and the observer ran as UID 1000. This does not qualify another kernel, a signed package, native Linux desktop UI, container attribution or a vendor installation.

- `python3 -Bu verify_linuxevents.py --identity` received all three one-byte UDP sends on one inherited socket. The first two, from separate threads, shared an execution number. Executing the same file again changed that number and preserved the cgroup number. No gaps.
- A separate guest-only controller moved one temporary client between two cgroup v2 groups. Four sends across A, B, B, A produced one execution number and two group numbers in the expected order in the private CLI report. The verbose display identified all four observations. No raw cgroup, exec ID, inode or PID fields in the target records. The helper excluded the other UID and another network namespace in separate negative controls.
- `python3 -Bu verify_linuxevents.py --attempts 1000 --rate 100` matched all 4,000 controlled loopback attempts across TCP and UDP on IPv4 and IPv6, including 800 under 10 ms. No duplicates, extras or gaps. All 2,000 TCP writes and reads and 2,000 attempted UDP sizes matched. All 2,000 TCP establishments and 2,002 closures matched, including two refusals. Hook-to-reader delay rounded down to milliseconds was 0 at p95 and 1 at maximum. This excludes display.
- The guest passed 62 tests across `test_linuxevents`, `test_opencode`, `test_dashboard` and `test_windowsaudit`. These include the OpenCode rotation reader on real Linux files. Windows tests here cover fixtures only.
- On Intel macOS 14.7.8 the regression suite ran 353 tests with one Windows skip. A stopped Aqua Tk dashboard at 900 × 585 with controlled Linux-shaped records showed one combined peer. Filtering by each of two group numbers and the unknown group yielded 2, 2 and 1 bytes respectively. This was a display check only.

## Distinguishing evidence gaps from network gaps

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_dashboard.py --share-log` limited the reader to one fixture line, then rotated the temporary log. The selected harness showed **Partial log**. Both local warnings remained visible in the compact 900 × 585 dashboard footer and coverage stayed degraded. Both controlled clients still matched their 50 one-byte TCP sends. The alert linked to the one new sync record from the old file. The harness, session and share signals were controlled test inputs.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 351 tests with one Windows-only skip. A same-second activity regression retained 42 bytes across an evidence gap, then excluded that interval on an unscoped capture gap. The inbox, session gap total and per-harness partial history label were checked independently. Older unscoped gaps remain conservative.

## OpenCode log rotation

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_dashboard.py --share-log` exercised a real event watch and Aqua dashboard. Two controlled clients each sent 50 one-byte TCP messages to a local test receiver. The UI displayed 100 flows and 100 bytes. The only new share sync record was in a **temporary fixture** written after renaming the log. The muted application's important alert still appeared, Return opened the correct evidence, the private test value stayed hidden and the counts were one new and one historical. This tests detection across rotation, not a real OpenCode share or its delivery.

Two polls of the installed CLI log found historical catalog failures and both groups of provider selection. No share signatures appeared in the bounded tail. The first poll reported an unread prefix, the second emitted no duplicates and closing released all handles. No vendor app was launched. Records outside the tail, intermediate rotations or subsequent writes to a retired log remain unknown.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 350 tests with one Windows-only skip. Rotation tests include unsafe permissions, aliases, unknown format, denied reopen, cursor separation, cleanup and redaction. The Windows handle path and Linux rotation still need native qualification.

## One-second native refresh

On Intel macOS 14.7.8, Core i9-9880H, the optimized build kept the same refresh and delivery schedule. An offline comparison against 5ae4dfa used a temporary callback harness with a fixed owner and stubbed writer. Median CPU for three batches of 100,000 identical UDP callbacks went from 277.62 to 140.91 ms. Varying the birth time availability, inventory flag, counts, state, attempts, successes, transport, peer or local port produced one row per change. A changed process lifetime alone also produced a discontinuity on the new build. These are synthetic callback costs only.

- `python3 -Bu verify_native.py --per-case 200 --rate 100` matched all 1,200 real loopback sends and source removals with correct final byte counts. Attempt-to-reader p99 was 0.808–1.190 ms across six groups. No extra flows, pipe gaps or host delivery failures. All 200 IPv6 unconnected sends lacked destinations, so the result remains partial. The longest heartbeat interval was 1.033 seconds.
- `verify_udp.py` reconciled 5, 7 and 11 bytes on alternating receivers for both families, including a separate IPv4 injected clock gap. `verify_exec.py` counted all 13 control bytes and withheld the final ten after each executable change, with one ownership gap per change.
- `uv run --offline --python 3.13 python -Bu verify_idle.py --seconds 25 --with-evidence` covered 25.032 seconds, 25 intervals, two children and peak one-minute load 2.70. Combined CPU was 6.950% of one core, 14.625% in the first 10.012 seconds and 1.834% thereafter. Interval CPU p50/p95/p99 was 1.557/37.259/40.281%, combined RSS 110.152/110.387/110.387 MiB. 65 retained flows, no unresolved or omitted flows, eight checked sources and one truncated log history notice (exit 2). This short diagnostic still exceeds the idle CPU target. It cannot establish a whole-app speedup or qualify the ten-minute budget.

## Address changes for a labeled host

On Intel macOS 14.7.8, `python3 -Bu verify_baselines.py --rotation` exercised two actual event watches. A disposable Amp-named client sent one byte to IPv4 loopback, then a second build sent one to IPv6 loopback on the same TCP port. Each receiver checked its byte. The host name, operator and purpose were controlled annotations. Live output in the journal and offline selective review both distinguished the new address, previous host label, different operator and different purpose. The original pin was byte-for-byte unchanged. This exercises annotated comparisons across address families, without establishing a DNS record or an actual operator change.

`python3 -B -m unittest -q test_reports test_pin_review test_versions test_network_ranges test_policy test_services` passed 81 tests. Cases include expired labels at capture, missing and lookalike names, different components and scopes, multiple pinned addresses, port and transport boundaries, version summaries and selective pin retention.

## Offline network hints

On Intel macOS 14.7.8 with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` found seven live peer groups in the [bundled public ranges](README.md#network-hints) in one run. Search and details identified the matched groups. Two controlled processes made 100 real connections to one independent loopback receiver. All 100 flows and 100 bytes were counted and the loopback peer had no range label. By process kept the address, range and process visible at 900 × 585. Pause, restart and unavailable input passed. This tests lookup and display, without establishing the service using any address.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 343 tests with one Windows-only skip. Tests checked both ends and both neighbors of every bundled prefix, IPv4-mapped IPv6, dates, conflicting annotations, unknown addresses, search-independent inspector details and exclusion from policy, replay journals, pins and counts-only exports. No native Windows or Linux GUI qualification is implied.

## Claude storage key detection

The marker reader follows the LevelDB [log framing](https://github.com/google/leveldb/blob/main/doc/log_format.md), [write batch records](https://github.com/google/leveldb/blob/main/db/write_batch.cc), [internal key suffix](https://github.com/google/leveldb/blob/main/db/dbformat.h) and [checksum masking](https://github.com/google/leveldb/blob/main/util/crc32c.h). It accepts only the exact bare diagnostic key or its Claude HTTPS local storage form with a Latin-1 or little-endian UTF-16 key. Other key formats can be missed. It does not reconstruct the active database or distinguish compaction from a new write. The checksums detect accidental damage and provide no authentication.

On Intel macOS 14.7.8, two calls to `Evidence.summit()` on one reader checked four actual tables and one log with no marker or gap. CPU time was 192.29 ms for the first pass and 0.74 ms on unchanged files. This is an installation compatibility check for the files present. Positive signals were tested on controlled records only. `python3 -B -W error::ResourceWarning -m unittest -q` ran 339 tests with one Windows-only skip. Tests include marker text in values and unrelated keys, exact keys, deletes, fragmented writes, partial batches, damaged checksums and suppression of duplicate scans.

## Per-harness checks and share warnings

On Intel macOS 14.7.8 with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_dashboard.py --share-log` used a **temporary log fixture** and two disposable OpenCode-named clients. After the initial local check it appended a sync record, muted informational badges and verified a priority alert at the next read. Return selected the new evidence group with delivery unknown, leaving the historical group separate and the test value hidden. The normal and grouped views kept Find usable at 900 × 585. An independent receiver and the dashboard each counted 100 actual loopback connections and 100 bytes, 67 of them observed as subsequent TCP growth. There was no vendor session or share request.

The regular `verify_dashboard.py` check recorded 100/100 connections and 100 bytes in network-only mode and exercised pause, restart and unavailable input. `python3 -B -W error::ResourceWarning -m unittest -q` ran 336 tests with one Windows-only skip. Unit tests cover check state changes, muted share attempts and failures, quiet history and removal, and redacted quick panel labels.

## Minimized monitoring

Use `uv run --offline --python 3.13 python -Bu verify_idle.py --seconds 600 --with-evidence` on macOS with Aqua Tk. It minimizes a real event dashboard and generates no connections. The interval starts once minimized and attached. It includes remaining startup work and the measurement callbacks. One-second samples combine the dashboard and direct helpers using Darwin process counters, including reaped child CPU. RSS sums can double-count shared pages and miss peaks between samples. The first ten seconds are also broken out for diagnosis. The verifier returns 2 for incomplete coverage or sampling and 1 for missing the resource target on an otherwise complete run. Short or network-only diagnostics cannot qualify the target.

On macOS 14.7.8, Intel Core i9-9880H at 2.30 GHz, an ordinary passive `--seconds 25 --with-evidence` diagnostic with two helpers covered 25.029 seconds, 25 intervals and peak one-minute load 2.85. CPU averaged 9.004% of one core, 19.794% during the first 10.008 seconds and 1.816% thereafter (0.845% in helpers). Interval CPU p50/p95/p99 was 1.534/33.861/59.474%. Combined sampled RSS p50/p95/p99 was 105.801/105.941/105.941 MiB. The session retained 65 flows with zero unresolved or omitted, eight checked sources at stop, one late first sighting and one uncategorized gap. The verifier exited 2. A preceding 30.044-second diagnostic also exceeded 1% with a 112.250 MiB sampled peak and a gap. Ten-minute minimized qualification remains open.


On Intel macOS, `uv run --offline --python 3.13 python -Bu verify_tray.py` confirmed that the minimized dashboard's table snapshot stayed unchanged while the live session recorded 100 receiver-confirmed TCP connections from a disposable OpenCode-named process. Invoking Inbox restored the latest peers. The status item, mute, pause, restart, shutdown and unavailable-tray fallback passed. This verifies the avoided refresh and continued capture. It does not measure combined ten-minute CPU or prove the idle target.

## Inbox navigation

On Intel macOS with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` exercised Return on a destination alert after 100 receiver-confirmed one-byte sends. The dashboard isolated the two observed process groups at that exact test address, port and transport. The test also covered return to Inbox, pause, restart and missing baseline. `python3 -B -W error::ResourceWarning -m unittest -q test_inbox test_dashboard` passed 21 tests, including fixture checks for the exact new-record evidence group, historical lookalikes, evicted evidence, redaction and the coverage target. No browser profile was read in this test.

## Keyboard and reading access

On Intel macOS with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` exercised F6, Command + I, stable details across refresh, Escape and Tab in both a live watch and an unavailable collector. The watch counted 100 flows and 100 bytes split between two disposable OpenCode-named processes. At 900 × 585, a window-only rendering showed the selected row with white text on dark blue and the inspector under the table. A focused run of `python3 -B -W error::ResourceWarning -m unittest -q test_dashboard test_tray test_activity test_pin_review test_toolmap test_inbox` passed 46 tests.

A separate in-process AppKit check found AXUnknown with no exposed child controls on the content view of a Tk test window. Command + R on the real dashboard exposed a native sheet with two AXStaticText values and one AXButton. The test checked loopback address and health text during live observation, then separately the unavailable state and recovery text. The OK action dismissed the sheet. This was a programmatic accessibility check. VoiceOver speech and full navigation, other desktop platforms, magnification and operating-system contrast modes remain unqualified.

## OpenSnitch disabled proposals

On a disconnected Ubuntu 24.04 x86-64 guest, kernel 6.8.0-31, UID 1000, `python3 -Bu verify_opensnitch.py`'s verification function exercised the sampled CLI with 20 held one-byte TCP sends from a disposable OpenCode-named process. The independent loopback receiver and the journal both counted 20. Preview made no file. Export created an owner-only disabled rule with five exact conditions. Overwrite and stale executable metadata checks passed.

In the same guest a separate test binary loaded a copy named `sample.json` in an isolated temporary directory using the unmodified [OpenSnitch v1.8.0 rule package](https://github.com/evilsocket/opensnitch/tree/v1.8.0/daemon/rule) with its own core file helpers, logger and pinned fsnotify. The test used minimal substitutes for connection objects, process cache and UI protocol types. `NewLoader(false).Load` admitted one disabled deny. `FindFirstMatch` returned no active rule. The [loader](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/rule/loader.go) skips compilation when disabled, so the test separately compiled the list and each term in memory. The [matcher](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/rule/operator.go) accepted the receiver tuple and rejected changes to user, port, protocol, family, executable suffix, path case and address. The rule remained inactive. The standalone Python verifier checks the generated artifact, without the separate Go loader test.

`python3 -B -W error::ResourceWarning -m unittest -q test_opensnitch test_reports test_policy test_pin_review` passed 68 tests. The [transport names](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/conman/connection.go) for IPv6 and UDP have fixture coverage only. No running firewall daemon, UI import, kernel enforcement, conflicting rules, containers or other firewall products were tested.

## Declared local tool chains

On Intel macOS 14.7.8, `python3 -Bu verify_toolmap.py` exercised the real event helper with temporary native executables and loopback TCP. It observed 100/100 one-byte sends from a declared child of an OpenCode-named client and 100/100 behind its declared runner. It excluded 10/10 with an Amp-named parent, 10/10 without a harness parent and 10/10 with a changed executable image. Zero gap notices appeared. Review, pinning and the absence of test executable names in output passed.

`uv run --offline --python 3.13 python -Bu verify_toolmap.py --desktop` showed 100 flows and 100 bytes to one receiver in the live Aqua dashboard. Both component filters isolated 50 flows and 50 bytes, displayed the respective chains and refused preview. `python3 -B -W error::ResourceWarning -m unittest -q` ran 322 tests with one native Windows skip. These results establish controlled ancestry, filtering and exclusion on this host. No vendor process or production MCP service was launched. They do not establish protocol use, vendor traffic, code signing, Windows or Linux coverage, or detection after a parent exits.

## Destination notes and temporary snoozes

On Intel macOS with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_baselines.py --selective --desktop` used three controlled one-byte loopback sends from the disposable Amp-named client. The dashboard ran at its minimum review size, rejected a past date, edited and reopened a new pin with identical destination rows, and kept the edited row out of the acceptance selection. A third live CLI watch with this pin showed the note, snooze and version change. The note was absent from its journal. The test also exercised cancellation, collision and unavailable input. The monitor did not launch a vendor app.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 318 tests with one Windows-only skip. Controlled dates exercised rearming within a watch. Tests cover mismatched owners, builds and platforms, priority alerts, Windows decisions, invalid edits and stale inputs. The live snooze check covered the Mac CLI. The live desktop badge, other platforms and a real midnight transition remain unqualified.

## Opt-in private activity files

On Intel macOS 14.7.8, `uv run --offline --python 3.13 python -Bu verify_activity.py` exercised the event collector and Aqua Tk with test-only filtering to the controlled loopback receiver. Disposable OpenCode and Amp clients sent 60 and 40 one-byte TCP messages respectively. Saved growth matched 73 bytes in the live table, with 27 bytes already present at first sighting. The file grouped those 100 flows into three records plus the header (1,024 bytes). The graph was visually checked at 740 × 530. The test supplied dialog choices programmatically. Declining did not create a file. Reopening stayed offline, selective deletion kept all 40 Amp flows, resuming added ten more and clearing everything left only the header. An invalid file was rejected unchanged. Paused review opened without recording controls. No vendor traffic was saved in this test.

On the network-disconnected Ubuntu 24.04 guest (x86_64, kernel 6.8.0-31), `python3 -Bu -m unittest -q test_activity test_activity_archive test_activity_recording` passed 17 tests as uid 1000. A separate headless test passed the actual sampled backend through the desktop session and file worker, using a two-second watch and the guest's controlled OpenCode-named executable. Twenty held TCP sockets delivered one byte each to the loopback receiver. Reopening recovered 20 first observations in one 512-byte file including the header. Clearing OpenCode removed them. The client and check exited successfully. This validates held connections, not short connection coverage, Linux GUI behavior or byte growth.

`python3 -B -W error::ResourceWarning -m unittest -q` ran 305 tests on the Mac with one Windows-only skip. Controlled clocks and reduced capacity exercise wraparound, expiration and deletion. A separate sparse-file check at exactly 262,144,000 logical bytes rotated one entry and passed reopen and clear. Only 8 KiB was allocated. A stalled writer test kept recording in memory, and an injected I/O failure detached saving. Real disk exhaustion, sustained full-file performance, seven elapsed days, Windows and physical GUI input remain unqualified. Windows uses the existing local NTFS handle path and compares the owner and protected DACL via [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo) and [Windows descriptor conversion](https://learn.microsoft.com/en-us/windows/win32/api/sddl/nf-sddl-convertsecuritydescriptortostringsecuritydescriptorw). Only mock descriptor comparisons ran here.

## Activity accounting

On Intel macOS, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` matched the chart to all 100 controlled TCP flows and the 59 bytes of subsequent growth. First readings held 41 bytes. The receiver got all 100. `python3 -B -m unittest -q test_activity test_dashboard` passed 19 tests. These include two interleaved owners sharing an address with distinct service and version labels, and consistent totals across three graph widths when a bar includes both complete and interrupted seconds. Labels, versions and interruptions in these tests are controlled inputs.

## Live process groups

On Intel macOS, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` used two controlled OpenCode-named clients alternating one-byte TCP sends to one loopback receiver. The dashboard showed one destination, two process tokens, 50 flows and 50 bytes per process. TCP growth accounted for 65 bytes and first readings for the remaining 35. The test exercised Return to isolate the destination, owner selection, an empty transition filter, preview from the filtered owner, the 900 × 585 layout, pause, restart and an unavailable reference. `python3 -B -W error::ResourceWarning -m unittest -q` ran 288 tests with one Windows-only skip. Cases include interleaved transfers, partial lineage, reused tokens across coverage intervals and group eviction. No vendor OpenCode process was running at the separate passive check. This run establishes no vendor payload, MCP identity, updater attribution, Windows GUI or Linux GUI behavior.

## Per-harness upload alert

On Intel macOS, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` recorded 100 receiver-confirmed one-byte TCP sends and 100 flows. Of the 100 bytes, 74 appeared as subsequent growth and 26 as first readings. The one-byte test threshold produced exactly one priority Inbox group for OpenCode. This is a controlled process with that executable name. `python3 -B -W error::ResourceWarning -m unittest -q` ran 276 tests with one Windows-only skip. Tests cover independent apps, missing and interrupted readings, UDP, unassociated transfers during review, Linux TCP I/O and informational mute. No native Windows or Linux volume alert run was performed.

## Desktop pin review

On Intel macOS with Aqua Tk, the `verify_baselines.py --selective --desktop` workflow reused the same two controlled watches for CLI and dashboard comparison. The desktop opened through Quick controls during a separate passive network-only watch. It saved a first pin with one selected destination, retained selections across filters, refused an overwrite and produced a revised pin byte-identical to the CLI revision. Cancel and missing-file paths passed. The test supplied file and confirmation dialog choices and exercised the Space binding. The 740 × 540 window was visually checked with only the controlled endpoint in view. One coverage gap was visible in the recorded comparison. The test validates selection against captured data, not completeness. After that check the changed fields were moved above the full before/after records. `python3 -B -W error::ResourceWarning -m unittest -q test_pin_review test_reports test_dashboard test_tray test_versions test_inbox` passed 75 tests, including stale-input rejection. Windows, Linux desktop, physical input and screen reader testing remain open.

## Selected baseline revisions

On Intel macOS, `python3 -Bu verify_baselines.py --selective` used two actual watches and a temporary Amp-named executable sending a byte to a loopback receiver in each. A controlled version change from 1 to 2 produced an explicit replacement candidate. The new mode-0400 reference changed exactly that variant. Comparing the same watch with the new pin removed that change. The original remained byte-identical. The two-watch mode skips the other baseline scenarios.

`python3 -B -W error::ResourceWarning -m unittest -q test_pin_review test_reports test_policy test_versions test_collector test_inbox` passed 89 tests. These cover unselected variants, mismatched scope, stale IDs, truncated input and output, no overwrite, rollback, independent OpenCode evidence and a synthetic Chrome Sift title indicator. Accepting that indicator preserved a redacted priority warning and left the unselected network change pending. No browser data was read for this test. Desktop selection and native Windows and Linux revision workflows remain unqualified.

## Version comparisons across destinations

On Intel macOS, `python3 -Bu verify_baselines.py` passed ten real local receiver scenarios with temporary executables matching the Amp family. The check pinned the original watch, confirmed a repeat, then detected version 1 → 2 on the same destination and on a new port. Both saved reviews contained the transition. Host, operator, purpose, port and image changes were separately detected. Rollback to the original metadata produced no change and the reference remained byte-identical and read-only. All test labels and versions were controlled inputs. `python3 -B -m unittest -q test_versions test_reports test_dashboard test_inbox` passed 57 tests. Real vendor upgrades and Linux and Windows version transitions remain unqualified.

## Policy preview

On Intel macOS, `python3 -Bu verify_display.py --attempts 100 --client opencode --preview` generated real short TCP connections with a controlled executable. A temporary work-profile draft proposed denying that executable’s loopback destination. The first run recorded 77 hypothetical denies and 23 indeterminate outcomes. In a second run with explicit timing diagnostics there were 72 hypothetical denies and 28 indeterminate outcomes. All 28 lacked outbound direction at first sighting and later supplied an ATTEMPT. The second run observed 100 FIRST, ATTEMPT, CONNECTED and END records apiece with no extras or notices at 99.87 attempts/s. FIRST output p95 was 8.014 ms. Both receivers got all 100 test bytes. No firewall was active in HarnessWatch. The two runs exercise timing and observation only, without running the vendor client.

`python3 -B -m unittest -q test_policy test_reports` passed 47 tests including unknown direction, cross-profile ordering, absence of fallthrough for missing evidence, shared hosts, numeric address families, incomplete journal refusal and output privacy. Windows and Linux policy evidence used fixtures. Native enforcement and firewall import remain untested.

### Desktop rule preview

On the same Mac, the live desktop test compared the selected peer against all 100 receiver-confirmed loopback observations. The inspected window showed 53 hypothetical denies and 47 indeterminate observations with initial direction unknown. The test exercised invalid scope, explicit broadening, private draft creation (mode 0600) and overwrite refusal with the filename picker redirected to a temporary path. The visual check exposed an unknown version placeholder. After normalizing missing version and image values, `python3 -B -W error::ResourceWarning -m unittest -q` ran 267 tests with one Windows-only skip and `uv run --offline --python 3.13 python -Bu verify_dashboard.py` passed the 100-flow desktop check again. Native file-picker interaction, Windows ACL behavior and external firewall import remain unverified.

## Quick controls and menu bar

On Intel macOS with Aqua Tk, `uv run --offline --python 3.13 python -Bu verify_tray.py` minimized the real dashboard and invoked the actual AppKit status button through its native action. The quick panel opened, muted informational badges for OpenCode and left the event observer running through 100 receiver-confirmed controlled TCP flows. Inbox navigation, pause, new watch with mute reset, worker shutdown and status item removal passed. A second launch injected a missing launcher and verified the window fallback and stop action. A visual inspection of the quick panel checked the status, timing, profile and keyboard-accessible controls. Physical pointer input and VoiceOver have not been qualified. `python3 -B -m unittest -q test_tray test_dashboard test_inbox` passed 18 headless checks.

### Linux and Windows launchers

In a disconnected Ubuntu 24.04 x86_64 guest on kernel 6.8.0-31, `python3 -Bu verify_linux_tray.py` passed as a regular user. It started a private dbus-daemon, hosted a controlled [StatusNotifierWatcher](https://github.com/KDE/plasma-workspace/blob/master/statusnotifierwatcher/statusnotifierwatcher.cpp), registered the production Linux icon and queried title, ID, activation mode and ARGB pixels over the bus. It verified three activation methods, a Live to Degraded change, loss of the watcher, removal of the bus connection and a missing host. There was no graphical Linux panel or real KDE session. Run the verifier where PyGObject, Gio and dbus-daemon already exist.

Windows uses [Shell_NotifyIconW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shell_notifyiconw) and the [version 4 callback format](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/ns-shellapi-notifyicondataw). Only structure layout, activation decoding, simulated shell restart and registration failure were checked on the Mac. The opt-in `py -3 verify_windows_tray.py` check requires a real Explorer session. It posts a test activation only to its own window. Native registration, physical click and keyboard interaction, Explorer restart and cleanup remain unqualified.

The integrated `python3 -B -W error::ResourceWarning -m unittest -q` run passed 284 tests with one Windows-only skip. This includes Linux local socket ownership and refusal of symlinks, implicit startup and remote addresses.

## Foreground desktop dashboard

On Intel macOS with Python 3.13 and Tk 8.6, `uv run --offline --python 3.13 python -Bu verify_dashboard.py` exercised the real event backend with an isolated test client named opencode. The receiver read 100 one-byte sends. The displayed group contained 100 flows and 100 bytes across first readings and growth. The test checked the visible table and inspector, protocol filtering, tab changes, pause, a clean restart and a missing reference producing Unavailable. The expected FileNotFoundError in this test concerns that missing reference. The test compiles a temporary loopback-only client with clang and saves no report. It exercises process attribution, without running the vendor CLI.

A three-second passive desktop watch separately rendered 12 peer groups, seven local signal groups and eight diagnostic checks. These counts describe one watch. They do not establish which connections carried telemetry. The default non-Tk Python returned a clear error before collector startup. `python3 -B -W error::ResourceWarning -m unittest -q` ran 241 tests with one Windows-only skip. Linux and Windows GUI behavior, accessibility, long-session overhead and native tray integration remain unqualified.

The extended `verify_dashboard.py` run used a disposable reference excluding the test endpoint. All 100 connections appeared as one group with 100 records in the actual Inbox tab. Per-app informational mute, Mark all read and new-session reset passed. `python3 -B -m unittest -q test_inbox test_dashboard test_services` passed 19 checks. Priority and rate-limit cases used controlled inputs. Windows block events were not exercised on Windows.

The Activity window was exercised on the same real macOS loopback path. The test checked the rendered graph, all 100 first observations, growth matching the main table without initial bytes, drill-down, invalid range handling and per-harness clearing. Closing Activity released its history while the watch remained usable. A visual review caught an unsupported block counter displayed as zero. The corrected view displays a dash when no OS decisions were observed. The final `python3 -B -W error::ResourceWarning -m unittest -q` run passed 253 checks with one Windows-only skip. The corrected `uv run --offline --python 3.13 python -Bu verify_dashboard.py` passed. Long retention and seven-day rotation were tested with controlled clocks only.

### Offline service labels

A three-second macOS desktop watch with `--opencode-log` and a temporary catalog matched one retained model catalog failure group. Searching for inference matched two provider selection groups. Searching for share sync returned no groups. The detector reads a bounded part of the log. There was no OpenCode launch or test prompt. This validates display and filtering on genuine local records. It does not prove a live OpenCode request, header, session upload or recipient. `python3 -B -m unittest -q test_services test_dashboard test_logsignals test_reports test_collector` passed 84 tests including lookalike hostnames, conflicts, expired labels, invalid imports and preview isolation.

## Compact terminal

A two-second passive network-only macOS event watch after grouping showed all 12 PEER lines, nine additional FIRST lines and all four app totals. The private report retained 57 FIRST records. No gaps or unverified owners occurred during this comparison. Focused tests separately exercise the grouping deadline, a changed executable image, baseline alerts, different transports, gap recovery and verbose output. The privacy verifier explicitly selects verbose output when reconciling every FIRST against export counts.

## OpenCode CLI

On Intel macOS, `python3 -Bu verify_display.py --attempts 100 --client opencode` observed 100/100 controlled TCP loopback connections with all 100 attempts, connected states and removals, no extras and no notices. Display p95 was 1.137 ms at 99.9 connections/s. This exercises the kernel path and the production collector with a controlled executable. It cannot establish vendor traffic or signing identity.

Two passes over an installed OpenCode log yielded a single historical aggregate of seven model catalog GET failures and no duplicate signal. The bounded scan reported a skipped prefix. Tests cover embedded mentions, wrong method, lookalike hostname, query text, cross-app signal rejection and compatibility with diagnostic snapshots predating this detector. The log format is specific to those retained records. Positive native vendor traffic, current-version diagnostic coverage and non-macOS installations remain unqualified.

Static inspection of the installed OpenCode 1.18.30 CLI identified the ShareNext create, sync and remove log messages, the generated session ID format and the structured logger. The full synchronization path can include session metadata, messages, parts, code diffs and model data. This describes a capability. The retained log contained no matching sharing records. The updated reader found the same seven catalog failures on its initial limited scan and no repeats on its second scan. Share detection remains fixture-tested only. A separate full-file check of the retained log found the same seven catalog failures and no matching share records. The bounded production reader reproduced the matching UTC date range on first discovery and no duplicate notice on a second pass. The dated-reader suite ran 67 checks including invalid calendar dates, unrelated later records and older reports without dates. `python3 -B -m unittest -q test_logsignals test_reports test_collector` passed 66 tests including partial records, lookalikes, invalid HTTP statuses, first versus later sightings, canary exclusion, review and pinning.

The installed 1.18.30 CLI prepares headers in the model request builder and passes them to the native and AI SDK paths. When the provider ID starts with `opencode`, the builder includes `x-opencode-session`, `x-opencode-request`, `x-opencode-client` and, when available, `x-opencode-project`. The project resolver can derive an ID from the normalized Git remote host and path, use a stored ID or fall back to a root commit. Other provider IDs select `x-session-affinity` and `X-Session-Id`. Both paths can include `x-parent-session-id`. Overrides, transport behavior and provider configuration can change what leaves the machine. The ID prefix does not authenticate a destination.

The build also supports log and trace export to a configured OTLP endpoint. The AI SDK path uses the experimental OpenTelemetry option. Its span metadata can include user and session identifiers, and the bundled SDK has input and output attributes for prompt messages, tools and response text. No configuration, credentials, trace content or request bodies were examined. These are code capabilities only.

A separate full-file check matched both provider branches of the structured runtime-selection log. The normal bounded reader reported its skipped prefix, grouped the retained matches with diagnostic times and produced no duplicates on reread. Counts, dates and specific provider and model values from the installation are omitted here. `python3 -B -m unittest -q test_logsignals test_reports test_collector` passed 69 checks including split lines, malformed records, value minimization, pinning and private review. No live vendor request or header transmission was established.

The default macOS log group now reuses the scoped OpenCode reader. Two consecutive checks on the installed log found both historical provider selection categories, seven catalog GET failures and a skipped prefix. There were no share records in the scanned range and no duplicate observations on reread. A temporary log test changes permissions after opening, checks format drift and rotates the file. Recovery and rotation both classify retained data as history. The monitor reports the rotation gap because late writes to an old file can be lost.

### Scoped OpenCode diagnostic checks

The optional `--opencode-log` reader uses the [documented default path and log format](https://opencode.ai/docs/troubleshooting). It reopens the fixed path every sweep, rejects multiple hard links and checks the owner before reading. Only the last 8 MiB of new data can enter the parser. The Windows path uses [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo) and [handle-based file information](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information) under the existing NTFS and reparse restrictions. It allows the writer to append or rotate the log. Windows tests here cover offline handle metadata, CRLF parsing without pread and no duplicate reader across an audit subscription restart. Native file access, sharing semantics, ACLs and vendor installs on Windows are untested.

On Intel macOS, `python3 -B harnesswatch.py --scan --opencode-log` found the same three retained signal groups in the installed log and reported the skipped prefix. A three-second passive event watch with the same selection displayed ten FIRST rows, three historical groups, one warning and a completed check. It did not establish live OpenCode traffic.

In the offline Ubuntu 24.04 guest, the sampler matched one held client and the event helper matched all 100 short connections to an independent loopback receiver. Both watches read a separate controlled OpenCode-format log. The event watch emitted one historical group and one later LOG group after an append. Saved reports and pins passed review without the test value. Vendor log compatibility is unqualified. The guest suite ran 74 tests including rotation and unsafe file cases. After additional refusal and restart cases, `python3 -B -W error::ResourceWarning -m unittest -q` ran 231 tests on the Mac. Each suite skipped only the Windows NTFS check.

## M2 development matrix

| Port | Verified here | Native qualification pending |
|---|---|---|
| Windows | Offline IPv4 and IPv6 IP Helper byte layouts, truncated rows, owner refusal and path validation on macOS. | Windows 11 x64 and ARM64, API calls, ACLs, reparse refusal, Ctrl+C, each real app, native trace comparison and sampling miss rates. |
| Linux | Non-root CLI in an isolated Ubuntu 24.04 x86-64 guest. Dual-stack socket tables, connected and unconnected UDP, TCP_INFO, optional native TCP and UDP attempts, loopback receiver comparison, controlled executable names, review and file modes. | Actual vendor apps and helpers, full Ubuntu installations, Fedora, ARM64, resource targets and adverse environments. |

### M2 variant evidence at 293d305

The CLI ports are available for development. No Linux or Windows vendor variant has passed the release gate. Each row still needs versioned, independent observations across cold start, idle, an approved task, helpers and shutdown on the target OS. The Linux guest results below use controlled executable names. Windows results use offline recognition and API fixtures.

| Variant | Ubuntu 24.04 x86-64 guest | Windows 11 x64 and ARM64 |
|---|---|---|
| Claude Code CLI | `claude` and numeric version path observed. Version changes detected. | `claude.exe` recognized offline. |
| Claude Desktop | No separate desktop identification. | Name alone cannot distinguish desktop and CLI. |
| Codex CLI | `codex` observed. | `codex.exe` recognized offline. |
| Codex desktop and shared ChatGPT | No separate desktop identification. `chatgpt` excluded. | `ChatGPT.exe` tagged as a shared host. No per-client attribution. |
| Amp CLI | `amp` observed. Wrapper coverage open. | `amp.exe` recognized offline. |
| Antigravity CLI and IDE | `agy` and `antigravity` observed. Generic language servers excluded. | Both exact executable names recognized offline. Helper ownership open. |
| OpenCode CLI | `opencode` observed under load. Log reader verified with a fixture. | `opencode.exe` recognized offline. Log handle and parser fixtures only. |

A candidate match cannot establish authenticity or identify a script behind a generic interpreter. QA-01 with genuine installations, broader platform coverage, OS permission changes, resource targets and actual Windows execution remain open. Keep the CLI results separate from any desktop development checks.

The Linux adapter uses the [network namespace view](https://man7.org/linux/man-pages/man5/proc_pid_net.5.html) and the [procfs socket table format](https://docs.kernel.org/networking/proc_net_tcp.html). Queue lengths are excluded from transfer counts. The kernel documents these TCP tables as deprecated. For TCP only, a [socket diagnostics query](https://man7.org/linux/man-pages/man7/sock_diag.7.html) for one endpoint pair requests [TCP_INFO](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/tcp.h). The collector checks kernel sender, sequence, endpoints, UID and inode, then rechecks the descriptor and process. Socket cookies distinguish replacements in memory. Only counts reach the report. The collector stops issuing queries after 100 ms per pass, with a 25 ms socket timeout. Run `python3 -B -m unittest -q test_portable test_linuxdiag` for offline checks including mismatches, partial frames, permission errors and reuse. Initial and later readings were verified on held loopback sockets in the guest below. Retransmissions and other kernels remain unqualified.

Windows uses [TCP tables with owner information](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) and [process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes). The [UDP owner row](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udprow_owner_pid) has no remote peer. Reports request [OBJ_DONT_REPARSE](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes) for the entire path below the drive root. Run `py -3 -B -m unittest -q test_windows test_portable` on Windows. The NTFS test is skipped elsewhere.

The Windows sampler first requests the [IPv4](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_module) or [IPv6](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcp6row_owner_module) module table. Bind times stay in memory. Without that table the PID-only fallback still reports peers but has no byte readings or bind times. A bind time can distinguish replacements, though identical timestamps or a missing time can hide reuse.

For established, matched TCP rows, the sampler uses only the [IPv4](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcpconnectionestats) and [IPv6](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcp6connectionestats) statistics getters. It stops starting queries after 64 calls or 100 ms per family. It discards readings unless collection is enabled and a second table and owner check confirm the same connection. [DataBytesIn and DataBytesOut](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rod_v0) include retransmitted data and exclude TCP headers. Initial counts can predate the watch. Sampling cannot attribute individual requests or prove delivery.

On macOS, offline tests exercised disabled and denied reads, port reuse, owner changes, report redaction and malformed tables. Clang layout assertions on local structure declarations passed for Windows x64 and ARM64 targets. Native headers, EStats calls, real bind times and vendor traffic remain unverified. In the Ubuntu guest the shared verifier received 64 controlled sends. All 32 held sockets matched and all 32 deliberately short sockets escaped sampling. Initial and later TCP counts matched for 16/16 held sockets.

### Ubuntu guest results

Tested the Linux sampler in an isolated RAM-only guest on the Intel Mac. The guest booted the Ubuntu 24.04 release kernel 6.8.0-31-generic, Python 3.12.3 and the Ubuntu inet_diag and tcp_diag modules. Two virtual CPUs, 768 MiB RAM, UID 1000 for the monitor and clients, loopback only, no shared folders or external network. This was a minimal Ubuntu userland. No vendor account, app or private data was used. The targeted suite ran 41 tests, with the native NTFS case skipped.

The guest ran the repository CLI against five separate copies of the Python interpreter named `opencode`, `amp`, `codex`, `claude` and `agy`, plus an unrelated `ClaudeNotes` control. A receiver confirmed a one-byte initial send on each socket, then replied with three bytes and verified four further bytes from each client. The three-second `--include-local --verbose --save` watch produced five FIRST records, five TRANSFER records, five correct totals and no GAP. It excluded the control. The report and aggregate export were mode 0600, the reviewed pin 0400, and the export excluded the loopback address.

`python3 -B verify_portable.py` matched 32/32 held sockets and missed 32/32 opened and closed strictly between snapshots. All 16 TCP sockets had the expected initial and later readings. Both unconnected UDP clients looked the same before and after their confirmed sends. Their destinations were withheld.

**Miss investigation.** The pre-change load check at e343bf8 saw 1,541 of 4,000 controlled sends, including 799 of the 800 sockets lasting at least a second. Two rows were unresolved. A diagnostic repeat tracked the verifier's own descriptor inodes, table rows and sweep boundaries in memory. For the missed long UDP6 socket the descriptor was present and the inode was absent from the table read. Linux [UDP sequence iteration](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/udp.c#L2846-L2876) resumes by position. Changes during a read can skip rows. The exact kernel scheduling of the miss is unknown.

The reader now confirms descriptors promptly and rechecks each process after collecting its rows per table. Delaying all descriptor checks until the end produced 18 unresolved rows. Moving descriptor checks earlier cleared those notices on the next trial but the new verifier caught one UDP4 miss across a full sweep. A single extra pass over large UDP tables now considers only originally held inodes absent on the first pass. A fixture verifies recovery and deduplication. The final live run needed no such recovery, so the result below does not prove the retry eliminated the race.

**Final load check.** `python3 -Bu verify_sampling.py --attempts 1000 --rate 100` used 15 snapshots at a target of 100 sockets/s per transport. Each lifetime bucket had 200 sends per transport. Complete sweeps must begin after receiver confirmation and finish before client close. A miss in that subset fails the verifier even when the collector prints no warnings.

| Transport | Under 10 ms | 10–99 ms | 100–499 ms | 500–999 ms | 1 s or more | Total seen | Held through a complete sweep |
|---|---:|---:|---:|---:|---:|---:|---:|
| TCP4 | 0 | 0 | 50 | 150 | 200 | 400 | 379/379 |
| UDP4 | 0 | 9 | 40 | 141 | 200 | 390 | 371/371 |
| TCP6 | 0 | 10 | 48 | 142 | 200 | 400 | 361/361 |
| UDP6 | 0 | 1 | 50 | 147 | 200 | 398 | 370/370 |

The sampler saw 1,588/4,000 and missed 2,412. No duplicates, extras or receiver errors. Two closed or reused descriptors were withheld. The verifier returned **2, inconclusive**, because of those attribution gaps. Linux measured 1,899 of 1,995 TCP row observations across the test process, including receiver-side sockets. The remaining 96 readings were unknown. These counts cannot certify real-time coverage or the absence of telemetry.

### Linux event source

A separate run in the Ubuntu guest above used Clang 18, libbpf 1.3 and a fixed embedded [fentry](https://docs.kernel.org/bpf/libbpf/program_types.html) observer. It attaches to Linux 6.8 [tcp_connect](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_output.c), [udp_send_skb](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/udp.c) and [udp_v6_send_skb](https://github.com/torvalds/linux/blob/v6.8/net/ipv6/udp.c). No policy hooks or pinned attachments. The disposable helper started with [CAP_BPF and CAP_PERFMON](https://man7.org/linux/man-pages/man7/capabilities.7.html). Effective, permitted and ambient capabilities were zero at readiness. A writable installation hierarchy failed validation. Under no-new-privileges the CLI reported GAP and failed without fallback. Of three matching clients, only the same UID in the same network namespace appeared. A second user and a second network namespace were excluded.

`python3 -Bu verify_linuxevents.py --attempts 1000 --rate 100` repeated the sampler workload with the production event reader and a private temporary copy of Python named `opencode`. This verifier opens loopback sockets and prints aggregates. Use an isolated test account.

| Target | Receiver-confirmed matches | Under 10 ms |
|---|---:|---:|
| TCP4 | 1,000/1,000 | 200/200 |
| UDP4 | 1,000/1,000 | 200/200 |
| TCP6 | 1,000/1,000 | 200/200 |
| UDP6 | 1,000/1,000 | 200/200 |

No extras, duplicates, misses or GAP at 100 attempts/s per transport. Kernel hook to Python reader delay rounded down to whole milliseconds was 0 at p95 and 1 at maximum. This excludes display and report I/O. With the reader deliberately stalled for 24,000 UDP calls, the [ring buffer](https://docs.kernel.org/bpf/ringbuf.html) delivered 17,438 events and reported 6,562 drops. This checks accounting only. Losses before identifying a candidate need not reach those counters.

Both Antigravity aliases and the four other names yielded 60 private TARGET rows for six short-lived clients, 34 grouped terminal rows and zero public-only targets. ClaudeNotes was excluded. Each made one refused TCP connect and four alternating unconnected UDP sends with verified receives per address family. Ctrl+C, review, pin, aggregate export and redaction passed. The guest ran 47 focused tests with one Windows skip. On macOS `python3 -B -W error::ResourceWarning -m unittest -q` ran 199 tests with one Windows skip. Real Linux harnesses, pre-hook failures, namespace movement, PID reuse, other kernels, privilege hardening and distribution remain unqualified.

#### Linux event bytes

The updated verifier compares one byte on each sender and each TCP receiver by transport and client port. On the same isolated Ubuntu 6.8 setup, the 1,000-attempt run per transport matched 4,000/4,000 attempts including all 800 under 10 ms, 2,000 TCP writes, 2,000 attempted UDP lengths and 2,000 reads. No duplicates, extras or gaps. Target latency was below 1 ms at p95 and below 2 ms at maximum.

The helper checks kernel type metadata before attaching optional return hooks to [tcp_sendmsg and tcp_recvmsg](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp.c). Only positive returns contribute. Peeks, truncation and error queue reads are excluded. Special paths including splice, kernel TLS and asynchronous delegation need separate qualification. UDP length uses [transport offset](https://github.com/torvalds/linux/blob/v6.8/include/linux/skbuff.h#L2808) and header size at the existing send hook. The observer never dereferences a payload pointer. The UDP count can include a later failure.

A second CLI check used IPv4 and IPv6 sockets connected before the watch and passed to short-lived controlled clients. Two writes, a peek and a read per TCP client yielded 16 bytes written, 12 bytes read and no fabricated connect attempts. Unconnected UDP sends of 0, 3 and 40,000 bytes per family matched the receivers and totaled 80,006 attempted bytes. Private review, pinning, count-only export, UID, namespace and public scope checks passed. The macOS suite ran 202 tests with one Windows skip. Reduced hook coverage and malformed helper frames were tested offline.

#### Linux TCP establishment and closure

The R4 and R4T helpers use [socket-local storage](https://docs.kernel.org/bpf/map_sk_storage.html) at `tcp_connect` and watch [tcp_set_state](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp.c) for TCP_ESTABLISHED and TCP_CLOSE. State callbacks can run in unrelated tasks. Only a key on a previously matched outbound socket can associate them with an attempt. The map is temporary and contains no addresses or payloads. The CLI holds up to 16,384 pending attempts and reports a gap when it resets at capacity or after detected loss. An ambiguous key stops the watch. Private review checks the peer, session, flow, interval and transition order. Reads and writes remain separate observations of the process doing the I/O.

On the same isolated Ubuntu 24.04 x86-64 guest, `python3 -Bu verify_linuxevents.py --attempts 1000 --rate 100` with R4T matched 4,000/4,000 receiver-confirmed attempts including all 800 under 10 ms. TCP writes, TCP reads and UDP lengths each matched 2,000/2,000. The observer saw 2,000 establishments and 2,002 closures, including IPv4 and IPv6 refusals with no spurious establishments. No extras, duplicates or reported gaps. Target delay from hook to Python reader was below 1 ms at p95 and below 2 ms at maximum. These were real loopback sockets and a controlled interpreter named `opencode`.

A separate live CLI watch of a successful connection and a refusal verified the saved transitions, per-peer totals, review and pin. In a disposable build with an intentionally absent state hook, startup fell back to R3T and recorded an attempt without lifecycle events. UID and network namespace exclusion passed. The guest ran 66 focused tests and macOS ran 221 tests, each skipping only the native NTFS test. Other kernels, vendor apps, unusual TCP paths and physical suspend remain unqualified. Connections can outlast a watch or lose transitions during a gap.

#### Claude Code numeric executable names

`python3 -B verify_versions.py` opens only real loopback sockets with temporary controlled clients. Both macOS and the isolated Linux guest confirmed all nine clients at the receiver. The production event collectors reported both expected versions, excluded all seven lookalikes and returned no duplicates or gaps. One client starts through a symlink. A prior hard-link test on macOS yielded zero matches. Probing those controlled processes showed that the OS could return a single executable path for every link to the same inode. Independent copies isolate the filename test. Hard-link ambiguity and vendor identity remain open.

The new Linux event format repeated the full 4,000-attempt and 2,000-read check above with the same matches and latency buckets. The guest excluded both a second UID and another network namespace. A private report test pinned a version and caught a changed version at an unchanged peer. The final macOS regression suite ran 204 tests with one Windows skip.

### Windows decision source

`--backend events` checks [system audit policy](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy) for the [firewall connection subcategory](https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants) and [subscribes](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe) to future Security records only. The source distinguishes [5156 permits](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5156) and [5157 blocks](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5157). It expects outbound direction code `%%14593`, validates the event process against its current token, creation time and [native executable path](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew), and reports withheld candidates as gaps. The subscription checks policy every five seconds, warns on delays over 500 ms and drains for up to 750 ms after stop while excluding later activity. System policy cannot establish per-user delivery. A reader heartbeat only confirms responsiveness. No changes to policy, services or firewall settings.

Use `py -3 -B -m unittest -q test_windowsaudit test_windows test_portable` for regression checks. On Windows with existing access, first probe `py -3 harnesswatch.py --backend events --capabilities`. Run `py -3 -B verify_sampling.py --windows-events --attempts 1000 --rate 100` for a controlled comparison with the same TCP and UDP loopback receiver across both address families. It selects the test interpreter only inside the verifier. Each expected send must have a matching permit for that PID, destination and source port. Extra or duplicate permits and misses fail. Inconclusive runs include receiver errors, source gaps and missing prerequisites. Windows has no sampled UDP peer comparison. Loopback audit availability, native ABI, event format, PID races, clock changes, delayed delivery, blocked traffic, performance and all vendor scenarios still require actual Windows qualification.

Here the Windows checks used offline API and XML fixtures, including denied access, path mismatch, reused PID, policy changes, shutdown cutoff, unknown counter refusal, review and pinning. The Windows-only comparison refused macOS. The full suite ran 189 tests with one native NTFS skip. On Intel macOS the shared queue displayed 200/200 controlled OpenCode-named TCP connections at 99.89/s with p50/p95/p99 latency 0.871/4.909/5.345 ms. A separate short comparison (`python3 -Bu verify_sampling.py --attempts 25 --rate 25`) matched all 100 real sends in the macOS event feed and 41 in six snapshots. All 20 sockets shorter than 10 ms escaped sampling. Neither run launched a vendor application.

### M2 interruption and recovery

The Linux and Windows ports check the reader's wall offset and, when available, compare clocks that include and exclude sleep. See the [Linux clock definitions](https://man7.org/linux/man-pages/man3/clock_gettime.3.html), [Windows interrupt time](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryinterrupttimeprecise) and [Windows unbiased interrupt time](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise). A sleep offset change above 250 ms or wall change above two seconds plus sampling uncertainty starts a new interval. Clock reads spanning 250 ms or more are uncertain. Smaller shifts can go undetected. Time discontinuities never change host settings.

In the offline Ubuntu guest, stopping the observer process and resuming it initially ended capture after the first send. The native reader now retries interrupted waits. `python3 -B verify_linuxevents.py --recovery` pauses only its own observer child for 3.15 seconds. The receiver and collector both matched all three UDP sends, including the queued send. Warning arrived at 3,018 ms and recovery used interval two and a fresh process number. A separate `--attempts 150 --rate 150` run matched all 600 attempts and outbound byte readings plus all 300 TCP reads without duplicates, extras or gaps. The sampler still matched all 32 held sockets and missed 32 intentionally placed between snapshots.

The guest ran 57 targeted tests and the macOS host ran 210 tests using `python3 -B -W error::ResourceWarning -m unittest -q`. Each skipped one Windows test. Clock shifts, mid-sweep rejection, Windows resubscription, policy revocation, stale batch exclusion and invalid report input use controlled fixtures. No real sleep cycle, host clock change, Windows execution or vendor app qualification is claimed.

### Platform-aware references

The Ubuntu guest ran the current CLI with the helper from 6882145 and separately with the older helper from 046898b. A private pin from the current collector retained verified TCP and UDP byte sources. The same controlled TCP and UDP destinations using the older helper triggered a single warning at readiness for each missing byte source. Review reproduced the comparison. A quiet session with the original helper deferred unobserved protocol differences until shutdown. Platform change, Windows permit and block coverage, hostile input and old references were also tested offline.

The macOS suite ran 212 tests with the native Windows case skipped. A two-second passive network-only watch recorded 55 FIRST, 11 TRANSFER and zero GAP rows. The private pin identified macOS. The shareable file contained only a schema number and counts.

### Experimental sampler health

On the Intel Mac, the portable polling worker waited on a deliberately blocked pipe in place of the second OS read. Using production deadlines it warned after 3.110 seconds, reported sample age 3,109 ms, resumed in interval two at 3.112 seconds, and stopped after 4.001 seconds without a remaining sampler thread. No application traffic or native Windows/Linux access was involved in this stall test. An independent test blocked terminal delivery while the worker produced five further snapshots. Three remained queued and the journal fields correctly reported the other two as dropped. Additional short tests cover startup failure, timeout, redaction and clearing flow identity on recovery.

### Bindings without a destination

The optional local scope on Windows uses [GetExtendedUdpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable) with the IPv4 and [IPv6 owner layouts](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udp6row_owner_pid). Linux rechecks the descriptor and process for UDP entries with no remote address or port. Offline tests cover denied access, PID and namespace mismatches, truncated tables, zero ports, scope, grouping and redaction. On macOS the receiver-only test confirmed both additional unconnected datagrams and all 64 earlier initial sends. The Ubuntu guest subsequently verified UDP bindings. Windows remains untested.

### Local peer scope

A two-sample macOS CLI watch with `--backend sampled --network-only --include-local` recorded one FIRST for a controlled client named amp. A separate IPv4 loopback receiver confirmed the byte and the exact source port. Offline checks exercise public-only redaction, IPv4 and IPv6, mapped addresses, invalid peers, per-session opt-in and both platform table formats. Native Windows local peer behavior still needs testing.

### Focused M2 checks

On the intended host run `python3 -B verify_portable.py` on Linux or `py -3 -B verify_portable.py` on Windows. This separate opt-in utility opens real loopback sockets. In the verifier process only, it selects its own interpreter and enables the regular local-peer option. The verifier compares only its own PID and receiver addresses. It uses the live OS table and ownership code. The independent receiver verifies one byte and the sender port on every connection. By default eight clients stay open across two snapshots and another eight complete strictly between them per protocol. The latter measures a deliberate sampling blind spot. It cannot estimate a natural miss rate. Unexpected rows, missing held clients, port reuse and unavailable families fail the check. On each held TCP connection the client sends two further bytes and receives three. Linux checks the same socket cookie across both snapshots. Windows separately counts stable TCP bind times when available. Both ports expect received/sent readings of 0/1 and 3/3. A mismatch fails and missing measurements return 2 for incomplete evidence. On Windows this is expected with EStats disabled. Check the peer and bind totals separately. For both ports the verifier additionally checks UDP binding counts before binding a client, while idle, after a confirmed unconnected send and after close. The same bound client must remain visible across the send without inventing a destination. Collect vendor and independent trace evidence separately.

On the Intel Mac, `python3 -B verify_portable.py --receiver-only` received all 64 sends across TCP and UDP on IPv4 and IPv6. The native check refused this host. No Linux or Windows adapter ran against native tables. A separate three-second passive macOS sampled watch of the four installed app families produced 50 FIRST, eight TRANSFER and zero GAP records with usable byte readings. The combined regression suite ran 155 tests, 154 passed and the native Windows file test was skipped.

After adding TCP_INFO support, the same receiver-only command confirmed 64/64 initial sends and completed the bidirectional checks on macOS. The native verifier still refused this host. A two-second passive macOS sampled watch with network-only collection recorded 63 FIRST, four TRANSFER and zero GAP events across Amp, Codex, Claude and Antigravity. Private review exited successfully. The integrated test suite ran 173 tests, 172 passed and one native Windows test was skipped.

## macOS event validation

These are local engineering results for the M1 CLI on macOS 14.7.8 (23H730), Intel Core i9-9880H, Python 3.14.4. The machine was shared with running development applications and concurrent workloads. Other macOS releases, Apple silicon, other operating systems and the full app-version matrix remain unqualified.

## Choosing a check

Use the smallest check for the change. For example, run `python3 -B -m unittest -q test_reports` for review or `python3 -B -m unittest -q test_events` for event handling. Reuse passing live evidence for unchanged paths. A focused traffic check can use `python3 -Bu verify_display.py --attempts 1000`. Add `--with-evidence` only when testing interaction with local readers. Keep ten-minute runs for sustained qualification or a specific load-dependent failure. Record the tested revision, host load and any overlapping workloads. Do not use a shorter test to claim sustained performance.

## Qualification summary

The 540 missing IPv4 TCP sends did not recur in the buffered mixed retest. Both the dedicated observer and the production CLI matched all tested sockets and removals in separate 60,000-socket runs. The CLI met the timing target at 100 new connections/s on a moderately loaded machine. Under severe scheduling pressure the mixed verifier still ran late, and the receiver could not sustain 100/s. See the individual results below before interpreting these numbers.

Remaining limits include missing UDP peer and TCP state metadata, attribution of processes that exit before a same-user check, idle CPU, the cold-start and active-task matrix, and other operating systems and hardware. This is partial qualification. The monitor cannot certify the absence of transfers.

### Qualification by scenario

| Check | Evidence on this Mac | Scope still open |
|---|---|---|
| Vendor integration | Three passive process-level comparisons and separate CLI report runs | Cold start, approved tasks, helper use and shutdown by variant |
| Short sockets | Receiver reconciliation, overlapping closes, refusals, exec changes, queue pressure | TCP state omissions, unconnected UDP destinations, processes exiting before the first user check |
| Attribution and replay | Strict name fixtures, inferred owner checks, real inherited TCP socket | Other shared hosts and real intermediary configurations |
| Diagnostics | Rotation, schema drift, WAL, reader stall, genuine Claude and Codex signals | Positive signal per detector and app version |
| Baselines | Nine controlled CLI sessions, immutable rollback, independent field and coverage tests | Changes during genuine vendor upgrades |
| Privacy | Redaction, private output, restricted SQLite worker, passive observer socket snapshots | Independent DNS and short outbound activity checks across installation and all modes |
| Recovery | Delayed output, terminated helper, macOS write limit, Linux tmpfs exhaustion, watch recovery | System sleep, OS permission revocation and native macOS and Windows filesystem exhaustion |
| Compatibility | Offline replay, legacy baselines, CLI stop and report tests, Mac Activity and saved review | Long retention under load and cross-platform graphical checks |

## Running applications

The prepared CLI ran for 32 seconds with local evidence enabled. On the earlier M1 helper it reported 70 flows across Claude, Codex, Amp and Antigravity including startup inventory. Five independent lsof samples saw 11 distinct established public TCP peers by app, address and port. The event feed contained all 11. This session had no coverage notices. In an earlier run, a cache scan exceeded 15 seconds and recovered. The integration check also reviewed a private report, pinned a read-only baseline, exported counts, then compared a new session with a different workload.

The comparison used independent TCP socket data and the sampled adapter's process classifier. It cannot measure connections absent between lsof snapshots or certify that an app identified by a path is authentic. No prompts were submitted or intercepted.

### Current-user verification

Both feeds now require matching real and effective user IDs. A five-header sampled run observed 248 socket rows across the four families. A separate 32-second event watch with evidence and private reporting showed 76 flows including inventory, all 12 independently sampled public TCP peers, and no notices. Three further passive 18-second trials each used five lsof snapshots. Counts are per trial and include startup inventory.

| Trial | TCP peers matched | Claude | Amp | Antigravity | Codex | New flows after inventory |
|---|---:|---:|---:|---:|---:|---|
| 1 | 9/9 | 1 | 1 | 3 | 4 | 13 Codex |
| 2 | 9/9 | 1 | 1 | 3 | 4 | 19 Codex |
| 3 | 10/10 | 1 | 1 | 3 | 5 | 3 Codex |

Bundle versions observed were Claude 20.10192.1, Antigravity 2.43.1 and the shared ChatGPT host 26.1218.102019. Some Codex owners and the Amp owners had no version metadata. The trials ran during a separate loopback load test with public-peer filtering enabled. Shared host attribution remains inferred.

Separately, three invocations each of `amp --version`, `codex --version`, `claude --version` and `agy --version` returned success. The local CLI versions were 0.0.1798718440, 0.180.0, 2.1.358 and 1.6.4 respectively. Direct-process TCP snapshots saw no established public peer during any invocation. Existing sessions continued running. These are inconclusive for CLI network behavior and do not cover cold desktop startup or interactive vendor tasks.

### Process-level passive comparison

Run `python3 -B verify_apps.py --quick` for two passive snapshots or omit `--quick` for three trials with five snapshots each. Neither mode launches vendor applications or sends prompts. The verifier prints aggregate counts, roles and available numeric versions reported by the helper. Versions do not prove publisher identity.

Each numeric lsof read samples established public TCP sockets. The process must be stable across the read. The verifier compares family, kernel process lifetime, start time, executable UUID when available, local port and remote endpoint. Each observation needs a unique helper lifetime overlapping the read on the same monotonic clock, with a matching component role. A tuple counts once per trial and must match in every covered read where it appears. Callback times are approximate. The two sources share process classification logic. Neither the snapshots nor their agreement can establish short-flow coverage or payload contents.

* Exit 1 flags a missing match, timing or role mismatch, or an observer socket.
* Exit 2 flags incomplete evidence, including ambiguous matches, unstable owners, missing image IDs, incomplete pulse coverage, source notices or a family with no attributable public TCP sample. A shared host alone cannot establish app coverage.
* Exit 0 covers these checks only. Startup, interactive tasks, shutdown and UDP need separate evidence.

The quick macOS check matched 98/98 observations in two covered reads, representing 49 distinct tuples. Claude accounted for 1, Codex 20, Amp 25 and Antigravity 3. All three Antigravity sockets were attributed to the language server and lacked executable UUIDs. OpenCode had no stable candidate. Exit 2, zero unstable observations, source notices or observed verifier/helper Internet sockets.

The earlier trials below used trial-wide matching across four families. Their counts do not establish agreement in each window.

| Trial | Claude | Codex | Amp | Antigravity | Total | Missing image ID |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 1/1 | 22/22 | 24/24 | 4/4 | 51/51 | 4 |
| 2 | 1/1 | 21/21 | 24/24 | 4/4 | 50/50 | 4 |
| 3 | 1/1 | 21/21 | 24/24 | 3/3 | 49/49 | 3 |

All missing UUIDs belonged to an Antigravity component. An early verifier excluded that component because its UUID was all zeros. The corrected verifier retains those sockets and returns 2. This supports lifetime attribution for those samples only. A separate five-second CLI session labeled six Antigravity FIRST records with missing image IDs and five grouped review entries. Neither the report nor pin contained a zero UUID.

The 15 observer snapshots saw zero Internet sockets on the verifier and event helper. These snapshots can miss short connections and cannot rule out resolver calls or establish the behavior of other programs or CLI modes. Repeated trials can observe the same connection. They do not cover application startup, approved interactive tasks or shutdown.

## Controlled transport checks

Run the local transport check separately from the watcher. These tests generate real traffic only on loopback, with a dedicated parent-process filter. They do not measure vendor telemetry. The ordinary CLI never runs this workload.

```sh
python3 -B -m unittest -q
./harnesswatch.py --prepare
python3 -B verify_native.py --per-case 1000 --rate 100
```

For the ten-minute workload, increase the per-case count to 10000. The receiver confirms a byte for every socket. The verifier matches attempted connections to the first native callback using the listener endpoint and caller's local port, then checks source removal. For IPv6 sends with an unknown destination it can match only the local port in this isolated workload. The monitor never fills an unknown address from the test fixture.

Exit 0 indicates matching activity, closures and destinations. Exit 1 indicates missing/extra events, absent closures, an unreconciled final sent counter or collector failure. Exit 2 means activity and closures matched but destination information was incomplete or system-wide delivery failures were detected. The check reports that limitation deliberately.

### Shared hosts, proxy boundaries and historical replay

The expanded `python3 -Bu verify_proxy.py` passed on Intel macOS with 15 disposable clients. The event collector matched all 12 expected owners and kept four shared roles, including the updater. Five matched a recognized bundle layout. A renamed renderer, a misplaced updater and two misplaced Codex helpers received no functional label. The two receivers confirmed the relay and no downstream connection was attributed to a harness. `python3 -B -W error::ResourceWarning -m unittest -q` ran 291 tests with one Windows-only skip, covering unrecognized label rejection, shared-host handling, compact terminal output, separate alerts, private review and unchanged pin scope. Installed executable layouts were checked separately. This is controlled-client evidence. Actual vendor helper behavior, standalone Codex, Antigravity variants and arbitrary MCP launch relationships remain unqualified.

The earlier `python3 -B verify_proxy.py` run used eight disposable clients with misleading arguments. Each sends one byte to a local relay. An independent second receiver checks every forwarded byte. No installed app, proxy configuration or system shell is involved. The original classifiers mislabeled both ChatGPT and CodexNotes as Codex-specific when the parent directory contained codex. Exact basename checks corrected both. The event helper matched five expected socket owners and their local ports, including two shared roles. The unrelated shell, generic language server and ClaudeNotes were excluded. No downstream relay connection was assigned to a client. Three passive vendor checks on this build matched 56/56, 56/56 and 55/55 public TCP sockets. All 18 Antigravity observations lacked an image UUID.

Three original recordings contained 24,395 rows. Before and after the replay changes, 23,464 observations reached the monitor and 931 generic language-server rows remained unresolved. The legacy CSV contained 21 distinct entries. The CLI replay showed 15 KNOWN peers in a 0600 report. All 15 were explicitly name-only on review and pinning was refused. This checks compatibility with retained recordings. It cannot recover historical sockets missed between samples.

### Overlapping connections and byte verification

`python3 -B verify_native.py --per-case 1000 --rate 100 --concurrent 32` holds groups of sockets open and closes them together. The verifier compares each sender's final counter against one byte delivered to the receiver. The first sample may already include that byte. A separate immediate-close run used `--rate 1000` with the default group size of one.

Each run delivered 6,000 bytes on 6,000 sockets across the six cases. Both matched every socket, removal and final byte count without duplicates or reported drops. With 32 overlapping sockets, p95 first-observation delay ranged from 1.368 to 297.208 ms, and p99 from 225.155 to 315.811 ms. Immediate closes at 999.67–999.96 sends/s had p95 delays of 0.409 to 0.639 ms and p99 of 0.496 to 2.968 ms. Each run returned 2 because the 1,000 unconnected IPv6 sends lacked peer metadata. These results measure socket counters in this workload and do not establish per-datagram destination coverage.

### Sustained run on the shared Mac

During the 631.68-second mixed test with delayed heartbeat recovery, the receiver accepted 10,000 sends for each case. Times below are milliseconds from starting the client's socket operation until the parent test reader saw the first native record for a matched socket. These numbers exclude terminal rendering. Missing events have no latency sample.

| Transport | Matched | Missing peer on matched events | p50 | p95 | p99 | p99 client lifetime |
|---|---:|---:|---:|---:|---:|---:|
| IPv4 TCP | 9,460 | 0 | 318.731 | 3827.949 | 4007.101 | 7.386 |
| IPv4 connected UDP | 10,000 | 0 | 2.760 | 350.612 | 659.194 | 13.985 |
| IPv4 UDP sendto | 10,000 | 0 | 1.015 | 5.708 | 36.325 | 1.740 |
| IPv6 TCP | 10,000 | 0 | 1.291 | 38.244 | 185.309 | 3.859 |
| IPv6 connected UDP | 10,000 | 0 | 0.952 | 4.614 | 42.265 | 3.190 |
| IPv6 UDP sendto | 10,000 | 10,000 | 1.090 | 4.668 | 30.496 | 1.537 |

**The sustained run showed incomplete coverage under load.** The receiver proved delivery of 540 IPv4 TCP sends without a corresponding event. There were no reported pipe gaps in that run. The kernel source, callback delivery and observer cannot be isolated as the cause using this evidence. On this system unconnected IPv6 sends had a zero remote port even when bytes were present. A per-socket source cannot be treated as a per-datagram feed.

Two earlier attempts informed the verifier. The first produced two extra matches and an ambiguous shutdown failure. Correlation now uses transport and address alongside the port, and distinguishes deliberate shutdown. Another attempt stopped during a heartbeat timeout. The reader now warns and allows bounded recovery. That run is excluded from the table.

### Focused verification after the sustained run

The helper now uses a dedicated serial callback queue. The CLI flags new peers first seen 500 ms or more after socket creation and reports removal before any source description. Socket age can also reflect reuse. Neither warning can count sources the OS never exposes.

With lower system load, `python3 -B verify_native.py --only tcp4 --per-case 10000 --rate 100` matched 10,000/10,000 IPv4 TCP sends and 10,000 removals without duplicates. Callback p50/p95/p99 was 0.544/1.060/3.653 ms. Client lifetime p99 was 0.562 ms. This narrower run does not establish that the earlier losses are eliminated at the same machine load.

The final six-case check on the revised helper matched 6,000/6,000 socket observations and removals, with no duplicates. The p95 callback delay ranged from 0.543 to 1.068 ms across cases. All 1,000 unconnected IPv6 sends lacked peer metadata, so the verifier returned 2. Full destination coverage and the sustained-load qualification remain open.

### Investigating the 540 missing TCP sends

Two dedicated helper processes subscribed to the same real loopback sender. At 100 IPv4 TCP connections per second, both originally matched 100/100 without a pause. Pausing only the second helper for the 200-connection burst left both observers with 87/200. For the 400-connection burst both matched 89/400. Neither reported a pipe drop. The receiver checked one byte on every connection.

The matching Apple XNU source shows [a failed source-add enqueue discarding the source](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/net/ntstat.c#L5841-L5855) and [the TCP notification loop stopping at the first failed observer](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/net/ntstat.c#L1394-L1408). A backlog can therefore omit connections before the helper assigns any sequence number, even for another observer. This reproduces the failure pattern. The original run lacked the counters to identify the cause of each historical miss.

After increasing only the helpers' receive buffers to 4 MiB, both matched every arrival and removal for 100 uninterrupted connections and bursts of 100, 200 and 400 with one helper suspended during each burst. Heartbeats could still be late. The new [host counters](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/net/ntstat.h#L1036-L1053) showed no delivery failures. These counters cover all observers. They cannot identify this process or establish that every socket was delivered.

A separate loaded 10,000-connection IPv4 TCP run began at a one-minute load average of 141.23 and ended at 121.36. All 10,000 appeared and closed with no extras, pipe drops, undescribed removals or reported system delivery failures. The 135.24-second check did **not** sustain the target rate or meet latency targets. Client lifetime p99 was 18.409 ms. Callback p50/p95/p99 was 6.060/4909.781/8685.539 ms with two late heartbeat warnings and a maximum interval of 8.85 seconds. The verifier returned 1.

During a simultaneous 32-second real app session, the collector reported 40 Codex, 24 Amp, 6 Antigravity and 3 Claude flows including inventory. All 13 distinct established public TCP peers in five lsof snapshots matched. It warned of delayed events, a late heartbeat, overdue and unfinished cache reads and an unavailable Statsig read. Review, pin, counts-only export and workload comparison succeeded. Neither timing nor evidence freshness is qualified at this load.

### Sustained retest after receive buffering

The six-case verifier on the buffered helper (224e6f1) ran for 643.38 seconds. The one-minute load average peaked at 121.36 and ended at 3.15. A focused TCP run overlapped the first case and the UDP stress test overlapped later cases. Every case matched 10,000 socket observations and 10,000 removals with zero extras. No system delivery failures were reported. Two late heartbeats (longest gap 8.726 seconds) caused exit 1. The original 540 missing sends did not recur, but the first case fell below the target rate and missed both live latency targets.

| Transport | Achieved sends/s | Missing peer | p50 ms | p95 ms | p99 ms | p99 lifetime ms |
|---|---:|---:|---:|---:|---:|---:|
| IPv4 TCP | 72.82 | 0 | 4.991 | 4858.186 | 8715.720 | 19.134 |
| IPv4 connected UDP | 99.39 | 0 | 1.563 | 52.221 | 118.642 | 11.346 |
| IPv4 UDP sendto | 99.88 | 0 | 1.457 | 31.454 | 81.030 | 9.416 |
| IPv6 TCP | 97.73 | 0 | 1.007 | 4.050 | 28.259 | 2.080 |
| IPv6 connected UDP | 100.00 | 0 | 0.524 | 1.021 | 2.492 | 0.470 |
| IPv6 UDP sendto | 100.00 | 10,000 | 0.584 | 1.112 | 2.770 | 0.374 |

These timings end at the verifier reader. A separate instrumented 2,000-connection run on a less loaded Mac matched all attempts, with 32.795 ms p95 to the reader. Across both ends of the connections, p95 socket age at native handling was 32.332 ms and p95 from helper timestamp to reader was 0.504 ms. The original run cannot be decomposed retroactively.

### Post-exit attribution

A temporary C client with the basename `amp` sent a four-byte IPv4 UDP datagram on loopback. After the monitor observed its first socket, it sent a second on a new socket and exited immediately. The receiver checked the bytes on both. The first implementation paired 49 of 50 clients and left one send unresolved. After rechecking for exit between identity reads, 100/100 pairs matched the same kernel process lifetime. All 100 second sockets used the recent identity cache. The real Amp application was not the sender in these tests.

For a separate 100 clients that exited immediately after their **only** send, the receiver confirmed all 100. Four had a live matching path. The watcher also reported 96 Amp name hints without a verified owner. Hints omit endpoints and cannot be joined individually to the receiver. Exact attribution of first-seen dead processes remains unqualified. A separate metadata check on running applications found 37 Codex, 24 Amp, 7 Antigravity and 2 Claude socket records with matching image identifiers, and 11 Antigravity records without socket image identifiers. Missing socket identifiers preclude retired-owner matching.

### Single-send CLI exit races

`python3 -B verify_exit.py --count 1000` compiles a disposable amp client, records the lifetime and executable identity independently before socket creation, then verifies a one-byte UDP send per process with a real IPv4 loopback receiver. Each client closes and exits immediately. Only the timing of the parent collecting the exit differs. A separate controlled launch stays alive for a path check every 100 pairs. A cold launch and a same-name executable with a different UUID test the refusal path. This is not vendor traffic.

The normal macOS description callback on this machine supplied no user ID in the controlled TCP or UDP probes. [XNU allows a process-information query to include unreaped processes](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/proc_info.c#L2003-L2019) and [returns credentials and unique identity in one response](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/kern/proc_info.c#L2068-L2096). The local probe returned 192 bytes with matching identity after exit, and no response after the parent collected the exit. The helper checks the expected structure size and requires an exiting or zombie state, no changed-privilege flag and matching identity evidence. No system changes or extra privileges are involved.

| Build under test | Immediate parent wait | Parent waits after 10 ms |
|---|---:|---:|
| Previous helper | 0/100 | 0/100 |
| Exit lookup on unavailable initial path | 856/1,000 | 950/1,000 |
| Also handle disappearance during path and identity checks | 997/1,000 | 1,000/1,000 |

In the last run, 927 and 959 matches respectively used the exit snapshot. Every match agreed with the receiver's sender port, executable image, kernel lifetime, send counter and removal. No extra sockets or mismatched identities were observed. All ten reference launches matched. Neither the cold launch nor the different-image control was attributed. Five name-only notices were seen across all Amp candidates. They cannot be individually correlated with a receiver because their destinations are withheld. The verifier returned 2 for partial coverage. Differences between runs can depend on scheduling. Do not assume immediate exits are lossless.

The same build passed the unchanged and both executable handoff scenarios. Three further passive four-app comparisons matched 49/49, 50/50 and 50/50 independently sampled TCP sockets. Eleven Antigravity samples lacked an executable UUID, so those trials also returned 2.

A later fast-exit change takes the combined identity snapshot before requesting the path for CLI candidates. The focused `python3 -Bu verify_exit.py --count 20` check matched 20/20 immediate and 20/20 delayed waits. All 40 matches used early exiting snapshots. The live reference launch matched and the cold and different-image controls were withheld. There were two name-only notices, no extras and no validation errors. This shows the earlier evidence path actually ran. It cannot establish a change in miss rate versus the 1,000-client trials. The three `verify_exec.py` cases charged all 13 receiver-confirmed bytes to an unchanged owner, and only the first three to the original owner across both executable handoffs.

### Stress and UDP counter reconciliation

Run `python3 -B verify_stress.py` after preparing the helper. The verifier uses the production buffered reader and flow engine with a test-only process filter. It checks loopback UDP datagrams against actual sender endpoints and reconciles the multiset of observed sender ports. It measures the time to an empty active set at a refresh begun after sending stopped. Terminal rendering, vendor attribution and local diagnostics are outside this test. A failed load, missing byte, mismatched port, counter discontinuity or recovery over ten seconds fails the gate. Other warnings return 2.

An initial direct-reader test accounted for all 60,000 sockets, removals and bytes in 73.881 s with one gap notice. That generator reached only 812.11/s, below target. The buffered verifier sustained 1,000.00/s for 60.000 s at peak one-minute host load 11.81. It matched 60,000 FIRST and END events with no missing or extra port occurrences, no warnings or system failures. It counted 34,654 initial sent bytes and 25,346 bytes of sent growth. Recovery took 0.998 s. The longest heartbeat interval was 1.004 s. Peak driver and child RSS were 24.06 and 3.14 MiB. Scheduling and the test driver differed, so this does not isolate a cause of the earlier rate shortfall.

Both address families passed `python3 -B verify_udp.py` with five initial sent bytes and 18 further bytes spanning three receiver-confirmed datagrams. An eight-second passive network watch recorded 71 FIRST events and totals for four families. Native callback, pipe read and CLI ready timestamps were ordered on every FIRST and the structured sent-growth values agreed with the text. Tests independently distinguish missing measurements from measured zero and cover filtered UDP peers and counter resets.

With the lifetime changes, a separate run delivered 60,000 one-byte IPv4 UDP datagrams on 60,000 connected sockets in 60.006 seconds (999.91/s). The receiver validated each byte. The flow engine reported 60,000 FIRST and 60,000 END events, no gaps or system delivery failures, zero active entries at the next heartbeat after transmission (0.997 seconds) and a maximum heartbeat interval of 1.048 seconds. Peak RSS reported by getrusage was 19.09 MiB for the Python driver and 3.48 MiB for the child. This used an in-memory counter sink and excluded rendering and evidence scans. The six-case workload ran concurrently.

One unconnected IPv6 UDP socket sent three datagrams of 5, 7 and 11 bytes at 1.3-second intervals. The receiver confirmed 23 bytes. The event engine showed an UNKNOWN udp6 record with five initial bytes, TRANSFER increments of seven and eleven, and an END with no peer entering the baseline. This reconciles socket counters only. Multiple destinations could share the same socket.

A 32-second vendor session on the revised helper observed 46 Codex, 24 Amp, 9 Antigravity and 2 Claude flows. All 15 distinct TCP peers in the five independent snapshots matched. The watcher flagged delayed first observation or socket reuse. Report, pin and share permissions were 0600, 0400 and 0600.

### Signal comparison

A 32-second app session with local evidence and private reporting recorded 78 FIRST events across all four families. The five independent TCP snapshots included 12 distinct peers, all observed. The six Claude and two Codex historical evidence rows yielded three distinct app/signal pairs in the private reference. No signal was attached to a socket. A network-only comparison with another workload flagged the coverage change. The counts-only export contained no evidence labels. New-signal alert behavior was exercised separately with fixtures.

### Evidence reader cost

On the active Codex WAL database, 20 incremental scans with a new restricted process each took 1.924 combined CPU seconds. Elapsed p50/p95/p99 was 98.76/113.18/113.57 ms. Reusing the restricted process with a fresh SQLite transaction per read took 0.110 combined CPU seconds for 20 scans and 0.57/0.97/91.71 ms including the first launch. This benchmark starts after a historical read. It measures incremental scan cost, not overall idle CPU. The regression suite checks committed WAL changes, byte-for-byte file preservation, process death, recovery and shutdown.

### Simultaneous sampling by socket lifetime

Run `python3 -B verify_sampling.py --attempts 1000 --rate 100` on a local test machine. Windows uses `py -3 -B` and TCP only by default. The optional `--windows-events` comparison adds UDP decision checks. This opt-in test selects the verifier interpreter for the production sampler, without changing the CLI or starting vendor apps. It sends a single byte per connected loopback socket to a dedicated receiver. Each transport uses a separate listener and unique sender ports. The target is 100 starts per second per transport. Buckets are measured from just before connect through local close. On macOS the PID-limited native helper observes the same batch concurrently. Counts below refer to socket sightings, independent of counter availability.

The first comparison produced two warnings. Replacing normal matching in the verifier caused unresolved language-server candidates. Preserving normal path matching removed that artifact. In a second comparison, two real TCP6 rows with valid endpoints lacked both nettop byte columns. The sampler used to reject those rows. It now preserves the peer and handles missing readings separately by direction. Nonempty malformed values still fail validation.

The corrected Intel Mac run had 15 samples, six rows with unavailable counters, no parser or owner warnings, no extra observations and no duplicate FIRST records. This is a controlled process and receiver test, outside vendor qualification.

| Lifetime | Receiver | Sampled TCP4 | Sampled UDP4 | Sampled TCP6 | Sampled UDP6 | Sampled misses | Native matched |
|---|---:|---:|---:|---:|---:|---:|---:|
| Under 10 ms | 800 | 0 | 0 | 0 | 0 | 800 | 800 |
| 10–99 ms | 800 | 8 | 10 | 10 | 10 | 762 | 800 |
| 100–499 ms | 800 | 50 | 50 | 50 | 50 | 600 | 800 |
| 500–999 ms | 800 | 150 | 150 | 151 | 150 | 199 | 800 |
| At least 1 s | 800 | 200 | 200 | 200 | 200 | 0 | 800 |
| Total | 4,000 | 408 | 410 | 411 | 410 | 2,361 | 4,000 |

A quiet sampled run can still miss an entire transfer. Timing relative to the poll controls the result. These counts cannot estimate a particular app's miss rate or establish unconnected UDP coverage. Exit 1 indicates a mismatch, extra or duplicate. Exit 2 indicates incomplete evidence, including missing held controls or coverage notices. A successful measurement permits sampling misses.

### Simultaneous TCP source comparison

The same real IPv4 loopback workload was observed through the raw one-second nettop feed and the event helper. The receiver verified one byte per socket at 50 attempts/s. Each group used 250 unique source ports. The raw comparison bypasses the public-only filter in the sampled CLI. The sampler's phase relative to the workload can change these results.

| Median socket lifetime | Native matches | Sampled matches | Sampled misses |
|---|---:|---:|---:|
| 0.428 ms | 250 | 0 | 250 |
| 12.690 ms | 250 | 0 | 250 |
| 101.757 ms | 250 | 30 | 220 |
| 1501.151 ms | 250 | 250 | 0 |

The user-scoped build also matched all 6,000 activities and removals at approximately 100/s across the six transport cases, with no extras, sequence gaps or reported host failures. Callback p95 ranged from 0.975 to 1.710 ms. All 1,000 unconnected IPv6 UDP sends still lacked destinations.

### Real CLI display and deliberate backpressure

Run these manually on a test Mac. They compile a temporary program named `amp` and start the ordinary verbose CLI in network-only mode with local addresses included. The temporary executable sends only a fixed byte to a loopback test listener. It does not use vendor software. Other monitors can see these test connections. The test consumes output in memory and prints aggregate results only.

```sh
python3 -B verify_display.py --attempts 1000
python3 -B verify_display.py --attempts 1000 --refused
python3 -B verify_display.py --attempts 1000 --stall-output
```

The driver timestamps each request before signaling the client. It checks a byte at the receiver or requires ECONNREFUSED from the client. The original test matched the listener port and FIFO occurrence to the first matching FIRST line from stdout. The current test also requires the sender port reported by the independent receiver for accepted connections. Refused connections have no accepting receiver. Flow tokens link subsequent lifecycle events. Timings include client scheduling, capture, formatting and output buffering. They exclude terminal painting. A deliberate stall is expected to fail timing even if every socket arrives. Exit 1 means an incomplete match, impossible success for a refusal or failed latency target. Exit 2 indicates coverage notices or missing state metadata.

For a full session that also runs the ordinary evidence readers use `python3 -B verify_display.py --attempts 60000 --with-evidence`. A preliminary 1,000-connection two-port run matched every FIRST, ATTEMPT, CONNECTED and END with display p50/p95/p99 of 0.810/2.030/38.787 ms. The ten-minute run matched 60,000/60,000 FIRST events and removals, no extras, 59,986 ATTEMPT and 59,985 CONNECTED events. Display p50/p95/p99 was 1.477/2.410/6.977 ms at 100.00 connections/s and peak one-minute load of 25.83. The watch reported one late first sighting across all apps, eight HISTORY events and six LOG events. Exit status 2 marks partial evidence. The test does not associate the log events with the controlled traffic or inspect vendor payloads.

Earlier runs with the original matching method follow.

- All 1,000 successful connections produced FIRST, ATTEMPT, CONNECTED and END at 100/s. Display p50/p95/p99 was 0.921/1.513/8.084 ms.
- With the stdout reader deliberately paused for two seconds, all 1,000 connections still produced all four events. The CLI flagged delay and recovery. Display p50/p95/p99 was 1.035/1497.544/1895.621 ms. The test failed its p95 target as expected.
- The first refusal setup timed out because a bound non-listening socket did not return ECONNREFUSED. Releasing each port before connect and refusing to write on unexpected success confirmed 1,000 refusals. All 1,000 FIRST and END records appeared, with zero CONNECTED and only one explicit ATTEMPT. Display p50/p95/p99 was 0.924/1.558/3.132 ms. Exit 2 reflects incomplete transport state metadata. A refusal is not a firewall decision.

In a 600.58-second foreground watch before reader optimization, evidence was enabled and the test generated no socket load. The watch saw 373 flows including startup inventory, with one delayed-socket warning. A separate short app comparison and reader benchmarks ran on the same machine. macOS time reported 18.09 user and 10.31 system seconds (4.73% of one core) and peak RSS of 30.97 MiB. This exceeds the 1% CPU target. It is an ordinary-session measurement, not a successful idle qualification.

For the Claude cache, five paired reads of 16,001 real entries found zero differences in filenames, modification timestamps, sizes or inode numbers between bulk attributes and individual stat calls. Median CPU time for enumeration was 66.27 ms versus 169.42 ms. After integration, two incremental scans took 73.4 and 69.7 ms of CPU, after a first historical pass of 1.77 CPU seconds and 6.34 seconds elapsed. The reader falls back to the regular scan on an unsupported attribute layout and rejects substituted symlinks. No overall idle qualification follows from the reader improvements alone.

The ten-minute test (`python3 -B verify_display.py --attempts 60000`) exercised the buffered production CLI on the a0144c0 code path. The receiver verified 60,000 bytes on 60,000 TCP connections. At 100.00 attempts/s with peak one-minute host load of 4.80, all 60,000 FIRST and 60,000 END lines matched with no extras. Attempt-to-stdout p50/p95/p99 was 1.242/2.224/4.979 ms. This meets the latency target in that workload. There were 59,998 ATTEMPT and 59,997 CONNECTED events and one all-app coverage notice. Its reason was not retained. Exit 2 correctly flags partial evidence. Future runs retain fixed notice categories without raw output. This workload was under much lighter scheduling pressure than the prolonged mixed run.

A subsequent 1,000-refusal test on the current-user build delivered all 1,000 FIRST and END lines, 374 ATTEMPT events and no CONNECTED events. Display p50/p95/p99 was 1.019/1.593/4.362 ms. The discrepancy between 1 and 374 explicit attempts across runs further illustrates why a missing state cannot be inferred from socket visibility.

After the reader changes a second 600.73-second watch with evidence enabled observed 190 flows including startup inventory and one late-sighting warning. macOS time reported 14.11 user and 4.39 system seconds, averaging 3.08% of one core, and peak RSS of 33.69 MiB. The test generated no socket load. Temporary helper benchmarks and a separate scanner isolation test ran concurrently for part of the interval. The two runs had different background activity and do not isolate the effect of the code changes. The 1% target remains open.

A separate 25-second-per-build helper comparison with ordinary activity used 0.436 CPU seconds with the standard build, 0.442 seconds with compiler optimization and 0.225 seconds with a three-second refresh. The shipped code keeps one-second refreshes. The longer interval was only an experiment.

A controlled 30.008-second evidence reader stall during genuine app activity produced one overdue warning and one recovery. During the stall the network collector issued 120 TRANSFER, 57 FIRST (including inventory) and six END events. Six committed SQLite WAL-only records in a disposable fixture appeared at normal scan cadence in 1.997 to 9.886 seconds. Nearest-rank p50/p95/p99 was 6.992/9.886/9.886 seconds. Every post-commit snapshot matched byte-for-byte and by mtime after the read. A private canary did not appear in the emitted observations.

### Pruning unrelated statistics subscriptions

The helper can remove its own subscription to a ruled-out source using NStatSourceRemove. [XNU removes the reference from the requesting listener](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/net/ntstat.c#L5861-L5891). The network connection remains untouched. The subscription stays in place on systems missing this optional symbol.

In 60 seconds of simultaneous collection, the original and revised helpers matched the same 99 distinct app, transport, address and port tuples, with 34 removals, 60 heartbeats each and zero reported drops. Intermediate flow update counts differed (605 and 595). CPU times were 1.037 and 0.547 seconds respectively. These figures concern the helper alone. A separate 32-second watch matched 14/14 independently sampled public TCP peers and flagged one late first sighting.

Concurrent stress checks matched 60,000/60,000 IPv4 UDP sockets and removals at 999.92/s and 6,000/6,000 sockets and removals across the six transport cases. Neither reported event loss. The UDP stress active set drained in 0.955 seconds. Unconnected IPv6 still lacked the peer on all 1,000 sends. A subsequent 1,000-connection display check matched all FIRST, ATTEMPT, CONNECTED and END events with p50/p95/p99 of 0.951/1.827/2.059 ms and two all-app owner notices.

### Inherited TCP sockets

Run `python3 -B verify_exec.py` to compile disposable loopback clients named `amp` and `claude`. This is a controlled process test. A receiver verifies three bytes before exec and ten more on the same socket afterward. The original helper attributed 13 bytes to the first image even after the live executable changed. The socket description retained the original lifetime and image UUID. The revised helper checks the live identity and subscribes to exec and exit notifications.

| Scenario | Receiver bytes | Attributed to first image | Ownership gaps |
|---|---:|---:|---:|
| Same executable | 13 | 13 | 0 |
| Replaced executable | 13 | 3 | 1 |
| Replaced executable immediately exits | 13 | 3 | 1 |

The remaining ten bytes cannot be safely assigned across the change. A separate test matched 100/100 normal two-send exit pairs without a false owner transition. A 32-second application session matched 11/11 sampled public TCP peers and flagged one late first sighting. The revised build matched all 6,000 lifecycle records and removals across six transport cases (p95 range 1.099–1.240 ms). All 1,000 unconnected UDP6 destinations remained unavailable. The stress test matched 60,000/60,000 sockets and removals in 60.004 seconds with no reported drops. Its active set drained in 0.996 seconds.

### UDP socket reuse

Run `python3 -B verify_udp.py` to alternate a single connected UDP sender between two loopback receivers (A, B, A). The receivers checked messages of 5, 7 and 11 bytes. The original engine summed cumulative readings of 5, 12 and 23 as 40 initial bytes on IPv4. The revised engine reported five initial bytes and 18 bytes of socket growth on each of IPv4 and IPv6. Neither transition was charged to a particular peer. An IPv4 unconnected sendto test with the same pattern produced no usable peer at the refreshes, despite observing all 23 bytes.

A separate stress run matched 60,000/60,000 one-byte connected IPv4 UDP sockets and all removals in 60.004 seconds (999.93/s). First counters totaled 46,512 bytes and subsequent growth was 13,488 bytes. There were no reported drops or remaining socket counters. The active set drained in 0.995 seconds. The longest heartbeat interval was 1.049 seconds. Peak RSS was 19.34 MiB for the verifier and 3 MiB for the helper.

### Outbound isolation during operation

After the offline network hints landed, `uv run --offline --python 3.13 python -Bu verify_privacy.py --desktop` on Intel macOS 14.7.8 denied all six IPv4 and IPv6 connection and send controls. A six-second network-only event watch under the same temporary restriction retained 58 first sightings across 14 peer groups. Twelve groups matched the bundled snapshot. The dashboard found the matched groups through Find and displayed the recipient caveat. Private review showed the advisory labels. Pinning, aggregate export, permissions, overwrite refusal and malformed replay handling passed. No Python socket audit events occurred in the audited monitor after the audit control. The desktop mode returns 2 if a running watch has no address match to check.

The regular `python3 -Bu verify_privacy.py` exercised the CLI with the same IP restrictions and verified 59 first sightings against the counts export. Its separate local scan returned 11 historical events and one coverage notice. This verifier counts notices without exposing their contents. It cannot establish complete diagnostic coverage or exclude every native or delegated resolver attempt.

Run `python3 -B verify_privacy.py` on a Mac with active harness sockets. It launches disposable subprocesses. A temporary outbound IP restriction denied six loopback controls (TCP connect, UDP connect and UDP sendto on IPv4 and IPv6). Under the same restriction the CLI and native helper observed 54 FIRST records, completed private pinning and counts export, and correctly rejected an overwrite and malformed replay. The test also rejected socket audit events in the CLI Python process. A numeric-only getaddrinfo control confirmed the hook was active. No control contacted an external service.

Denying every networking facility prevented access to the macOS event source itself. Nesting the SQLite sandbox inside the outbound IP test profile also made the Codex reader report a gap. For this reason the verifier runs the local scan separately with the Python audit hook and the ordinary write-denied and network-denied database worker. This scan produced eight historical signals with no coverage notices.

The IP restriction demonstrates operation without successful outbound IP connections in that subprocess tree. The Python hook checks attempts in the CLI interpreter only. These checks cannot rule out every native resolver call, delegated service request or blocked attempt by a native binary. They do not cover installation or removal.

### Comparing Sift evidence at known destinations

Two 14-second passive watches observed all four app families. The first saw 64 flows and the second saw 55, with 11 known peers in the second run. The first used `--fields` and the second used the normal category view. The private reference remained byte-for-byte unchanged. Neither run reported a gap. No new Sift field categories were indicated. A separate offline comparison between subsets of retained Sift records distinguished the referrer category. This was a difference between historical records, not a new live transmission.

Regression tests introduced a possible title, user ID, unmapped fields and cached response evidence over a known Sift detector. Each change appeared once for history and again for new local activity, without attaching a peer. Malformed indicators were rejected. The sensitive-title case was controlled test input.

### Reviewing evidence without title values

A local `--scan --fields --save` followed by `--review` and `--share` found eight historical signal groups. All six Sift groups reproduced the same allowlisted field and title classifications on review. The other groups were Statsig POST and HTTP 202 records. Neither application was prompted. The temporary private report and aggregate file used mode 0600. Only schema and event counts appeared in the shareable output. No private traffic records are included here.

Tests also covered a non-generic title, a generic title, a key without a confirmed response, an HTTP 503, malicious summary fields and a free-text canary. Only controlled fixtures supplied the non-generic title. No title value appeared in the report, review, pin or counts export.

### Evidence file boundaries

Tests exercised a FIFO in place of a log, linked files and parent directories, inode replacement, a database view substituted for a table, database contention, rotation, recovery and unchanged WAL sidecars. Moving the header read into the sandboxed worker kept the test writer's exclusive lock intact. An initial strict cache directory check lost Claude evidence on this installation because Cache linked to its sibling Cache.noindex. The reader reported the gap. Opening the fixed sibling directly restored coverage. Tests reject further redirects.

After that correction a 32-second watch observed 59 flows across all four apps, matched all 11 independently sampled public TCP peers, and produced six Claude and four Codex signal records with no coverage notices. Eight records were historical and two came from new log evidence. This does not identify the peer that carried the associated request.

Before these reader changes a 65.46-second profile saw 86 flows and no gaps. The Claude cache reader used 1.562 CPU seconds on startup and 71.15–78.91 ms per incremental scan (six samples). Even the incremental scans alone account for about 0.75% of a core at ten-second cadence. This is a short diagnostic profile, not an idle qualification.

### Reusing decoded cache metadata

Every pass still enumerates the directory with getattrlistbulk. The reader can reuse at most 64 decoded metadata buffers when their entry counts and byte digests match. It retains no cache content in that index. A test rewrites an existing entry without changing its length, restores the directory timestamp and verifies the status change. It also checks deletion.

On this installation, 20 alternating pairs of uncached and warm reads of 16,001 entries across 22 buffers returned identical indexes. CPU p50/p95/p99 in milliseconds fell from 65.453/68.633/69.324 to 27.653/30.177/30.840. This measures decoding and enumeration, not the cost of opening changed files.

A passive `/usr/bin/time -l ./harnesswatch.py --backend events --fields --seconds 600` run took 600.62 seconds including startup. With 21 logged-in users, one-minute load averages at start and finish were 2.18 and 2.35. No test traffic was generated during the watch. It saw 149 flows, zero unknown destinations and one late first sighting. User and system CPU were 6.81 and 4.64 seconds, averaging 1.91% of one core. Reported maximum RSS was 31.99 MiB. This is above the 1% target. The earlier 3.08% session saw different app activity, and the helper also changed between runs.

### Baseline comparisons with a real receiver

Run `python3 -B verify_baselines.py`. The test compiles a temporary bundle with an executable named amp and uses the production event CLI and private reports. The bundle is a controlled test client. The receiver verifies one byte per run on loopback. The version comes from the test Info.plist, and the image change comes from a rebuilt executable. Host, operator and purpose are explicit offline annotations. The test does not resolve a hostname or infer an operator from the address.

All nine sessions matched expectations. The original report, repeat and return to the original configuration showed no changes. The six other runs independently identified version, host, operator, purpose, port and image changes. The original pin remained byte-for-byte identical with mode 0400. The unit suite separately checks a new address, different helper component, different collection scope, new signals, distinct changed images at one peer and combinations absent from the pin. These tests do not demonstrate a vendor upgrade.

### Interrupted reporting and provider loss

Run `python3 -B verify_stop.py` to test terminal interrupts in a disposable CLI process group. The client is a local executable named amp, with one byte per connected loopback UDP send. At 0d2ac29, a stop with verbose stdout blocked left 104/1,000 sockets and removals in a report marked complete. An open socket showed zero of two bytes received. This is a separate failure from the sustained 540-send discrepancy. The CLI now waits for a native refresh begun after stop and drains through its completion. A retest recorded 1,000 first observations, 1,000 removals and 1,000 bytes (1.690 s stop). The held socket recorded both bytes with Control-C and a one-second deadline. Socket counters combine FIRST and TRANSFER, excluding the duplicate PEER summary. An in-flight callback can still arrive after the final heartbeat.

A separate `verify_display.py --attempts 1000 --with-evidence` test during load matched 999/1,000 TCP sends and removals at 99.98/s. Output delayed, sequence gap and pipe drop notices were visible, with p95 705.661 ms at peak one-minute load 19.09. This failure occurred during the run. The pressure checks below isolate a reproducible mechanism.

### Text log boundaries

A format-only check of the existing capped windows found 21,225 JSON-shaped Amp records, 20,559 timestamped Claude records and 293 Antigravity records matching the Go header grammar on a subsequent pass. No candidate telemetry events occurred in these windows. The installed readers checked all three sources in 15.3 ms and an unchanged pass in 0.58 ms. There was one coverage gap. No supported-version claim follows for the positive cases.

Controlled tests exercise complete and partial records, valid and out-of-range HTTP codes, quoted and nested message text, duplicate JSON keys, malformed and oversized candidates, incomplete first lines at the read limit, short reads, same-inode rewrites, truncation and rotation. No real logs or arbitrary message fragments are kept here.

### Input file safety

The IP-restricted CLI exercised 59 live FIRST events, pinning and counts export, plus malformed replay and refused overwrite. The separate local scan found eight history events and one coverage warning. The six loopback denial controls passed. As with the earlier test, this does not independently trace all DNS operations. File tests cover a linked parent directory including a path containing `..`, leaf symlinks, a FIFO, a directory, a regular file replaced between metadata inspection and open, and legacy CSV with and without a byte-order mark.

### Journal coverage references

Two six-second production network-only watches followed by private review validated every source and snapshot reference. The native session recorded 141 rows with snapshots at events 1, 3 and 136. The sampled session recorded 24 rows with snapshots at events 1, 6 and 19. The first status in both was untested. The native collector transitioned to verified and the sampled collector to sampled. The interrupted-provider test now also checks the final unavailable snapshot and reference on a preview-only report. The write-limit and provider-stop tests retained two and 79 complete rows respectively. Tests cover stale links, mode changes, missing coverage, legacy reports and a CLI replay.

### Separating display delays

Two short production CLI runs used `python3 -B verify_display.py --attempts 1000 --with-evidence`, the first with `--chrome-default`. Each verified the sender and receiver ports, one byte per connection, 1,000 FIRST and END events and no extras. Results below are p50/p95/p99 milliseconds across all 1,000 attempts per run.

| Evidence | Socket age at description | Native emit to pipe read | Pipe read to CLI ready | Attempt to FIRST stdout |
|---|---|---|---|---|
| Including Chrome | 0.484 / 0.808 / 3.481 | 0.135 / 69.612 / 287.197 | 0.551 / 22.250 / 55.075 | 1.368 / 114.486 / 315.295 |
| Desktop only | 0.597 / 21.129 / 58.634 | 0.136 / 7.905 / 18.440 | 0.675 / 81.769 / 111.248 | 1.553 / 132.823 / 140.611 |

The first ran at 100.00/s with peak one-minute load 40.81 and reported 1,000 ATTEMPT and 999 CONNECTED states. Two scans were incomplete at stop. The second ran at 99.98/s with peak load 29.39 and all 1,000 ATTEMPT and CONNECTED states. Each had one uncategorized coverage warning across all applications and exited 2. Quantiles are independent and cannot be summed. Different scheduling conditions preclude a direct causal comparison. Both measured delays after the native callback. Neither short run qualifies sustained latency.

### Claude in Chrome Default

A read-only check restricted to this profile found nine Claude-partitioned Sift candidate keys. The production `--scan --chrome-default --fields` check with private save and review found nine browser entries with HTTP 200, a one-pixel GIF and Sift certificate metadata. Seven had 78 fields and two had 79. All browser title fields were generic. Separate desktop records totaled 21. The Chrome reader also reported unavailable coverage, so the nine are a lower bound for the checked cache. It took 228.81 seconds for the full local scan under concurrent load. These are historical cache findings. The check cannot infer a tab, an independent socket, the number of distinct requests, delivery time, or retention by a recipient.

The adapter recognizes a restricted subset of [Chromium resource cache keys](https://chromium.googlesource.com/chromium/src/+/main/net/http/http_cache.cc) with a Claude page URL. Tests verify default-off behavior, partition and host boundaries, no redirected profiles, title redaction, incompatible options, bounded unrelated key reads, separate browser and desktop signal types and independently compared field categories. No browser extension, history access, certificate change or settings change is required.

### Large cache during live observation

Under load, a timed cold pass over 16,002 real desktop entries took 19.19 s with per-file instrumentation. The unchanged pass took 0.14 s. The event reader now revisits the directory between short batches and prioritizes changes over pending history. A 50-second live event watch with fields enabled began at a one-minute load of 220.23 and finished at 127.94. It reported the first two historical Sift entries 8.94 s after the initial status, 14,587 pending files, incomplete coverage at 30.31 s and all 21 historical entries by 41.42 s. The final snapshot showed a successful scan age of 1.93 s. There were 76 flows and three gap notices across all sources. This shows incremental visibility under load. It does not qualify 15-second freshness for the initial inventory or establish a speedup between unequal workloads.

An isolated regression adds a matching, backdated key during an interrupted initial scan. It is detected before older pending entries, which still appear only as history. A separate failed initial read retains its historical classification when retried.

### Local source health

An event watch with `--seconds 25 --fields` under heavy load recorded 62 flows and three warnings. Six of seven checks were current. The Sift cache reader was unfinished at stop and had no successful read. A separate `--scan --fields` in a temporary process sandbox denying reads of the Amp CLI log marked it permission denied. The nested Statsig worker was unavailable in that sandbox. The remaining five checks were already stale after the slow cache pass. In both sessions the seven fixed names, states and last successful ages in private review matched the final snapshots. Neither test changes the app files or system permission settings. This measures access and freshness, independent of which signals were present.

Two more 25-second event watches exercised pinning and comparison with real local sources. The first saw 71 flows, six current checks and an incomplete Sift scan. The second ran with the process-only Amp log restriction. It saw 69 flows, four current checks, a denial for Amp, an unavailable Statsig worker and incomplete Sift scan. The Amp change from checked to permission denied appeared both on screen and in private review. The pin stayed byte-for-byte unchanged. A separate unrestricted 25-second watch saw 72 flows with seven current checks. These are observations of variable reader availability under load.

### Native pipe pressure

Run `python3 -B verify_pressure.py` to withhold reads while a separate loopback receiver confirms each connected UDP socket's one-byte datagram and source port. At c85b1ed, 0.666 s without reads lost 425/1,000 sockets and the sequence and drop counters both reported 851 frames. A serial writer now keeps up to 4,096 outstanding frames off the callback queue. With 0.838 s without reads the test matched all 1,000 sockets and removals, no warnings, and recovered in 0.861 s. The stop test also matched 1,000/1,000 and both open-socket cases.

With `--attempts 3500 --pause 7`, a deliberate 8.716 s interruption exceeded the new capacity. It left 1,309 missing sockets, 2,191 observed removals, 2,624 missing sequence numbers and 2,624 reported dropped frames. One late heartbeat was reported separately and a fresh heartbeat arrived 0.357 s after resuming. Exit 2 flags acknowledged loss or a warning. A socket can have multiple frames, and the two frame counters can describe the same loss. Never add these counts or treat them as connection totals.

A production CLI retest at 100 TCP connections/s with evidence readers running and peak one-minute host load 34.31 matched 1,000/1,000 FIRST, ATTEMPT, CONNECTED and END records, no extras or reported pipe loss. Display p50/p95/p99 was 8.287/694.560/730.408 ms. The p95 target failed. There were two unverified-owner notices across all apps, output lag and recovery, and one scan unfinished at stop. These tests do not prove lossless performance under sustained overload.

Run `python3 -B verify_recovery.py` after preparing the helper. On the test Mac a 4 KiB file size limit in the disposable child caused a real short write, without exhausting the host filesystem. Two complete rows survived. The console issued one warning and continued through totals. A separate watch terminated its own helper after a real heartbeat. It announced the provider exit, retained 80 complete rows, printed totals and did not downgrade to sampling. Both exited with status 1, allowed offline preview and rejected pinning and counts export. This exercises failed writes and process interruption. Physical disk failure, OS sleep and permission revocation remain untested.

A healthy 32-second session recorded 83 flows across all four apps and matched all 14 public TCP peers independently sampled with lsof. Private report, read-only pin and counts export had modes 0600, 0400 and 0600. The next watch reported both workload and evidence coverage changes.

## Source dates and discovery dates

An opted-in live-installation history scan with `--scan --chrome-default --save` completed in 61.9 seconds with one coverage notice. Private review displayed four groups with cache file modification dates, two with Statsig diagnostic timestamps and six discovery groups. Only aggregate counts and date bounds were reported. The temporary report was removed. No browser history or cookies were read. A file modification time does not date a network send.

Regressions cover reversed cache batches, unrelated files, older reports with only a newest timestamp, transcript exclusion, missing and malformed diagnostic timestamps, and rejecting inverted intervals. Neither the source timestamps nor raw field values enter a pin or counts-only export.

## Private destination review

`python3 -Bu verify_stop.py` compares the actual CLI review against the raw numeric readings of a controlled loopback peer. The receiver confirmed 2 bytes on a held socket (initial 0, growth 2), 1,000 bytes on 1,000 short sockets (initial 999, growth 1) and 2 bytes on a deadline stop (initial 1, growth 1). Every review matched both fields and all burst removals were observed. Callback timing can change this split. The controlled sockets were new, with independent receiver counts. General reports cannot establish an upload size by summing those columns.

`python3 -Bu verify_privacy.py` passed six denied outbound controls, 68 real first sightings in the IP-restricted CLI, private pinning, counts export, overwrite refusal and malformed replay. Its separate audited diagnostic scan found eight historical groups with no notices. Regression cases cover simultaneous flows, reversed order and time zones, unknown and zero readings, UDP re-use, interrupted intervals, invalid counters and contradictory peer identity.

## UDP destination accuracy

`python3 -Bu verify_sendto.py` uses six real loopback sockets with independent receivers. Each receiver checked the data and sender port. The first five bytes went to A, the next seven and eleven to B. The helper reported cumulative sent counters of 5, 12 and 23 in every case.

| Socket type | IPv4 address reported | IPv6 address reported |
|---|---|---|
| Unbound sendto | A, A, A | unknown, unknown, unknown |
| Pre-bound sendto | unknown, unknown, unknown | unknown, unknown, unknown |
| Connected, then reconnected | A, B, B | A, B, B |

A separate numeric nettop snapshot of the test process found all six socket rows. Only the two connected sockets showed B. No system settings, packet capture or interception were used. The unconnected IPv6 destination is unavailable in these observations. Even a populated IPv4 address can be stale.

This is consistent with Apple's [IPv6 output path](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/netinet6/udp6_output.c#L265-L293) using the datagram's address directly, while [IPv4 with an unallocated port](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/netinet/udp_usrreq.c#L1753-L1780) temporarily connects and [disconnects](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/netinet/udp_usrreq.c#L2088-L2095). [Disconnect can cache a peer](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/netinet/in_pcb.c#L1934-L1944) for the [network statistics descriptor](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/net/ntstat.c#L2093-L2140). This source interpretation is specific to the tested Darwin generation.

All 12 transfer changes had socket scope without a datagram recipient. Private review keeps unknown UDP counters visible and groups socket readings separately from endpoint sightings. The 95 affected tests passed. `verify_stop.py` independently confirmed the two held-socket bytes, 1,000/1,000 burst bytes and removals, and two deadline bytes. All three CLI reviews matched the socket aggregates.

## Sampled lifecycles

A six-header `--backend sampled --network-only --seconds 6 --save` watch of the running installations recorded 60 FIRST observations (25 Codex, 27 Amp, 3 Claude, 5 Antigravity), ten unique PEER notices, 22 TRANSFER changes and three estimated END events. The last header interval was 1,009 ms. Each app's sent and received growth reconciled with its changes. Review and pin counted 60 sightings, without adding the ten peer notices again. There were no GAP events. The check establishes internal consistency for observed samples only. It provides no evidence about sockets between samples.

The 93 collector, event and report tests passed, including tuple reuse after absence, counter decreases, missing sample data, PID changes, clock resets, legacy reports and duplicate prevention.

## Collector changes in private review

Two passive network-only watches on the Intel Mac produced 57 FIRST records with events (two seconds requested) and 52 with sampling (three seconds requested). The second watch used a pin from the first. Both live output and private review identified the change to sampling. The reference stayed byte-identical and a separate export contained only schema and counts. These were different observation windows and cannot measure missed connections. Synthetic report tests exercise invalid counts, untrusted reasons and protocol observations.

## Baseline size and live comparison

A controlled 10,000-row JSONL reference used one app, distinct numeric destinations and one version per peer. Over 40 repeated exact matches, process CPU time for `Comparison.annotate` fell from 107,738/119,948 µs to 84.5/322 µs at p50/p95. Parsing and preparing the reference increased from 418 to 1,381 ms. This is a synthetic lookup benchmark. The structural regression checks that comparison does not reparse other peers, and a CLI check verifies a single JSONL read with both legacy and pinned reports.

With a disposable 10,000-row reference and `--include-local --network-only --verbose --save`, a real loopback receiver confirmed 1,000 TCP connections at 100/s. All 1,000 FIRST, ATTEMPT, CONNECTED and END events matched with no extras. All 1,000 private FIRST records indicated a new address and port. At peak one-minute load 28.70, attempt to stdout p50/p95/p99 was 25.446/591.187/650.515 ms. Callback to pipe was 0.442/1.978/9.731 ms and pipe to CLI was 16.347/564.654/578.248 ms. One output delay recovered. The run failed p95. This combined workload cannot isolate file write time.

## Live report write isolation

A focused check stalled the first write on the report thread until the live CLI produced a non-inventory Amp IPv4 FIRST on loopback. The CLI used a temporary 10,000-row reference and a real controlled client. The receiver and CLI matched 100/100 connections, attempts, connected states and removals. All 100 address and port changes survived report close, with no extra sightings or notices. At 99.99/s and peak one-minute host load 6.67 the display p50/p95/p99 was 1.238/7.546/8.602 ms. The stall was injected, the sockets were real. The sample was shorter and host load lower than in the preceding comparison. It verifies progress while blocked and cannot establish sustained latency.

All 31 report tests passed, including ordering, frozen row contents, a full writer queue, a blocked close, oversize retirement and incomplete preview. `python3 -Bu verify_recovery.py` confirmed the real file limit and helper termination failures. Two and 83 complete rows respectively remained preview-only. Both CLI sessions retained the warning and totals.

## Watchdog and queued events

A sustained retry started on f6ab529 with app diagnostics enabled, overlapping a separate optional cache scan during part of the run. The CLI exited 1 with a heartbeat timeout after 40,034 confirmed loopback connections. It showed 37,986 FIRST and END events, 37,952 attempts and 37,946 connected states. There were 2,048 unmatched connections, no extras, two system delivery warnings and three heartbeat delays. The driver achieved 92.82/s with peak one-minute load 272.88. This run failed both coverage and timing.

For the displayed subset only, p50/p95/p99 from attempt through display was 1.540/2375.061/27166.416 ms. Socket age was 0.803/2364.967/27065.016 ms, callback to pipe 0.129/0.851/11.879 ms and pipe to CLI 0.424/2.389/19.572 ms. The dominant measured delay preceded pipe delivery. The missing sockets have no timing data. Their count cannot identify a particular buffer or separate kernel omissions from events abandoned at timeout.

The focused test `test_events.EventTests.test_timeout_drains_queued_events_but_requires_a_current_heartbeat` used a real pipe and an injected elapsed time of 31 seconds. Before the fix it raised before reading the first queued removal. Afterward both removals survived, a stale heartbeat did not restore readiness, and lack of a fresh pulse still failed. The 45 event tests passed. A separate native check confirmed a single byte at a loopback UDP receiver, waited for a readable pipe and advanced only the reader's elapsed clock by 31 seconds. It reported one delay, the socket and byte count, and one recovery. This demonstrates the specific fix. Sustained overload after the change remains unqualified.

## Clock discontinuity and interrupted load checks

The helper brackets each clock sample before queuing an event. Tests cover an update before the next heartbeat, backwards wall time, a long clock read and an in-flight process snapshot. No power or system clock settings changed. In the IPv4 fault case of `verify_udp.py`, the receiver got real 5, 7 and 11 byte datagrams. Only the uptime reading changed by six seconds from the second update onward. The monitor started interval 2 before counting that update. First readings were 5 and 12 bytes, with only 11 bytes of later growth. This tests interval handling. Physical sleep remains unverified.

Under severe scheduling pressure an earlier invocation stopped at the first normal IPv4 case. A repeat reconciled all three datagrams and removal with 5 initial bytes and 18 growth, but failed on a late heartbeat. The sampled adapter separately reached readiness and summary with three notices in a five-header run.

An attempted 60,000-connection display run on the previous helper stopped after the 40,000 milestone and before the next one. The verifier discarded the terminal status. Load exceeded 300 near the failure, but the cause and number of missed events are unknown. The updated verifier reports an early exit and reconciles the confirmed subset when the watch stops. Its regression checks that raw notices remain private.

With the new helper, `python3 -Bu verify_display.py --attempts 1000 --with-evidence` reached 99.99 attempts/s at a peak one-minute load of 224.12. FIRST, ATTEMPT and END matched 1,000/1,000 with zero extras. CONNECTED matched 998. The CLI reported five system delivery notices across listeners and one incomplete evidence scan at stop. Attempt to stdout p50/p95/p99 was 4.835/585.135/594.062 ms. Socket age was 1.653/254.652/282.918 ms, callback to pipe 0.458/32.261/68.803 ms and pipe to CLI 1.894/327.415/399.244 ms. Exit 1 reflects the p95 miss.

## Additional runtime checks

- In a separate load run the event engine handled 60,000 connected IPv4 UDP flows to a local receiver over 63.74 seconds, about 941/s. All first sightings and removals matched, with no sequence gaps or active entries left behind. The longest observed heartbeat interval was 1.23 seconds. This fell short of sustaining 1,000/s.
- In an exit-race test a temporary CLI with an app-like name sent a four-byte datagram to a loopback receiver before exiting. Of 100 processes, 74 had a matching executable path and 26 were name-only hints. All 25 that exited immediately after closing the socket were unverified on this run. Their destinations were withheld. This was a controlled process test, separate from the genuine app sessions.
- Ten consecutive starts of the prepared event helper before the queue change reached a heartbeat in 248/332/332 ms at p50/p95/p99. This measures helper launch through the first provider update. Under heavy concurrent load, earlier probes hit a compiler timeout and a missed startup heartbeat. The prepared helper avoids compiling in the capture path. The event provider can still fail.
- A separate network-only run tracked 354 flows over 604.8 seconds while other loopback tests were active. The command used 84.38 user and 26.20 system CPU seconds and peaked at about 68 MiB RSS as reported by macOS time. This includes startup and compilation. It overlapped the deliberately short process test, and the older helper flagged 49 identity gaps. It was a busy workload, so the proposed idle CPU budget remains unverified.
- A sampled fallback run recorded 847 socket rows over 16 headers. Across 12 first peers, p50/p95/p99 time from header receipt to notification dispatch was 168/173/173 ms. Header cadence was 996/1179/1179 ms. This omits connections entirely between samples. No sampled completeness claim follows.
- Pausing a dedicated helper for 6.25 seconds produced a delayed-heartbeat notice and a recovery. The reader continues draining during the grace period and fails if an active source has no heartbeat for 30 seconds.
- The last full regression run passed 131 tests before the focused watchdog regression. The suite covers the CLI, source failure, process identity, flow state, counters, report permissions, baseline comparisons, cache and WAL evidence, privacy and replay.

## Boundaries

App attribution uses kernel path and lifetime evidence, with no signature check. The private framework can omit a callback or its metadata. Loss visible in the helper's sequence and pipe can be counted. Kernel omissions remain unknown without an independent reference. A connection does not reveal TLS fields. No native filtering or enforcement is included.

Implementation references include Apple's [Darwin process identity layout](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info_private.h) and [notes on the private NetworkStatistics callback ABI](https://www.greatone.tech/blog/macos-per-process-network-stats/). The local SDK exports and running helper were checked independently.
