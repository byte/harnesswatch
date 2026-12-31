# HarnessWatch for macOS

HarnessWatch shows public network connections from Claude, Codex and ChatGPT, Amp CLI, and Google Antigravity. It also checks local caches and logs for evidence of telemetry. It runs in the foreground, makes no network requests of its own, and leaves app settings unchanged.

## Quick start

Use macOS with Python 3.9+, `nettop` and the system `libproc` library. Run as the same Mac user as the apps. No third-party Python packages, proxy, certificates or administrator privileges are required.

```sh
git clone https://github.com/byte/harnesswatch.git
cd harnesswatch
./harnesswatch.py
```

Wait for “LIVE sampled” before launching the app you want to observe. Local readers start in parallel after the first socket header. Each checks independently about every ten seconds. Press **Control-C** to stop and see totals. A sandbox that restricts process visibility can prevent live monitoring.

On the first run, destinations appear as **PEER**. To spot changes, save a sample while your apps are active, then use that file as the baseline for the next run.

```sh
./harnesswatch.py --seconds 60 --save my-run.jsonl
./harnesswatch.py --baseline my-run.jsonl
```

To compare with a CSV, use `./harnesswatch.py --baseline Destinations.csv` with columns `app,remote_ip,port`. Use the app labels `Claude`, `Codex`, `Amp` and `Antigravity`. No personal baseline is included.

## Reading the output

| Label | Meaning |
|---|---|
| NEW | First observation of an app, public IP and port combination absent from your baseline. Cloud addresses can rotate. |
| KNOWN | The combination appears in the baseline. This does not establish safety. |
| PEER | First sighting in this run without a baseline. |
| HISTORY | Evidence already on disk when the watcher started. |
| CACHE | A new or changed Claude cache file matching a Sift pixel key. A matching GIF, HTTP 200 and Sift certificate are stronger evidence than an address alone. |
| LOG | Newly visible log records. Database writes may appear late. HTTP 202 means accepted for processing. A 503 is an error response. |
| MARKER | A local trace of a device check. This alone cannot establish delivery. |
| RECOVER | A previously unavailable source has resumed. Earlier gaps remain. |
| GAP | A source is unavailable, has limited coverage, or lacks matched sockets. Silence never proves no activity. |

The IP hints are historical DNS matches and may be stale. The script does no active DNS lookups. A new IP does not mean a new recipient. A new request to an old IP can carry different data. The watcher prints each app/IP/port once per run. Local evidence is checked independently, including for known destinations.

## What data was visible?

The Claude cache view shows the host, HTTP/pixel/certificate evidence and categories found in the retained Sift query. Use `./harnesswatch.py --fields` for parameter names or `./harnesswatch.py --scan --fields` for history alone. Missing and empty titles are distinguished. Familiar generic page titles appear on screen. An unfamiliar title triggers a **SENSITIVE** warning because it could contain a conversation name. The warning alone cannot establish that it did.

To view those titles deliberately, use `./harnesswatch.py --scan --reveal-titles` in a private interactive terminal. Values can remain in terminal scrollback. The preview escapes control characters and limits repeated values to four titles of 200 characters each. JSONL reports omit every title value, including generic titles.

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

For offline replay, use `./harnesswatch.py --replay recording.jsonl` with an existing socket recording. Each line must be a JSON array in the form `[timestamp, "process.pid", protocol, local_port, remote_ip, remote_port, bytes_in, bytes_out]`, with an ISO 8601 timestamp and a protocol such as `tcp4`. Files created by `--save` are event summaries for use with `--baseline`.

## Detection coverage

- **Claude Desktop** checks the main Chromium Cache_Data for Sift GIF requests, main.log for Umber Finch worker starts, and the app directory for three Umber Finch records. It looks for Glistening Summit next/last markers in LevelDB table keys and raw write logs. Those can include deleted or historical traces. Tables over 16 MiB are skipped. A loader in a JavaScript bundle is not an activation signal.
- **Codex** checks the local logs_2.sqlite Statsig adapter for event POSTs, response statuses and network errors. WAL reads require existing sidecars and a write-denied macOS sandbox-exec helper. Missing sidecars, nested sandbox restrictions, lock contention or timeouts produce a GAP. The next successful read reports recovery. The monitor never forces a checkpoint. HTTP status counts describe log records and may include duplicates.
- **Amp** checks the current CLI log for telemetry send failures. It cannot read live encrypted fingerprint headers. A connection to Amp proves neither fingerprinting nor its absence.
- **Antigravity** checks the desktop language server log for Clearcut response statuses. It cannot infer the contents or account settings from network traffic.
- **All four** use numeric nettop samples about once per second. The monitor associates timestamped process rows with recent kernel executable paths and process start times. Bundle and CLI matches remain inferences. A CLI basename can collide and the ChatGPT host can serve multiple features. No code-signing identity is verified. Hostnames, ownership and payloads are unknown from sockets alone.
- **Coverage** includes public sockets. Polling can miss short connections, generic helpers, proxies and other processes. Visible candidate rows with ambiguous timing or missing paths are counted as unresolved. Sampling cannot establish who initiated a connection. GAP messages report malformed rows, missed samples and unavailable sources. Fatal errors preserve partial totals. A fully malformed socket stream exits unsuccessfully.
- **Replay** marks exact name-only matches as candidates. Legacy bare language_server rows are unresolved without supporting path evidence. Replay is offline and never starts the live collector.
- **Totals** separate increases observed after a socket appeared from the initial sent counters. Initial values may predate observation or repeat across replay windows. Do not add these categories to estimate an exact upload. Ports, IPs and byte counts cannot reveal TLS payloads.
- **Limits** include log rotation, format changes, incomplete cache retention, process churn and polling gaps. The first successful read per source is historical. The watcher drains an open log on rotation, but late writes to older files can escape the 8 MiB per-read window. Repeated markers indicate local changes and may include compaction. The watcher issues terminal messages only. It does not block connections, start at login or run when closed.
