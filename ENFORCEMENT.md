# macOS enforcement design

**Feasible for selected new outbound TCP flows, pending a signed trial.** Keep the existing observer independent. An optional native app and a Network Extension system extension would make the decision. Nothing in this repository installs a filter or blocks a connection today.

The first useful promise is narrow: stop a verified executable running as the enrolled user from sending application data over a new TCP connection to an exact IP and port. A block can also interrupt inference or authentication on the same endpoint. It cannot distinguish two requests in one encrypted connection. It does not hide DNS lookups, guarantee that no handshake packet leaves, stop existing streams or cover retries to another IP, helper, proxy or QUIC destination.

## The decision belongs in the network stack

In two 1,000-connection `verify_display.py --preview` runs on Apple Silicon macOS 27.3.1 the CLI saw all 2,000 sockets. At first sight it lacked direction for 150 Amp and 24 OpenCode test connections. Later attempts supplied direction for 173 of those 174. Both local receivers got every test byte. [Policy preview](policy.py) correctly preserves the uncertainty. Even a perfect after-the-fact classifier cannot recall those bytes.

Use Apple's [flow filter](https://developer.apple.com/documentation/networkextension/filtering-network-traffic). Apple [advises against shipping PF rules](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api) and [against using a packet tunnel as a filter](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers). A DNS block can affect unrelated clients and miss cached or literal addresses. A TLS proxy would require a new trust boundary and cannot reliably cover pinned clients. None is a fallback.

## A draft is never an active rule

1. The Python dashboard and CLI continue to observe, review and export private drafts. The signed companion imports a user-selected draft as untrusted data. No automatic import, executable code, direct Python control of the privileged process or private NetworkStatistics dependency in the signed product.
2. Start with one enabled deny, allow by default, no isolation, exact profile, one literal IPv4 or IPv6 address and one nonzero TCP port. Enrol one directly connecting signed binary separately. Bind the profile to the confirmed configuration, not an inferred project. Reject unsupported drafts in full, including extra rules, ranges, names, inferred services, ancestry and unverified qualifiers. Never strip constraints. Show the final scope, shared-address risk and expiry before confirmation. Test accepted cases against `Policy.evaluate` with the same inputs. Treat missing evidence separately from a positive match.
3. The companion activates the extension and uses `NEFilterManager` to load and save its own socket-filter configuration. Use [authenticated local XPC](https://developer.apple.com/forums/thread/800887) via `NEMachServiceName` for a bounded immutable snapshot and status. Check signing requirements on both peers and derive the user from the connection, never from the draft. Restrict updates to the enrolled user. Reject stale generations. Never assume a shared home directory between the user and the system extension.
4. The provider validates the snapshot independently. `NEFilterSettings` routes only matching outbound TCP destinations to `handleNewFlow:` using `FilterData`, with default allow. **Never set an address-only drop in these settings**: that would bypass identity checks for every user. Explicitly match loopback for the lab. Serialize changes, acknowledge a generation only after `applySettings` succeeds and that generation is in use. On failure retain the previous confirmed policy and report the failed change. Roll back by applying a new confirmed generation.

## Only verified matches can drop

The provider compares the numeric endpoint, direction and transport again. Require matching [source application and process audit tokens](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken), matching real and effective UIDs and valid running code against an independently approved signing requirement (trusted anchor, team and signing identifier). Reject ambiguous shared hosts and generic runtimes at enrolment. Neither a path, PID, UUID nor an app label authenticates an executable. A replacement with a different identity needs fresh approval.

Return `dropVerdict` only on a complete match. For this opt-in pilot, missing tokens, missing endpoint, delegated flows, unsupported protocols, expired rules or verification failures **allow with a coverage gap**. Unrelated traffic passes without recording identities. The SDK permits a nil endpoint and only some APIs expose `remoteHostname`. Never infer a recipient from a cache entry. Measure signature lookup latency under load before committing to synchronous checks. Never wait for the dashboard, DNS, a user prompt or a network service in the callback.

Start with a short, nonrenewing lease in memory, checked on each verdict using a sleep-aware monotonic deadline. Closing the observer does not change the lease. Show its remaining time in the companion. On provider restart begin disarmed until reconfirmed. Keep bounded counters by generation, rule and reason for the owning user only. No raw tokens, arguments, titles, bodies or other users' traffic. Distinguish **preview**, **active**, **drop verdict**, **coverage gap** and **unknown health**. A missing heartbeat invalidates the active indicator. The OS owns crash behaviour: test it, never promise fail-open or fail-closed on provider failure.

## Signing and a receiver test gate deployment

Target macOS 15+ for `remoteFlowEndpoint` and both tokens. Apple [supports macOS system extensions and direct distribution](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment). Package the same-team extension inside a native app in Applications. Provision the host's System Extension installation entitlement and the appropriate Network Extension capabilities for both targets. For direct release use [Developer ID profiles with `content-filter-provider-systemextension`](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension), hardened runtime and [notarization](https://developer.apple.com/documentation/systemextensions). Expect system extension authorization and network filtering consent. Refusal leaves ordinary observation usable.

The [offline probe](verify_filter.m) compiled with Xcode 27.3 and ran as arm64 and translated x86_64 on macOS 27.3.1. It exercises the [provider session](mac/Filter.m) over anonymous XPC with a simulated settings installer and tests the [shared decision code](mac/Rule.m) against its own audit token and ad hoc signature. It does **not** receive system callbacks, authenticate a named service, prove vendor identity, measure provider sandbox permissions or filter traffic. Reproduce from the repository root on a Mac with the SDK:

```sh
(
  set -eu
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  xcrun clang -mmacosx-version-min=15.0 -Wall -Wextra -Werror -fobjc-arc \
    '-DHW_TEAM=@"PREVIEW000"' mac/Rule.m mac/Filter.m verify_filter.m \
    -framework NetworkExtension -framework Network -framework Foundation -framework Security \
    -lbsm -o "$dir/probe"
  codesign --force --sign - -i org.harnesswatch.probe "$dir/probe"
  "$dir/probe"
)
```

Before enabling real destinations, use a disposable Mac and a properly provisioned build. Stop if any gate fails:

- [ ] Confirm install, refusal, revocation and removal under normal OS protections. Verify the authenticated channel and both tokens inside a real provider. Run in allow-only mode first and count missing fields for each signed client and helper.
- [ ] With an independent receiver, establish delivery before activation. Deny one signed fixture on one explicitly matched IPv4 or IPv6 loopback endpoint. Require zero received test payloads across short and held new connections, while a second signer, different user, different port and unselected clients still deliver every expected byte. Repeat on a controlled non-loopback network. Check retries, IPv6 fallback, UDP and already-open streams separately.
- [ ] Repeat under pressure and record callback latency, missing verdicts and unintended drops. Exercise concurrent updates, malformed or replayed snapshots, crash, logout, sleep, reboot, VPN and another filter. Disable via the companion, verify delivery resumes, then remove the configuration and deactivate the extension. Confirm independent recovery through System Settings if the app fails.

Only then qualify a real harness and a destination demonstrably distinct from inference. If those destinations cannot be separated, keep that use case observation-only.
