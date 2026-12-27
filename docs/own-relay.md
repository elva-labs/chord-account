# A relay on Lightsail

Run one Rust process on a 1 GB Linux instance in eu-north-1. Keep IoT Core as the backup. Start on dev. [Costs](costs.md#a-relay-on-lightsail) covers the choice of instance, traffic and monthly bill. [The relay](design.md#the-relay) defines the frames, signed removals and end-to-end sessions. Those stay with the devices.

[Eclipse Mosquitto](https://mosquitto.org/) [2.1.4](https://mosquitto.org/download/) is a lightweight EPL/EDL broker with mature MQTT handling. It would still need custom account checks, rechecks, commands and queue limits. Choose Rust for the small set of packets below and two subscriptions per device. This keeps routing and authorization together and avoids maintaining a C plug-in. We own the protocol state machine and its security updates. Measure memory and fuzz the parsers before trusting it.

Use maintained libraries. The stable releases checked for the packet codec, runtime, TLS and WebSockets are [rumqttc-v5-next 0.35.0](https://index.crates.io/ru/mq/rumqttc-v5-next) (Apache-2.0), [Tokio 1.55.1](https://index.crates.io/to/ki/tokio), [rustls 0.23.49](https://index.crates.io/ru/st/rustls) and [Tungstenite 0.30.0](https://index.crates.io/tu/ng/tungstenite). Check versions and licences again at build time.

## The contract

A is the account, D the sending device and T a destination. Each ID is 22 canonical base64url characters. Validate the entire topic with the wire grammar.

* Serve TLS 1.3 on 443 with SNI. ALPN `mqtt` selects raw MQTT 5. Accept HTTP/1.1 with ALPN `http/1.1` or none. Chord offers none for WebSocket. Upgrade only `/mqtt`, echo subprotocol `mqtt` and handle masked binary input, fragmentation, ping, pong and close. Read MQTT as a stream. Disable compression. Keep credentials out of URLs.
* CONNECT carries client ID D, username `?v=<version>`, password, Clean Start, Session Expiry Interval 0, keepalive 60 s and Maximum Packet Size 245,760 bytes. Receive Maximum is absent (default 65,535). No aliases or enhanced authentication. Validate the will before admitting the connection. Require a non-retained QoS 1 `gone` on `chord/v1/A/all/D`, just the 26-byte version 1 header with zero session and the device's connection number. No will properties or delay.
* Return CONNACK with Session Present false, maximum QoS 1, Receive Maximum 100 and packet limit 131,072. Disable retain, shared subscriptions and subscription identifiers. Keep no offline queue. Answer PINGREQ with PINGRESP. Close after 90 s without a control packet.
* Grant QoS 1 only for `chord/v1/A/D/+` and `chord/v1/A/all/+`. Return SUBACK with the matching packet ID for each separate SUBSCRIBE. Chord waits for both and repeats the first as a liveness check. Acknowledge repeats without duplicating deliveries.
* Accept device publishes only to `chord/v1/A/T/D` or `chord/v1/A/all/D`. Match A and D to the admission. Check recipient account and subscription at delivery. Broadcast includes the sender, which ignores its echo. Reject extra levels, aliases, retain, forged senders and server kinds. Return 0x87 for unauthorized SUBACK or PUBACK and disconnect on forbidden QoS 0.
* Each payload is one frame of 26 to 122,880 bytes. Leave bodies opaque. Use QoS 1 for `here`, `open`, `accept` and the will. PUBACK accepted messages even without a subscriber. Allocate independent packet IDs per reader until its automatic PUBACK. Respect its Receive Maximum and cap outstanding QoS 1 at 100 each way. Handle DUP. QoS 0 carries `data`, `close` and API hints without MQTT acknowledgments. Chord's own repair acknowledgments travel as sealed data.
* After admission, replace the connection for (A,D) atomically. Stop its reads and subscriptions, send DISCONNECT 0x8E and close. Issue its will once. Old cleanup must never remove the replacement. Also issue the will on loss, timeout, removal and DISCONNECT 0x04, which Chord sends on quit. Suppress it on 0x00. Chord reads one packet per batch to preserve publishes preceding takeover. A late will with an older connection number cannot undo newer presence.

## The switch

Use one item in the stage's account table with pk `RELAY`, sk `SWITCH`, destination `iot` or `own` and increasing revision. Absence means IoT. A read failure means unavailable. GET /v1/relay, the IoT authorizer and the new check read this item strongly on every request, including refresh. Allow only the configured destination for each eligible account. Give the authorizer GetItem on just this additional key. It writes nothing.

Keep the existing off, blocked, upgrade_required and on decisions. For on, return `link-1.<domain>` for own and `relay.<domain>` for IoT. Leave all other settings unchanged and disable caching. Both brokers refuse clients assigned elsewhere. Never use an off state for an outage. Clients can wait an hour before asking again.

**Fix headless hosts first.** On Chord main at `78deea1f7` and beta.35, .37 and .42, desktop and phone call GET on each full bring-up. Renewal, wake and network replacement can reuse the old host. In contrast, `chord-remote` saves an on response even before setup succeeds. Only an authorization refusal at connect or an active connection ending as unauthorized clears it. A TCP failure, TLS failure or setup timeout advances the carrier on the same host. A dead host can strand it indefinitely. Clear the saved response after every failed connect or drop and fetch again before retrying. Enrol only accounts whose headless hosts have that fix.

Setup allows 30 s. Retry delays double from one to 60 s with up to half subtracted. Chord wants ten minutes left on an access token and renews two minutes before expiry. A failed renewal can leave the old connection active and retry after 15 s. Enforce the switch on open connections too.

### Moving the stage

Every minute a Lambda probe checks `/health` through public DNS with certificate verification. Require a successful local frame through the router and a successful check function round trip within 90 s. Send an empty recheck when idle. A valid answer assigning IoT still proves reachability. Alert when the certificate has fewer than 30 days left. Return only status. After three failed attempts ten seconds apart, conditionally change own to iot using the observed revision. The probe can only select IoT. Preserve the enrolment list and increment the revision on every switch write. Alarm on missed runs, failed writes and moves. Send a daily reminder while the stage is on IoT.

An operator runs a stage workflow to set either destination with a revision check. Return by hand after verifying health and both carriers. First switch to own, then page through registered device keys and call IoT DeleteConnection for affected IDs at up to 50/s. Repeat the pass after ten seconds. Stop if the revision changes. Project keys only, never log IDs. A missed delete lasts until IoT refuses refresh, about ten minutes. A reachable own server learns of a move within a minute. Clients then reconnect through GET. There is no cross-broker forwarding.

## The check

Lightsail has no instance role. Give the host no AWS credentials. Use one HTTPS Lambda function URL and one independent secret per direction, one for checks and one for commands. CI installs stage secrets from encrypted parameters. Send each in a header over verified TLS, disable redirects and compare in constant time before processing. Bound requests and isolate check concurrency from IoT. Rotate with a short overlap.

**Admit** takes CONNECT credentials, ID and version. Share the [authorizer checks](design.md#the-authorizer) with IoT. Decode base64 only in the IoT adapter. Verify RS256 against issuer JWKS by kid, exact issuer, audience `chord-account-api`, unexpired exp without leeway, scope `chord.sync`, valid sub, did and unsigned auth_time. Match D to did and enforce the relay minimum version and RELAY_ACCOUNTS. Strongly read META, DEVICE and REVOKED. Require an existing account and registered device, auth_time at least signed_out_at, no live or malformed revocation and relay_blocked absent or numeric zero. Enforce the switch. On success retain only A, D, auth_time, expiry and the connection settings needed for policy. Discard the password immediately.

**Recheck** takes up to 100 (A,D,auth_time) triples. Spread batches across each minute. Read the switch once per batch and repeat account, registration, revocation, sign-out, rollout and block checks for each entry. Return the revision, minimum version and a decision per entry. Apply the version locally. Ignore stale revisions and responses for replaced connections. A failed read or missing result never extends authorization.

For denial or a move use CONNACK or DISCONNECT 0x87. For an unavailable check return CONNACK 0x88 to avoid prompting a token refresh. Keep existing connections until five minutes from their last successful check or credential expiry, whichever comes first. Enforce that deadline independently of pending calls. Close on an explicit denial immediately.

## Commands

Accept authenticated HTTPS POST on `/command` on the same listener. Allow only these operations. Send each to both brokers in parallel regardless of the switch.

* **Hint** constructs a zero-session header. Send `feed` with the feed position on `chord/v1/A/all/server` or `mail` with counter zero on `chord/v1/A/T/server`. Keep existing eligibility checks and one shared second of waiting. Devices reread the feed or mailbox, so duplicate or missing hints are safe.
* **End** takes A and device IDs. Pass both through every API and sweep removal path that calls DeleteConnection today. IoT takes bare IDs. On the host invalidate outstanding admissions and batch results for those identities, remove subscriptions, stop queued writes and close before acknowledging. Use a generation captured before each check, including pending connects keyed by D until A is known. Missing sockets count as success. Target cutoff within one second of commit. The block workflow writes META first and calls both endpoints immediately for registered devices. Give its role read access to the command secret. Clearing a block requires fresh admission.

A stolen check secret permits policy queries and can consume check capacity. A stolen command secret allows kicks and false hints. A compromised host can ignore routing, observe identities and ciphertext, interrupt sessions and capture arriving credentials. It has no device keys or table access. A sync token can authorize destructive API calls for up to 15 minutes, including account deletion after recent sign-in. Force IoT, isolate the server, rotate both secrets and certificate, assess exposed credentials and rebuild.

## Limits and operation

Keep limits in memory. Allow 32 pending handshakes, 40 new sockets/s globally and five per source per second. Remove source addresses from the bounded limiter after 60 s of inactivity. Never log or persist them. Allow five seconds for CONNECT, 8 KiB for upgrade headers and 16 KiB for CONNECT. Limit each account to its registered devices, normally 20 and at most 24, with one active socket each.

Allow one connect/s per device, 100 publishes/s and 512 KiB/s per connection. Chord paces at 80 and 409,600 bytes/s. Cap each reader at 800 frames or 4,096,000 bytes. Reserve space for control and QoS 1. At capacity drop only that reader's QoS 0 session frames. Repair can recover them or the affected session can reopen. Backpressure QoS 1 within its window. Close after 30 s without progress on pending writes. Never block other readers.

Start with 2,000 sockets, 128 MiB globally for queues and in-flight frames and 64 MiB for partial input. Charge fan-out per recipient. Bound socket and TLS buffers. Stop admissions at 600 MiB service memory and set a 700 MiB hard limit. Alarm at 50% and 80% of monthly transfer. Keep the IoT budget and rate alarms.

CI alone provisions a static IPv4 and Route 53 A record, leaving IoT DNS intact. Build and verify a signed locked Rust package for the supported Ubuntu 24 LTS image. Open only 443 publicly. Restrict temporary SSH to the runner and verify the host key. Install a DNS-validated exportable ACM certificate. Deploy weekly and on release to install renewals and security fixes. Enable unattended OS security updates.

Restart the unprivileged systemd service on package change. Stop after three crashes in five minutes. Test both carriers after deploy and roll back a failed package. Rebuild from the stack, package and secrets on a fresh instance, reattach the address and verify before manual return. Keep only aggregate counters, timings and fixed reason codes. Disable access logs, address-bearing system logs, dumps and request tracing. Exclude IDs, topics, tokens, claims and payloads from logs and workflow names.

## Failures

| Failure | Effect |
|---|---|
| Host, process, network, DNS or TLS | Expect about two minutes to reconnect through IoT including detection. Sleeping or partitioned clients can take longer. Open desktop sessions may need to reopen. |
| Check alone | Health fails and the probe moves to the independent IoT authorizer. A reachable isolated host stops serving within five minutes. |
| Lost kick | The next recheck normally closes the connection within a minute. A simultaneous check outage extends this to five minutes. Peers still enforce signed removals. |
| DynamoDB | Discovery, both checks and switch writes fail. Own connections reach their grace deadline. IoT controls its own refresh failures. |
| API | New discovery fails. Cached access-token renewals may continue. Ticket renewal requires GET. |
| Issuer | Fresh access tokens stop. Credentials expire. |
| Probe missed or mistaken | A missed run delays fallback. A false alarm moves users once and incurs IoT charges until manual return. |

## Eight pull requests

Keep own disabled until the dev drill. Each change includes its contract and tests.

1. **Chord.** Clear the headless cache on failure. Kill the first of two fake brokers and prove GET brings the host to the second.
2. **Shared decision.** Extract the IoT checks. Replay every allow and refusal case and compare policies byte for byte.
3. **Switch.** Document the item in the account design first. Test absence, failed reads, GET compatibility and wrong-broker refusal on connect and refresh.
4. **Check function.** Test both operations, wrong secrets, all denials, partial failures and 100-device batches.
5. **Broker.** Use a fake check, real Chord and an independent MQTT client. Fuzz both carriers. Test frame boundaries, identical IDs across accounts, sender forgery, wills, takeover and stalled readers. Split packets from routing above about 1,500 lines.
6. **Integration.** Pass account and device IDs to every kick and send kicks and hints to both brokers. Test every removal, block, hints, late results after kicks, check outages, grace and expiry.
7. **Dev infrastructure.** Prove production synthesis unchanged. Test deploy, probe, switch, alarms, certificate rotation and clean rebuild. Search logs for planted addresses and secrets.
8. **Dev drill.** Include a patched headless host, phone and old desktop on one account. The dev probe already exercises IoT WebSockets. Test real Chord on both carriers through two renewals. Kill the server, isolate checks, miss a delete and rehearse manual return. Record detection, cutoff, convergence and session recovery times.

Load test 500, 1,000 and 2,000 connections with 25, 50 and 100 streams respectively, up to 2,000 frames/s each way. Soak for 24 hours within a transfer budget. Measure bytes, memory, CPU after burst depletion, queue growth, loss and repairs. Compare matched short runs against IoT from Sweden and farther away. Publish sample counts and median, p95 and p99 setup and keystroke echo times. Target p95 within 10 ms of IoT, steady CPU below 10%, memory below 600 MiB and no isolation failures. Report the highest passing load.

## Before production

After owner review of dev results, add tickets in two PRs, API then Chord. GET returns an optional 15-minute JWT with audience `chord-relay`, sub, did, auth_time, issue time and expiry. Only the API and both check functions know the dedicated HMAC key. Use separate fixed verification paths for HS256 tickets and RS256 access tokens. Never let a header select key material. The sync API rejects tickets. Issue them only to authenticated, eligible registered devices. Never cache or log the GET response.

Chord calls GET before every renewal and uses the ticket alone as MQTT password when present. Verify ticket identity, audience, signature and lifetime directly, then run the same device, account, version and switch checks. Neither admission nor recheck requires the access token for a ticket connection. IoT refresh verifies the original ticket. Test cross-audience rejection, expiry and old clients ignoring the field. During transition both checks accept either credential. Require tickets on both brokers for enrolled accounts before production traffic and raise the relay minimum to the ticket-capable release. Enforce credential type independently of the reported version.

Decide before production whether to automate return after three clean manual returns or when IoT time costs more than the server. Require 30 consecutive healthy minutes and at most one automatic return per day. Production is a separate owner-approved PR. Put its enrolment list in the switch item so GET and both checks agree. Unlisted eligible accounts stay on IoT.

## Later changes

| Trigger | Change |
|---|---|
| One account uses a quarter of monthly transfer or sign-up opens to strangers | Add account rate or byte limits. |
| Above 500 active connections | Measure recheck cost and read changes or check less often within the grace deadline. |
| Return exceeds a minute or about 2,000 devices are registered | Track IoT grants to shorten the drain. |
| Forecast exceeds 1.4 TB/month or 70% of measured capacity | Add a second server and place each whole account by one field. Group accounts into buckets only when individual placement becomes impractical. |
| Users notice working-hour restarts | Hand over the listening socket during deploys. |
