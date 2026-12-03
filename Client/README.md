# Real group chat

Install the client dependencies and run two clients from the project root.
The API must be running and public signup must be enabled for new accounts.
Use separate directories to preserve each user's identity, archive history,
and outbox.

```fish
python -m pip install -r Client/requirements.txt
```

Run Alice and Bob in separate terminals on the same machine.

```fish
python -m Client.client_runner --mode real --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8765/chat --data-dir ./client-data/step4c-alice
```

```fish
python -m Client.client_runner --mode real --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8766/chat --data-dir ./client-data/step4c-bob
```

The advertised URL tells peers how to contact this client. Real mode listens
on `127.0.0.1` by default and uses the advertised port unless
`--websocket-bind-port` overrides it. The listener expects the advertised
path and query. Keep the launch URL consistent with the address recorded for
the account at signup. A previously registered account can use its existing
URL or update its directory profile before changing addresses.

For separate containers, bind each listener with
`--websocket-bind-host 0.0.0.0` and advertise a hostname reachable by the
other containers, such as `ws://alice:8765/chat` and
`ws://bob:8766/chat` on a shared Docker network. Use the API service's address
in `--server-url`. If port forwarding changes the advertised port, use
`--websocket-bind-port` for the actual container port. A `wss://` advertised
address requires TLS termination in front of the plain WebSocket listener.

## Client package layout

`python -m Client.client_runner` launches the client, and
`python -m Client.run_tests` runs the client test suite. Both entry points
remain at the package root.

| Directory | Purpose |
| --- | --- |
| `backend/` | Real client orchestration and the in-memory prototype backend. |
| `ui/` | Tkinter views, signup worker, and conversation controls. |
| `networking/` | HTTP API client and peer WebSocket sync notifications. |
| `messaging/` | Encrypted chat, archive synchronization, and outbox retries. |
| `membership/` | Group membership transitions and their versioned encodings. |
| `identity/` | Local identity creation and signing of registration proofs. |
| `storage/` | SQLite persistence. |
| `inspection/` | Demo captures, protocol snapshots and events, and the Inspector WebSocket and registration. |
| `models/` | Account and registration records in `accounts/`, group and roster state in `groups/`, invitation data in `invitations/`, chat and archive records in `messaging/`, and client event types in `events/`. |
| `tests/` | Client unit and integration coverage. |

## Smoke test

1. Register Alice and Bob. Have Alice create a group, invite Bob, and
   complete the join after Bob accepts. Open that group in **Chat** for both
   accounts. Send one message as Alice. Verify Bob sees it automatically.
2. Close Bob's client. Starting with that first message, send six more from
   Alice to reach seven archived messages in the epoch. Alice's client
   syncs after acknowledged sends so the founder can publish rotation.
   Send one more in the next epoch. Relaunch Bob with the same directory
   and URL. Both clients should show eight messages in the same order.
   Click **Sync** again and check that the transcript does not grow.
3. Simulate a failed or lost archive upload response after the local outbox
   write, for example by using a local test proxy that interrupts the
   message PUT response. Confirm that the chat shows a pending row and try
   **Retry** once the API is reachable. If sync has already found the
   receipt, the pending row will already be confirmed. If an exact retry
   reports that its epoch closed, sync the new epoch and use **Recover**.
   Check that only one logical send appears in the transcript.
4. Switch groups while a send or sync is pending. Its result should appear
   only in the conversation that requested it.

The listener accepts one bounded `sync:<group-id>` text frame per connection.
It schedules sync only for locally active groups and coalesces repeated hints.
The authenticated HTTP archive and membership inbox determine which
messages are retrieved. Startup and periodic reconciliation cover missed
hints and reconnects. **Sync** can also be requested manually.

## Protocol visualizer WebSocket

Real-mode clients can serve read-only snapshots and events on a dedicated WebSocket
at `ws://<bind-host>:<bind-port>/`. Set these variables in the client
process environment.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENABLE_DEMO` | `false` | Set to `true` to enable the listener, demo capture, and live derivation traces. Case and surrounding whitespace are ignored. |
| `DEMO_KEY` | Empty | Required when the demo is enabled. Use the same key as the API and Inspector backend. |
| `DEMO_PROTOCOL_WS_BIND_HOST` | `127.0.0.1` | Listener bind host. Use loopback for local observation. |
| `DEMO_PROTOCOL_WS_BIND_PORT` | `8767` | Listener bind port, from 1 through 65535. Give each client a distinct port on the same host. |

The socket accepts native observers and browser origins served from
`localhost`, `127.0.0.1`, or `[::1]` over HTTP or HTTPS. It has no
authentication or TLS, so a non-loopback bind makes snapshots and events,
including captured ratchet values, available to reachable network clients.
Closing the client also closes the listener and its observer connections.

From the project root, run Alice in a shell with the deployment's `DEMO_KEY`
already exported.

```sh
env ENABLE_DEMO=true DEMO_PROTOCOL_WS_BIND_HOST=127.0.0.1 DEMO_PROTOCOL_WS_BIND_PORT=8767 \
  python -m Client.client_runner --mode real --server-url http://127.0.0.1:8000 \
  --websocket-url ws://127.0.0.1:8765/chat --data-dir ./client-data/step4c-alice
```

To observe Bob at the same time, use his existing launch arguments above
and set `ENABLE_DEMO=true DEMO_PROTOCOL_WS_BIND_PORT=8768`.

To advertise a direct-run client in the Inspector's `/visual` view, also pass
`--display-name` and set `DEMO_PROTOCOL_CLIENT_ALIAS` to an alias configured on
the Inspector backend. Set `DEMO_PROTOCOL_REGISTRATION_URL` to that backend's
registration endpoint, such as `http://127.0.0.1:8766/internal/protocol/register`.

### Version 1 frames

Send a UTF-8 JSON text message containing exactly these fields. Use the
group ID shown by **Copy group ID** in the client.

```json
{"version":1,"type":"subscribe","group_id":"GROUP_ID"}
```

The listener serves confirmed groups with active, locally applied state.
The client worker captures the current snapshot and the event position
together. The listener sends the snapshot first, followed by events for
that group committed after the snapshot. Only one group is subscribed per
connection. A new `subscribe` request replaces the prior subscription,
and its snapshot marks the start of the new subscription.

Every server frame includes `version` (integer `1`), `type`, `stream_id`
(a UUID unique to the connection), and `sequence` (an integer starting
at 1 and incrementing for every outgoing frame, including errors). A new
connection gets a new stream ID and sequence and requires a subscription.
Resubscribing on an open connection continues its sequence.

Each client retains the latest 64 events across its groups in memory.
If a subscriber falls behind that buffer, the listener sends an error
with code `event_gap` and clears the subscription. Subscribe again for a
fresh snapshot, including after reconnecting. In demo mode the snapshot reply
includes `recent_messages`, an array of retained send and receive event
payloads for the snapshot's client, group, and epoch, in observation order.
These entries omit `version`, `stream_id`, and `sequence`. Live event frames
resume after the snapshot's event position. Socket writes run independently
of chat processing.

A `snapshot` reply adds the following fields under `snapshot`.

| Field | Meaning |
| --- | --- |
| `client`, `group` | Objects with string `id` and `display_name` fields. |
| `epoch` | Locally applied epoch. |
| `root_id` | Root node ID, or `null` for an empty tree. |
| `nodes` | Tree nodes sorted by numeric node ID, with vacant leaf positions preserved. |
| `epoch_trace` | Demo derivation data scoped to this snapshot's client, group, and epoch. |

The demo snapshot and the snapshot inside an `epoch_applied` event use the same
`epoch_trace` fields.

| Field | Meaning |
| --- | --- |
| `root_path_secret` | Hex of the path secret used to derive the internal root node key during the Commit. It is `null` at founder creation, after Welcome, for a singleton update without an internal path, or when the observation was lost. |
| `epoch_seed` | Optional hex of the exact seed passed to the epoch key schedule during founder creation, Welcome, or Commit processing. It is omitted when the client lacks the observation, including after restart or eviction. |
| `encryption_secret` | Hex of the applied epoch's key-schedule encryption secret, including after state restoration. It is `null` if unavailable. |
| `sender_chains` | One entry per occupied leaf, in leaf order. Each has `sender_leaf`, `generation` (always `0`), `value` (hex of the initial chain), and `group_context` (hex of the exact application context bytes). Both values are `null` until initialization is observed in a successful message and while that observation is unavailable. |

The root path secret, root public key, epoch seed, and epoch encryption secret
are separate values. Welcome supplies the epoch seed. The generation-zero chain
is derived directly from the epoch encryption secret using the application
context and the sender's leaf index. The context is UTF-8 JSON containing the
application label, group ID, epoch number, and transcript hash in hex. Chains
initialize lazily when chat processes a sender's first message in the epoch.
The feed captures that operation and does not derive chains to fill a snapshot.
Restart and event eviction can leave historical fields unavailable even if the
snapshot's generation counters show progress.

Each node contains exactly these fields.

| Field | Meaning |
| --- | --- |
| `id` | Ratchet tree node index, stable for that position within the group. |
| `parent_id`, `left_id`, `right_id` | Related node IDs, or `null` where the link is absent. |
| `leaf_index` | Zero-based leaf position, or `null` for an internal node. |
| `occupied` | `true` for an occupied leaf, `false` for a vacant leaf, or `null` for an internal node. |
| `member_id` | Roster user ID at an occupied leaf, or `null`. |
| `public_key_fingerprint` | Lowercase SHA-256 hex digest of the public tree key bytes, or `null` for a blank key. |
| `has_private_key` | Boolean recording whether this client holds private tree material at this node. |
| `next_generation` | Local sender ratchet's next generation for an occupied leaf. It is `0` for an unused ratchet with an initialized epoch, or `null` when unavailable or inapplicable. |

An `error` reply adds `code` and `message` strings. Codes are
`invalid_request` for malformed or invalid input, `unsupported_version`,
`unsupported_request`, `unknown_group` for an unavailable local group,
`snapshot_unavailable` when a local read fails or times out, and
`event_gap` for a subscription that fell behind the buffer.
Messages over 1 KiB are closed by the WebSocket transport with code 1009.

### Message and epoch events

Both `message_sent` and `message_received` add these fields at the top
level, alongside the common frame fields.

| Field | Meaning |
| --- | --- |
| `group_id`, `message_id` | String identifiers. Use the pair to correlate the send and receive across clients. |
| `client_id` | Account ID of the observing client. |
| `epoch` | Epoch that produced the message, including when a receipt arrives late. |
| `sender_leaf`, `generation` | Zero-based sender leaf and the generation used, each `null` when unavailable. |
| `transcript_index` | Archive position, or `null` if unavailable. |
| `trace` | An object with `kind: "real"`, `input_chain`, `message_key`, `effective_nonce`, and `next_chain`, or `null` when the captured step is unavailable. |
| `demo_message_key` | Present with a real trace. The `v1.` bundle encodes the 16-byte AES-GCM key and the 12-byte effective nonce. |

Each chain object contains `generation` and a hex-encoded `value`. The
input uses generation g and the output uses g+1. The AES-GCM key and
effective nonce are hex-encoded separately. The trace includes
`initial_chain_context` when this operation initialized the sender chain. In
that case `input_chain` carries its generation-zero value and
`initial_chain_context` carries the exact context bytes in hex. The feed keeps
observations in bounded process memory. A send recovered after restart can
have a null trace because its captured step is gone. A staged Commit resumed
after restart can apply with a null root path secret. The later-state capture,
chat storage, and archive formats carry no live derivation history.

`message_sent` follows the first saved archive receipt, including a
receipt recovered by retry or sync. An outgoing chain initialization
becomes visible with that event. `message_received` follows the
authenticated decrypt and local commit. Failed processing and repeated
receipt or transcript entries produce no additional success events.

An `epoch_applied` event adds these top-level fields.

| Field | Meaning |
| --- | --- |
| `group_id` | Group whose local epoch changed. |
| `client_id` | Account ID of the observing client. |
| `previous_epoch`, `epoch` | Previous and newly applied epochs. The previous epoch is `null` on a first join. |
| `snapshot` | Refreshed snapshot with tree and counters, or `null` if the client was removed. |
| `changed_public_node_ids` | Sorted node IDs whose tree links or public key fingerprints changed, including inserted or removed nodes. `null` when either tree is unavailable. |
| `membership_changes` | A list of objects with `leaf_index`, `previous_member_id`, and `member_id`. Member IDs are `null` for vacant or absent positions. The list is `null` if there was no previous roster and empty if membership stayed the same. |

### Two-client rotation rehearsal

1. Launch Alice and Bob on the separate observer ports above. Create a
   fresh group as Alice, add Bob, and let Bob apply the join. Subscribe
   to that group on both sockets.
2. Send a message from Alice. Match Alice's `message_sent` to Bob's
   `message_received` using group and message IDs. Compare the epoch,
   generation, and captured message key in both frames.
3. Send six more messages from Alice to reach the seven-message limit.
   Pause Bob's client process before the seventh send if the two epoch
   updates are too close to see. Alice's seventh message still carries
   the old epoch and is followed by Alice's `epoch_applied`. Resume Bob
   and use **Sync** if needed. Bob applies the older messages before his
   own `epoch_applied` and shows the refreshed counters.
4. Reconnect an observer and subscribe again. Verify the new stream starts
   with a snapshot at sequence 1 and the next message starts at generation
   0 in the new epoch.

## Five-client Linux demo

From the project root, keep the existing `.env` database credentials.
For a new checkout, copy `.env.example` to `.env` and set unique,
URL-safe values for `POSTGRES_PASSWORD` and `CHAT_APP_PASSWORD`.
The following fish commands use the current X11 or XWayland session.
Run them as the signed-in desktop user from a graphical terminal.
They assume `xauth` is installed.

```fish
set -gx DEMO_CLIENT_UID (id -u)
set -gx DEMO_CLIENT_GID (id -g)
set -gx DEMO_XAUTHORITY (mktemp /tmp/6200-demo.Xauthority.XXXXXX)
xauth nlist "$DISPLAY" | sed 's/^..../ffff/' | xauth -f "$DEMO_XAUTHORITY" nmerge -
xauth -f "$DEMO_XAUTHORITY" list | count
```

The last command must print at least one entry. If it prints zero, check
`DISPLAY` and `XAUTHORITY` in your graphical session and repeat the
cookie extraction. The dedicated file uses your session cookie, with an
address-family wildcard so the container hostname can differ from the
host. Compose mounts the file and the X11 socket read-only. Run the setup
again after changing desktop sessions if the display or cookie changes.
Keep the same host UID and GID when reusing named volumes.

Enable the demo's public signup and launch the stack from the same terminal.

```fish
set -gx SERVER_PUBLIC_SIGNUP_ENABLED true
set -gx SERVER_DEMO_IDENTITIES '[]'
docker compose config --quiet
docker compose up --build
```

Once the images are built, `docker compose up` launches the same services.
The API waits for migrations, and the clients wait for the API readiness
check. All five clients listen on container port 8765 and reach one another
by service name. Each service has its own named SQLite volume. A fresh
volume automatically registers the configured name. An existing volume
restores its saved account and history. If initial signup fails, the
window shows the error and offers manual retry under the saved pending
name. Ordinary real-mode launches without `--display-name` still offer
manual signup.

### Demo checklist

1. Confirm that Alice, Bob, Edith, Fred, and Greg each have a window and
   that the signed-in name matches the window.
2. As Alice, create a group and invite the others. Accept in each invitee's
   window. In Alice's **Outgoing** invitations, select each accepted
   invitation and click **Complete join**. If needed, click **Sync membership**
   in the invitee's window. Use **Copy group ID** to see the full identifier
   even at the compact window size.
3. Exchange seven messages in the same epoch and send another after the
   founder rotates. Stop a client with `docker compose stop bob` while the
   others continue sending. Bring Bob back with `docker compose up -d bob`
   and check that his chat catches up without duplicate entries.
4. Recreate Bob with `docker compose up -d --force-recreate bob`. Confirm
   that his account and chat history return. Keep the named volumes across
   restarts. `docker compose down -v` would delete them.
