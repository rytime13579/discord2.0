# Local transcript inspector

Use a fresh, throwaway deployment. Enabling demo archive reads makes all groups
in that deployment available to the local inspector. With `ENABLE_DEMO=true`,
clients can copy a capture from their active group, serve the live protocol
feed, and capture individual message keys. The JSON contains decryption
material. Keep it out of files, logs, Git and clipboard history. Clear the
clipboard and close the inspector tab after the demo.

## Launch on CachyOS

Run these commands in Bash from the repository root in a graphical session with
Docker Compose, Python, OpenSSL, xauth and X11 or XWayland. The launcher uses
the existing project .env file. The shell exports below supply fresh credentials
and a new Compose project for this run.

```bash
test -f .env || cp .env.example .env
export COMPOSE_PROJECT_NAME="capture-demo-$(date +%s)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export CHAT_APP_PASSWORD="$(openssl rand -hex 24)"
export ENABLE_DEMO=true
export DEMO_KEY="$(openssl rand -hex 32)"
python run_demo.py --mode native
```

In a second terminal, open the inspector with `xdg-open http://127.0.0.1:8766/`.
The web container serves React and proxies requests to the backend. Compose
passes the same key to the API, Inspector backend, and clients. The Inspector
backend uses it for archive reads, and clients use it to register their protocol
listeners. Clients read the transcript index and active epoch with their
ordinary membership credentials. Capture also works with both inspector
containers stopped.

`ENABLE_DEMO` accepts `true` and `false` regardless of case or surrounding
whitespace and defaults to `false` when unset. Set a nonblank `DEMO_KEY` when
enabling the demo. To keep ordinary chat without the demo capabilities, set
`ENABLE_DEMO=false`. When updating an existing local `.env`, remove the
previous demo switches and credentials.

## Live protocol view

Use the same launch commands for the live protocol feed. Pass `--mode browser`
to the launcher if you need its containerized desktop.

1. Have Alice create a group. Invite Bob, Edith, and Fred. In each invited
   client, accept the invitation, complete the join from Alice’s client, then
   sync membership in the other clients so they apply the new epoch.
2. Open `http://127.0.0.1:8766/visual`. Use **Copy group ID** in chat, paste
   the ID, and click **Connect**. The page subscribes to registered clients
   automatically. **View as** lists clients that have supplied a group snapshot.
   Each tree shows that client’s applied epoch and sender generations.
3. Send a message from Alice. The sender trace appears when the archive
   receipt is saved. Bob, Edith, and Fred each have a receiver card. Their
   traces appear as they apply the message.
4. With the page still open, select Fred’s tree and invite Greg. Accept and
   complete the join, then sync membership. Greg appears in **View as**, and
   Fred remains selected. A registered client waiting to apply its join can
   show **Group state unavailable** and is retried automatically.
5. Send another message. Verify that four receiver cards appear and that each
   of the five trees can be selected while the message trace stays visible.
   Select the earlier message to see its original epoch and three receivers.
6. To check registration recovery in the same Compose project, run
   `docker compose stop bob`. Allow up to 25 seconds for Bob’s retained tree
   to be marked stale, then run `docker compose start bob` and wait for a
   fresh snapshot.

Clients renew every five seconds and the Inspector expires leases after
20 seconds. The registration credential is shared between the demo clients
and Inspector backend through Compose. The browser gets only aliases,
display names, and same-origin WebSocket paths. The Inspector maps each alias
to its configured Compose listener. Client feed ports stay inside Docker.
The **Transcript inspector** link opens the original capture workflow at `/`.

Each connection requests a fresh snapshot after a reconnect or stream gap.
The feed starts at that snapshot and streams new events. The WebSocket snapshot
includes the applied epoch's encryption secret and any retained observations of
the root path secret, initial sender chains, and current-epoch messages. The
[client WebSocket contract](../Client/README.md#version-1-frames) documents the
fields and when they are unavailable. The page keeps up to
48 messages for the selected group and uses the roster from the message’s epoch
when available. When the roster is missing, the receiver cards show the receipts
observed so far. Each available derivation card shows the real input and next
chain secrets and generations, AES-GCM key, and effective nonce from that
client's ratchet step. Receive cards show values after successful decryption
and sender signature verification.

The **Epoch and Sender Chain Derivation** panel follows **View as**. **Live
epoch** comes from that client’s current tree snapshot. Choose an explicit
**Trace epoch** to keep that epoch on screen while the live tree rotates.
Choose **Return to live epoch** to follow the tree again. The **Sender** picker
uses the selected epoch’s leaf positions.

For a two-client rotation check, select Alice’s sender leaf and pin the
current epoch after the first message. Switch between Alice and Bob in
**View as** to compare their observations before and after Bob syncs. Send
six more messages and sync both clients. The live tree and **Live epoch**
advance while the pinned trace stays on the old chain. Return to live, send
another message, and sync Bob to see the new generation-zero step on both
clients. Use **Copy demo capture** in Bob’s chat and paste it into the
transcript inspector as described below.

The browser remembers up to 12 epochs per client and 64 message steps per
epoch for the selected group. Reconnecting can add observations from the
current server snapshot. A group change or page reload clears browser
history. **Not captured** identifies fields or generations unavailable
from the selected client. Values in this recorded trace remain separate
from the later-state capture used for the forward-secrecy demonstration.

In `/visual`, select an observed message, then select and copy the full value
in the **Message key** field. It contains a `v1.` prefix followed by standard
Base64 encoding of the 16-byte AES-GCM key and 12-byte effective nonce. The
field appears when a send or successful receive supplies the bundle.
Earlier events without a captured step show that real ratchet values are
unavailable.

Paste a capture into the transcript inspector and click **Inspect Encrypted Messages**.
On a ciphertext row, paste the copied value in **Message key** and click
**Try key**. A capture from the same epoch can authenticate the message even
after the capturing client has consumed its generation. The row displays
verified plaintext only after its sender signature passes. A different
epoch reports **Missing capture context**. Keep copied values in memory and
clear the clipboard after use, including clipboard history if enabled.

## Development and verification

The browser application and its Nginx configuration live in `Inspector/frontend/`.
The Python service and capture contract live in `Inspector/backend/`.
From the repository root, use the project Python environment with the
server, client, and inspector dependencies installed.

```bash
python -m pip install -r requirements.txt -r Client/requirements.txt -r Inspector/backend/requirements.txt
python -m pytest -q -rs Client/tests Inspector/backend/tests
(cd Inspector/frontend && npm ci && npm test && npx tsc --noEmit && npm run build)
basedpyright Client Inspector
docker compose config --quiet
docker compose build inspector inspector-backend
```

The backend can also run directly from the repository root with
`python -m Inspector.backend`. Set `INSPECTOR_SERVER_URL` to the reachable
chat API origin. Export `ENABLE_DEMO=true` and the same `DEMO_KEY` for the
API, Inspector backend, and real clients. To register direct-run listeners,
set `INSPECTOR_PROTOCOL_UPSTREAMS` on the backend to a JSON object mapping
each client alias to its WebSocket URL. Configure each client with that alias
and the backend's registration URL as described in the [client README](../Client/README.md#protocol-visualizer-websocket).
The local Python entry point serves the transcript inspector at `/` from
`Inspector/frontend/dist/` when that directory exists. The Compose web service
serves both `/` and `/visual`.

The automated rotation rehearsal needs a disposable PostgreSQL database
named `chat_demo_migration_test`. Set `RUN_POSTGRES_TESTS=1` and
`SERVER_MIGRATION_TEST_URL` to its SQLAlchemy URL before running the backend
tests. With a graphical display, setting `RUN_INSPECTOR_TK=1` also exercises
the Tk capture button.

## Rehearse the rotation

1. Create a new group in Alice’s client. Invite Bob, accept in Bob’s client,
   complete the join in Alice’s client, then sync membership in Bob’s client.
2. Send seven messages from Alice. Pause sends and sync Alice and Bob until
   both apply the rotation. In Bob’s chat, click **Copy demo capture**. The
   status should show cutoff #7. A stale-epoch message means Bob needs to sync.
3. Send messages eight and nine in the new epoch. Paste the JSON in the
   inspector and click **Inspect Encrypted Messages**. Rows #1–#7 should show Before T,
   Authentication failed and the archived ciphertext. Rows #8–#9 should show
   After T, Decrypted and the exact text you sent. Click a row to focus its index.
4. With the first capture still pasted, sync Bob and click **Inspect Encrypted Messages**
   again. The rows should match. Then copy a fresh capture from Bob at cutoff
   #9 and inspect it. Rows #8 and #9 now show ciphertext because Bob has
   consumed those message generations.
5. In `/visual`, select message #8. Compare the input chain, generation,
   key, effective nonce and next chain in Alice's and Bob's cards. Select and
   copy the full **Message key** value. Paste it into **Message key** on
   transcript row #8 and click **Try key**. Repeat on row #9 to check
   **Authentication failed**, then row #7 to check **Missing capture context**.
   Stop the foreground launcher with Ctrl+C.

## Interpreting the report

The cutoff labels every index at or below T as Before T. Authentication decides
the result independently of that label. Every request starts from a fresh copy
of the captured sender chains. A missing generation or unusable envelope can
produce **Could not test**. Both unsuccessful outcomes show the ciphertext string
from the archive when available. Only authenticated messages show plaintext.

Version 1 carries the capturing user, group, applied epoch, timestamp, cutoff,
epoch transcript hash, sender-data secret and per-leaf receive state. Vacancies
are JSON nulls and keys use standard Base64. Treat submitted names, cutoff and
other metadata as claims by the person supplying the capture. There is no shared
deployment identifier. The backend resolves the submitted group ID through its
configured demo archive. The browser keeps the capture and report in page memory.

An invalid or unsupported capture returns HTTP 422, a request over 1 MiB returns
413, an unknown demo group returns 404, and archive access or response failures
return 502. Check the archive key and API availability for a 502.
