# Desktop client

Install the client dependencies and run two clients from the project root.
The API must be running and public signup must be enabled for new accounts.
Use separate directories to preserve each user's identity, archive history,
and outbox.

```fish
python -m pip install -r Client/requirements.txt
```

Run Alice and Bob in separate terminals on the same machine.

```fish
python -m Client.client_runner --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8765/chat --data-dir ./.client-data/alice
```

```fish
python -m Client.client_runner --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8766/chat --data-dir ./.client-data/bob
```

The advertised URL tells peers how to contact this client. The client listens
on `127.0.0.1` by default and uses the advertised port unless
`--websocket-bind-port` overrides it. The listener expects the advertised
path and query. Keep the launch URL consistent with the address recorded for
the account at signup. A previously registered account can use its existing
URL or update its directory profile before changing addresses.

For clients on separate hosts, bind each listener to a reachable local
interface with `--websocket-bind-host` and advertise a hostname reachable by
the other clients. Use a reachable API origin in `--server-url`. The default
Compose API port is published on loopback. If port forwarding changes the advertised port, use
`--websocket-bind-port` for the actual container port. A `wss://` advertised
address requires TLS termination in front of the plain WebSocket listener.

## Client package layout

`python -m Client.client_runner` launches the client, and
`python -m Client.run_tests` runs the client test suite. Both entry points
remain at the package root.

| Directory | Purpose |
| --- | --- |
| `backend/` | Account, group, and chat orchestration. |
| `ui/` | Tkinter views, signup worker, and conversation controls. |
| `networking/` | HTTP API client and peer WebSocket sync notifications. |
| `messaging/` | Encrypted chat, archive synchronization, and outbox retries. |
| `membership/` | Group membership transitions and their versioned encodings. |
| `identity/` | Local identity creation and signing of registration proofs. |
| `storage/` | SQLite persistence. |
| `models/` | Account and registration records in `accounts/`, group and roster state in `groups/`, invitation data in `invitations/`, and chat and archive records in `messaging/`. |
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
