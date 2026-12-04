# Desktop client cutover inventory

The Python desktop startup path is `python -m Client.client_runner`. It creates a `ClientBackend` around the HTTP API client, identity service, and SQLite store, then connects it to Tkinter and to an inbound peer WebSocket listener. FastAPI routes and the PostgreSQL migrations have no production dependency on `Client/`. Public key-package verification stays with `SecurityPY.ServerSecurity`.

Browser password accounts now enroll separate device principals through `/api/browser`. The existing protocol fields named `user_id` continue to name one signing identity. Browser sessions reach these routes only after binding to a device, so membership leaves, invitation package credentials, and inbox acknowledgements remain per device even when two devices share a login. Existing signed desktop registration and bearer credentials retain their original identifiers.

Enrollment publishes a device's directory package. Accepting an invitation still requires a fresh package reserved to that invitation. A browser account with multiple devices can add them as separate group leaves through the ordinary per-device invitation flow.

## API and synchronization

| Client area | Desktop contract | Browser implementation or remaining work |
| --- | --- | --- |
| Identity and discovery | Desktop clients use signed registration, a pinned device identity, and bearer credentials. | Browsers enroll signing identities through cookie sessions, pin signing keys from the directory, and reach FastAPI through a same-origin proxy. |
| Groups and invitations | Desktop clients register groups and create, decide, and claim invitations through the group and invitation routes. | Browsers use the same routes and accept invitations with a fresh key package stored locally until the Welcome is applied. |
| Membership | Desktop clients publish epoch rosters and read and acknowledge deliveries through the membership inbox. | Browsers use the versioned Commit and Welcome encodings, stage publications in IndexedDB, and apply each transition before acknowledging. |
| Archive | Desktop clients upload encrypted messages and use the transcript, status, and indexed retrieval endpoints. | Browsers use the same archive upload contract and fetch ordered epoch batches for catch-up. The browser retries an uncertain upload with its saved envelope. A definitive rejection when the epoch closes leaves a failed entry for manual resend. |
| Live hints | `Client/networking/chat_live.py` listens for bounded `sync:<group-id>` notifications at the advertised peer URL. The authenticated HTTP archive and membership inbox remain authoritative. Startup and periodic reconciliation recover missed hints. | Provide a browser-compatible way to receive hints or reconcile promptly. A browser cannot accept the desktop client's inbound connections. Preserve recovery through the archive and inbox, including while desktop and browser clients coexist. |

## Persisted client state

`Client/storage/state_store.py` owns `client.sqlite`, currently schema version 6. The browser stores device keys, ratchets, local history, and pending deliveries in IndexedDB. Account-scoped personal history has its own encrypted PostgreSQL archive and key backup.

- `local_identity` holds the user ID, display name, raw signing private key, and optional bearer token. `local_group` stores pending or confirmed genesis snapshots.
- `local_invitation_package` binds public and private package material to an invitation. The corresponding private package must survive until the Welcome is applied.
- `applied_membership`, `staged_membership`, and `applied_membership_delivery` preserve roster, epoch, staged publication and state, delivery deduplication, and acknowledgement recovery.
- `chat_epoch` keeps private epoch and ratchet snapshots. `chat_entry` holds local plaintext plus encrypted envelope fields, transcript indexes, and pending or replacement send records.

PostgreSQL stores the directory, bearer authorization data, public packages, group and invitation records, membership deliveries, and encrypted archive. Keep those server contracts available to both clients during migration.

## Milestones 1–5 audit

The audit started on `browser-client` at `c53975e5895bee093e423f2b6d76f4eb52c71318`. The fetched GitHub tip matched the clean local checkout and contained delivery retention commit `bee62c2` and personal history commit `c53975e`.

| Milestone | Coverage in the root runner |
| --- | --- |
| 1 · Browser scaffold | Production Vite build and Chromium smoke tests, including startup without the required browser cryptography. |
| 2 · Sessions and devices | Chromium and FastAPI tests cover sign-in across reload, expiration, renewal, separate devices, revocation, and public key-package verification. |
| 3 · Encrypted group chat | Two browser accounts invite and enroll, exchange ciphertext in both directions, and reopen local history. The browser tests inspect the saved outbox before upload, exercise duplicate deliveries and concurrent tabs, and retry a membership publication after a lost response. |
| 4 · Catch-up and retention | Browser and PostgreSQL tests cover two missed rotations, durable state before acknowledgment, lost acknowledgments, the last eligible device, later enrollment, and revocation. |
| 5 · Personal history | Browser and PostgreSQL tests cover account isolation, upload retries, concurrent key backup updates, and restoring two key versions after group pruning. The browser test also verifies that history can sync during a group archive failure. |

## Cutover decisions

- Decide whether to import Python-local history into the browser's encrypted account history or keep it available through the desktop client. An import needs an explicit mapping from desktop identities and groups to browser accounts.
- Decide how to handle groups whose founder device has been revoked. The current protocol pauses those groups because a founder signature is required to advance the epoch.
- Browser WebSocket delivery is tracked separately. The current browser uses startup, reconnect, and periodic HTTP reconciliation.
- Before removing `Client/`, relocate the Python membership codecs used by `SecurityTS/tests/api_interop.py` and replace the identity fixture imports used by the server tests.

The root README, `Client/README.md`, `Client/run_tests.py`, Python client dependency installation, and the root test runner reference the desktop entry point. Update these after the browser workflows and migration path pass their replacements.
