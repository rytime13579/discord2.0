# Desktop client cutover inventory

The Python desktop startup path is `python -m Client.client_runner`. It creates a `ClientBackend` around the HTTP API client, identity service, and SQLite store, then connects it to Tkinter and to an inbound peer WebSocket listener. FastAPI routes and the PostgreSQL migrations have no production dependency on `Client/`. Public key-package verification stays with `SecurityPY.ServerSecurity`.

Browser password accounts now enroll separate device principals through `/api/browser`. The existing protocol fields named `user_id` continue to name one signing identity. Browser sessions reach these routes only after binding to a device, so membership leaves, invitation package credentials, and inbox acknowledgements remain per device even when two devices share a login. Existing signed desktop registration and bearer credentials retain their original identifiers.

Enrollment publishes a device's directory package. Accepting an invitation still requires a fresh package reserved to that invitation. A browser account with multiple devices can add them as separate group leaves through the ordinary per-device invitation flow.

## API and synchronization

| Client area | Current contract | Before cutover |
| --- | --- | --- |
| Identity and discovery | `Client/identity/service.py` and `Client/networking/api_client.py` call `POST /api/registration-challenges`, `POST /api/registrations`, and authenticated `GET /api/users`. The directory also supports profile updates and public key-package publication under `/api/users/{user_id}`. The registration signature binds the user ID, display name, challenge, advertised WebSocket URL, and raw Ed25519 public key. | Port proof encoding, canonical binary fields, pending identity retries, and bearer-authenticated requests. Preserve the pinned signing-key checks. Decide how the browser reaches the API because FastAPI currently has no CORS middleware. |
| Groups and invitations | `Client/backend/client_backend.py` registers groups with `PUT /api/groups/{group_id}`, creates invitations under the group, and reads, decides, and claims invitations through `/api/invitations`. A decision can carry a signed key package. | Port group creation, invitee discovery, package storage and publication, invitation decisions, and founder completion using the existing wire fields and idempotency behavior. |
| Membership | `Client/membership/membership_service.py` and `membership_codec.py` use `PUT /api/groups/{group_id}/epochs/{epoch}`, `GET /api/membership-inbox`, and `PUT /api/membership-inbox/{delivery_id}/ack`. The epoch publication carries a full roster and per-recipient artifacts. | Preserve the versioned Commit and Welcome encodings. Stage publication and next state before sending, apply deliveries durably before acknowledgement, and retain receipt, retry, removal, and seven-message rotation behavior. |
| Archive | `Client/messaging/chat_service.py` uses the group `messages` and `messages/status` endpoints for encrypted uploads, receipts, readable transcript pages, and indexed ciphertext. | Port ratchet and outbox transactions, exact ciphertext retry, recovery into a new epoch, closed-epoch drain, and offline catch-up. Plaintext remains on the client. |
| Live hints | `Client/networking/chat_live.py` listens for bounded `sync:<group-id>` notifications at the advertised peer URL. The authenticated HTTP archive and membership inbox remain authoritative. Startup and periodic reconciliation recover missed hints. | Provide a browser-compatible way to receive hints or reconcile promptly. A browser cannot accept the desktop client's inbound connections. Preserve recovery through the archive and inbox, including while desktop and browser clients coexist. |

## Persisted client state

`Client/storage/state_store.py` owns `client.sqlite`, currently schema version 6. Define the browser storage model and a compatibility or import path before replacing this store. Preserve client-side transaction boundaries and cover close-and-reopen recovery.

- `local_identity` holds the user ID, display name, raw signing private key, and optional bearer token. `local_group` stores pending or confirmed genesis snapshots.
- `local_invitation_package` binds public and private package material to an invitation. The corresponding private package must survive until the Welcome is applied.
- `applied_membership`, `staged_membership`, and `applied_membership_delivery` preserve roster, epoch, staged publication and state, delivery deduplication, and acknowledgement recovery.
- `chat_epoch` keeps private epoch and ratchet snapshots. `chat_entry` holds local plaintext plus encrypted envelope fields, transcript indexes, and pending or replacement send records.

PostgreSQL stores the directory, bearer authorization data, public packages, group and invitation records, membership deliveries, and encrypted archive. Keep those server contracts available to both clients during migration.

## Fixtures and coverage

- `Client/tests/test_client_runner.py` and `test_signup_frontend.py` cover Tkinter startup and UI orchestration. Add corresponding browser startup and interaction tests as account and chat screens are introduced.
- `Client/tests/test_api_client.py`, `test_identity_service.py`, and `test_client_backend.py` cover HTTP contracts, proof signing, and application coordination. Retain assertions for error mapping, retries, and pinned identities in the browser client.
- `Client/tests/test_state_store.py`, `test_membership.py`, `test_archive_chat.py`, and `test_chat_live.py` cover SQLite migration and reopen, invitation and membership replay, archive retries and catch-up, and direct peer notifications. Port the behavioral cases that apply and replace direct peer-listener cases with coverage for the chosen browser synchronization path.
- `Server/tests/test_client_chat_integration.py` uses the real Python `ClientBackend`, `ApiClient`, `IdentityService`, and `ClientStateStore` against PostgreSQL. Add browser equivalents for independent signup, invitations, encrypted messaging, and offline restart across rotation. `Server/tests/test_user_directory_and_key_packages.py` uses Python client identity models and signing for fixture registration. Its proof fixture must be independent before deleting `Client/`. `Server/tests/client_account.py` already uses `SecurityPY` directly.
- `SecurityTS/tests/api_interop.py` imports the Python client's membership artifact codecs for the cross-language harness. Keep that harness intact by moving or sharing the reference codecs before deleting their current module. Keep the standalone `SecurityPY` and `SecurityTS` suites in the root runner.

The root README, `Client/README.md`, `Client/run_tests.py`, Python client dependency installation, and the root test runner reference the desktop entry point. Update these after the browser workflows and migration path pass their replacements.
