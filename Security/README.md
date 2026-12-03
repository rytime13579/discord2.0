# Python Security API

`ServerSecurity.verify_key_package(package, *, expected_user_id, expected_signing_key)`
accepts a `PublicKeyPackage`, the exact user ID as a string, and the pinned
Ed25519 public key as raw bytes. It delegates to the existing key-package
verifier, including the existing signed bytes and X25519 key checks.

`Server/services/directory.py` converts the HTTP payload to a protocol object
and maps a failed verification to `InvalidPackage`. Directory publication
and `Server/services/invitation.py` both use that adapter.

## Client operations and state ownership

Construct `ClientSecurity` with the device's user ID, display name, and raw
Ed25519 private key. `generate_key_packages` returns public and private pairs
for the caller to persist separately. `create_group` binds the supplied
group ID to the existing genesis transcript format. `join_group` opens a
Welcome with the private package supplied by the application.

Add, remove, and rotate operations return a signed Commit and the founder's
next state. Add also returns the Welcome. The application still stages the
serialized publication and next state in SQLite before publishing over HTTP.
Continuing members drain the closed epoch before calling `process_commit`.
`merge_commit` consumes that transition once and returns the next state if
the current group ID, epoch, transcript, local leaf, and message progress
still match. The application persists the result using SQLite's previous-epoch
and delivery-ID checks, then acknowledges delivery. It can process the Commit
again from the persisted state if the database transaction fails.

`encrypt_message` and `decrypt_message` return the payload result with a new
ratchet snapshot. The caller persists that snapshot with the matching
ciphertext envelope or received message. An outgoing retry reads the stored
envelope and reuses its message ID. The façade has no HTTP or SQLite
dependencies and the application retains archive catch-up and notifications.

`verify_key_package` is also public on the client because invitation retries
check the saved package against the local identity, and membership validates
directory bindings before applying a Commit. The `signing_public_key`
property lets application storage checks validate the local leaf. The active
client generates packages on acceptance and has no standalone replenishment
caller.

## Remaining callers before internalizing services

| Current dependency | Remaining callers |
| --- | --- |
| `KeyPackageService` and `TrustedIdentity` | Both façades delegate verification. Within Security, `group_service.py` verifies packages and consumes private packages, and `welcome_service.py` takes a trusted inviter identity. |
| `GroupService`, `TreeKeyService`, `WelcomeService`, and `MessageService` | `Security/client.py` delegates to these services. The client imports `TrustedIdentity` and `MissingSenderGeneration` through the façade module. |
| Group state codecs and protocol models | `Client/backend/client_backend.py` and `Client/membership/membership_service.py` use the epoch-zero codec. `Client/membership/membership_codec.py`, `Client/networking/api_client.py`, `Client/storage/state_store.py`, and the client invitation and chat models import protocol and state types for HTTP and SQLite. `Server/services/directory.py` constructs `PublicKeyPackage`. Keep the existing encodings when moving those imports. |
| `EPOCH_MESSAGE_LIMIT` | `Server/services/archive.py` and `Server/services/groups.py` use the shared seven-message limit for archive status, writes, and roster publication. |

The Security lifecycle, rotation, state-codec, and server API tests still use
the current services directly. The directory and invitation server tests use
`KeyPackageService` to generate fixture packages. The normal client tests
exercise the façade through the backend, membership worker, and chat paths.

Registration challenge signature verification lives in
`Server/services/registration.py`.
