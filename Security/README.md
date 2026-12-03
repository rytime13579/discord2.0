# Python Security API

`ServerSecurity.verify_key_package(package, *, expected_user_id, expected_signing_key)`
accepts a `PublicKeyPackage`, the exact user ID as a string, and the pinned
Ed25519 public key as raw bytes. It delegates to the existing key-package
verifier, including the existing signed bytes and X25519 key checks.

`Server/services/directory.py` converts the HTTP payload to a protocol object
and maps a failed verification to `InvalidPackage`. Directory publication
and `Server/services/invitation.py` both use that adapter.

## Callers to migrate before internalizing services

| Current dependency | Callers to update |
| --- | --- |
| `KeyPackageService` and `TrustedIdentity` | `Security/server.py` delegates verification. `Client/backend/client_backend.py` generates invitation packages and verifies the saved public package. `Client/membership/membership_service.py` verifies the claimed package and packages in Add Commits. Within Security, `group_service.py` verifies packages and consumes private packages, and `welcome_service.py` takes a trusted inviter identity. |
| `GroupService`, `TreeKeyService`, and `WelcomeService` | `Client/backend/client_backend.py` constructs the group and tree services and creates groups. `Client/membership/membership_service.py` adds and removes members, rotates epochs, applies Commits, and opens Welcomes. |
| `MessageService` and `MissingSenderGeneration` | `Client/messaging/chat_service.py` encrypts outgoing entries and authenticates and decrypts archive entries. It uses the exception to defer messages across sender-generation gaps. |
| Group state codecs and protocol models | `Client/backend/client_backend.py` and `Client/membership/membership_service.py` use the epoch-zero codec. `Client/membership/membership_codec.py`, `Client/networking/api_client.py`, `Client/storage/state_store.py`, and the client invitation and chat models import protocol and state types for HTTP and SQLite. `Server/services/directory.py` constructs `PublicKeyPackage`. Keep the existing encodings when moving those imports. |
| `EPOCH_MESSAGE_LIMIT` | `Server/services/archive.py` and `Server/services/groups.py` use the shared seven-message limit for archive status, writes, and roster publication. |

The Security lifecycle, rotation, state-codec, and server API tests use the
current services directly. External test callers include
`Client/tests/test_client_backend.py`, `Client/tests/test_state_store.py`,
`Client/tests/test_membership.py`, `Server/tests/test_user_directory_and_key_packages.py`,
and `Server/tests/test_group_invitations.py`. Update those fixtures alongside
their production callers when moving the service imports.

Registration challenge signature verification lives in
`Server/services/registration.py`.
