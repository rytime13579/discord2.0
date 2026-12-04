# Python to TypeScript parity checklist

Reference implementation: the checked-in `SecurityPY/` package, renamed from `Security/`.
The TypeScript package implements the Python public Security API. The FastAPI application still imports `SecurityPY`.

## Modules and API

Paths on the left are relative to `SecurityPY/`. Paths on the right are relative to `SecurityTS/`.
Public methods list their TypeScript names and Python return types. Model fields are Python identifiers.
Use camelCase in TypeScript APIs and preserve the existing field names and bytes at protocol and persistence boundaries.

- [x] `__init__.py` → `src/index.ts`
  - Both package roots expose the façades, models and results: `AddMemberResult`, `ApplicationMessage`, `ClientSecurity`, `DecryptedMessage`, `EPOCH_MESSAGE_LIMIT`, `EncryptedMessage`, `EpochRotationResult`, `EpochSecrets`, `GeneratedKeyPackage`, `GroupPolicy`, `ManagedGroupState`, `MissingSenderGeneration`, `PrivateKeyPackage`, `Proposal`, `PublicKeyPackage`, `RatchetTree`, `RemoveMemberResult`, `SenderRatchet`, `ServerSecurity`, `SignedCommit`, `StagedCommit`, `TreeNode`, `TrustedIdentity`, `UpdatePath`, `UpdatePathNode`, `Welcome`, `WelcomeContext`, `decode_epoch_zero` (`decodeEpochZero`), and `encode_epoch_zero` (`encodeEpochZero`).
- [x] `_services/group_services/group_service.py` → `src/internal/groupServices/groupService.ts`
  - `_GroupService` → `GroupService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_create_group`, `_add_member`, `_rotate_epoch`, `_remove_member`, `_stage_remove`, `_apply_commit`, `_accept_welcome`, `_stage_add`, `_finish`, `_nodes`, `_init_secret`.
- [x] `_services/group_services/group_service_helpers/commit_codec.py` → `src/internal/groupServices/groupServiceHelpers/commitCodec.ts`
  - Internal functions: `_genesis_transcript_hash`, `_encode_context`, `_encode_body`, `_encode`.
- [x] `_services/group_services/group_service_helpers/epoch_key_schedule.py` → `src/internal/groupServices/groupServiceHelpers/epochKeySchedule.ts`
  - Internal functions: `_derive_next_seed`, `_derive_epoch_secrets`.
- [x] `_services/group_services/group_service_helpers/group_state_codec.py` → `src/internal/groupServices/groupServiceHelpers/groupStateCodec.ts`
  - `encode_epoch_zero` → `encodeEpochZero` → `bytes`
  - `decode_epoch_zero` → `decodeEpochZero` → `ManagedGroupState`
  - Internal functions: `_fixed_bytes`, `_encode_binary`, `_decode_binary`, `_unique_object`, `_fields`, `_check_scope`, `_check_genesis`, `_restore_epoch_zero`.
- [x] `_services/group_services/group_service_helpers/welcome_service.py` → `src/internal/groupServices/groupServiceHelpers/welcomeService.ts`
  - `_WelcomeInfo` → the object written by `encodeWelcomeInfo` and checked by `openWelcome`. Fields: `package_id`, `group_id`, `title`, `epoch`, `sender_leaf_index`, `leaf_index`, `signing_keys`, `leaves`, `parents`, `transcript_hash`, `seed_hash`, and `policy` for equal-member groups.
  - `_WelcomeService` → `WelcomeService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_build_welcome`, `_open_welcome`, `_restore_tree`, `_parents`, `_welcome_context`, `_encode`, `_validate_slots`.
- [x] `_services/group_services/key_services/key_package_service.py` → `src/internal/groupServices/keyServices/keyPackageService.ts`
  - Internal functions: `_generate_packages`, `_verify_package`, `_consume_package`, `_replenish_packages`.
  - `TrustedIdentity`. Fields: `credential`, `signing_public_key`.
- [x] `_services/group_services/key_services/tree_key_service.py` → `src/internal/groupServices/keyServices/treeKeyService.ts`
  - `_TreeUpdateSecrets` → `TreeUpdateSecrets` (internal). Fields: `commit_secret`, `private_tree_keys`.
  - `_BuiltUpdate` → `BuiltUpdate` (internal). Fields: `update_path`, `secrets`.
  - `_TreeKeyService` → `TreeKeyService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_derive_path_secret`, `_build_update`, `_process_updates`, `_path_steps`, `_iter_leaves`, `_expand`, `_hpke_info`.
- [x] `_services/message_services/message_service.py` → `src/internal/messageServices/messageService.ts`
  - `_RatchetStep` → the internal result of `advanceRatchet`. Fields: `messageKey`, `nonce`, `nextRatchet`.
  - `MissingSenderGeneration` extends `ValueError`.
  - `_MessageService` → `MessageService` (internal).
    - Internal methods: `_advance_ratchet`, `_encrypt`, `_decrypt`, `_decrypt_with_sender`, `_open_envelope`, `_open_sender_data`, `_open_payload`, `_ratchet`, `_sender_data`, `_require_state`, `_member_key`, `_context`, `_application_context`, `_nonce`, `_expand`.
- [x] `client.py` → `src/client.ts`
  - Internal functions: `_commit_base`.
  - `GeneratedKeyPackage`. Fields: `public_package`, `private_package`.
  - `EncryptedMessage`. Fields: `envelope`, `state`.
  - `DecryptedMessage`. Fields: `sender_leaf_index`, `plaintext`, `state`.
  - `_StagedCommit` → module-private transition storage. TypeScript exports the opaque `StagedCommit` type. Only `processCommit` creates a handle, and `mergeCommit` consumes it.
  - `ClientSecurity`.
    - `__init__` → `constructor`
    - `signing_public_key` → `signingPublicKey` → `bytes` (property)
    - `generate_key_packages` → `generateKeyPackages` → `list[GeneratedKeyPackage]`
    - `verify_key_package` → `verifyKeyPackage` → `bool`
    - `create_group` → `createGroup` → `ManagedGroupState`
    - `add_member` → `addMember` → `AddMemberResult` (async)
    - `remove_member` → `removeMember` → `RemoveMemberResult` (async)
    - `rotate_epoch` → `rotateEpoch` → `EpochRotationResult` (async)
    - `process_commit` → `processCommit` → `StagedCommit` (async)
    - `verify_removal` → `verifyRemoval` → `None`
    - `merge_commit` → `mergeCommit` → `ManagedGroupState`
    - `join_group` → `joinGroup` → `ManagedGroupState` (async)
    - `encrypt_message` → `encryptMessage` → `EncryptedMessage`
    - `decrypt_message` → `decryptMessage` → `DecryptedMessage`
    - The constructor takes a user ID, display name, and raw Ed25519 private key. Key-package generation defaults to one package.
    - Internal methods: `_user`, `_check_local_leaf`.
- [x] `models/_user.py` → `src/models/user.ts`
  - `_User` → `User` (internal). Fields: `user_id`, `display_name`, `signing_key`, `private_packages`, `groups`.
- [x] `models/group_models/add_member_result.py` → `src/models/groupModels/addMemberResult.ts`
  - `AddMemberResult`. Fields: `commit`, `welcome`, `state`.
- [x] `models/group_models/epoch_rotation_result.py` → `src/models/groupModels/epochRotationResult.ts`
  - `EpochRotationResult`. Fields: `commit`, `state`.
- [x] `models/group_models/group_state.py` → `src/models/groupModels/groupState.ts`
  - `EPOCH_MESSAGE_LIMIT = 7`.
  - `GroupState`. Fields: `group_id`, `title`, `epoch`, `own_leaf_index`, `ratchet_tree`, `_private_tree_keys`, `_epoch_secrets`, `_sender_ratchets`.
    - `epoch_secrets` → `epochSecrets` → `EpochSecrets | None` (property)
    - `private_tree_keys_snapshot` → `privateTreeKeysSnapshot` → `dict[int, X25519PrivateKey]`
    - `epoch_message_count` → `epochMessageCount` → `int` (property)
    - `rotation_due` → `rotationDue` → `bool` (property)
    - `get_sender_ratchet` → `getSenderRatchet` → `SenderRatchet | None`
    - `set_sender_ratchet` → `setSenderRatchet` → `None`
    - Internal methods: `_require_init_secret`, `_has_sender_ratchets`, `_copy_for_message`.
  - `EpochSecrets`. Fields: `init_secret`, `encryption_secret`, `sender_data_secret`, `confirmation_key`, `membership_key`.
  - `SenderRatchet`. Fields: `chain_secret`, `next_generation`.
- [x] `models/group_models/group_policy.py` → `src/models/groupModels/groupPolicy.ts`
  - `GroupPolicy` holds `legacy` or `equal-member`. Both implementations encode the same policy into the matching signed Commit context.
- [x] `models/group_models/managed_group_state.py` → `src/models/groupModels/managedGroupState.ts`
  - `ManagedGroupState` extends `GroupState`. Fields: `member_signing_keys`, `transcript_hash`, `policy`.
    - `require_active_signing_key` → `requireActiveSigningKey` → `bytes`
- [x] `models/group_models/ratchet_tree.py` → `src/models/groupModels/ratchetTree.ts`
  - `RatchetTree`.
    - `__init__` → `constructor`
    - `insert_leaf` → `insertLeaf` → `int`
    - `get_leaf` → `getLeaf` → `TreeNode`
    - `iter_leaves` → `iterLeaves` → `Iterator[TreeNode]`
    - Internal methods: `_insert_member`, `_blank_leaf`, `_print_tree`.
  - `TreeNode`. Fields: `node_index`, `public_key`, `parent`, `left`, `right`.
    - `is_leaf` → `isLeaf` → `bool`
- [x] `models/group_models/remove_member_result.py` → `src/models/groupModels/removeMemberResult.ts`
  - `RemoveMemberResult`. Fields: `commit`, `state`.
- [x] `models/key_models/key_package.py` → `src/models/keyModels/keyPackage.ts`
  - `type Credential = bytes`.
  - `PublicKeyPackage`. Fields: `package_id`, `credential`, `init_public_key`, `leaf_public_key`, `signing_public_key`, `signature`.
    - `serialize_unsigned` → `serializeUnsigned` → `bytes`
  - `PrivateKeyPackage`. Fields: `package_id`, `_init_private_key`, `_leaf_private_key`.
    - `init_private_key` → `initPrivateKey` → `X25519PrivateKey` (property)
    - `leaf_private_key` → `leafPrivateKey` → `X25519PrivateKey` (property)
- [x] `models/key_models/protocols/application_message.py` → `src/models/keyModels/protocols/applicationMessage.ts`
  - `ApplicationMessage`. Fields: `group_id`, `epoch`, `encrypted_sender_data`, `ciphertext`.
- [x] `models/key_models/protocols/commit.py` → `src/models/keyModels/protocols/commit.ts`
  - `Commit`. Fields: `group_id`, `epoch`, `sender_leaf_index`, `proposals`, `update_path`, `confirmation_tag`.
  - `SignedCommit` extends `Commit`. Fields: `signature`.
- [x] `models/key_models/protocols/proposal.py` → `src/models/keyModels/protocols/proposal.ts`
  - Internal functions: `_require_payload`.
  - `Proposal`. Fields: `group_id`, `epoch`, `sender_leaf_index`, `action`, `invitee`, `target_leaf_index`.
    - `__post_init__` validates on construction.
  - `UpdatePath`. Fields: `leaf_public_key`, `nodes`.
  - `UpdatePathNode`. Fields: `node_index`, `public_key`, `encrypted_path_secrets`.
- [x] `models/key_models/protocols/welcome.py` → `src/models/keyModels/protocols/welcome.ts`
  - `Welcome`. Fields: `package_id`, `encrypted_group_secrets`, `encrypted_group_info`.
- [x] `server.py` → `src/server.ts`
  - `ServerSecurity`.
    - `verify_key_package` → `verifyKeyPackage` → `bool`
    - TypeScript takes `(package, expectedUserId, expectedSigningKey)` as positional arguments. Verification binds the package to the exact user ID and pinned raw Ed25519 public key.

### State ownership and async operations

Both clients take a user ID, display name, and raw Ed25519 signing seed. Calls return the updated managed state for the caller to persist. Message calls first copy sender and receiver ratchets, so a failed call leaves the input state intact. The package owns neither account storage nor transport.

Membership calls that use HPKE return promises. The façade snapshots their inputs before awaiting cryptography. `processCommit` binds the verified result to the original group ID, epoch, transcript hash, local leaf index and message count. `mergeCommit` checks the current device and those binding fields, then consumes the handle synchronously. A failed merge leaves the handle available for the original matching state. Synchronous merge provides the single-use check within one JavaScript event loop, corresponding to the lock used by Python.

Public imports go through `discord2-security-ts`. Internal tree, package, and state helpers live outside the package entry point. The production source uses browser-compatible byte arrays and cryptography without Node.js imports.

## Tests

All 35 Python package cases have TypeScript counterparts, including all 15 parameterized cases. Node test fixtures create fresh devices where pytest uses fixture injection. Python's `dataclasses.replace` maps to object copies or managed-state reconstruction, and `pytest.raises` maps to `assert.throws` or `assert.rejects` for the same observable failure. The ratchet test observes derivation through a subclass instead of monkeypatching. The invalid JSON tests check that no JavaScript error cause exposes input, corresponding to Python's suppressed exception context.

- `tests/__init__.py` is the Python test package marker. The Node test runner discovers files directly.
- [x] `tests/protocol_services.py` → `tests/protocolServices.ts` for the `ProtocolGroups`, `ProtocolMessages` test adapters.

### `tests/test_client_security.py` → `tests/clientSecurity.test.ts`

- [x] `test_messages_stage_ratchets_without_advancing_supplied_state` → `messages stage ratchets without advancing supplied state`
- [x] `test_merge_commit_requires_current_state_and_consumes_transition_once` → `merge commit requires current state and consumes transition once`

### `tests/test_epoch_rotation.py` → `tests/epochRotation.test.ts`

- [x] `test_ratchet_advances_only_after_signature_verification` → `ratchet advances only after signature verification`
- [x] `test_seven_messages_rotate_and_repeat` → `seven messages rotate and repeat`
- [x] `test_early_rotation_and_replay_do_not_advance` → `early rotation and replay do not advance`
- [x] `test_membership_change_resets_count` → `membership change resets count`

### `tests/test_group_lifecycle.py` → `tests/groupLifecycle.test.ts`

- [x] `test_add_welcome_and_existing_member_commit` → `add welcome and existing member commit`
- [x] `test_ratchet_gaps_and_authentication_failures_preserve_progress` → `ratchet gaps and authentication failures preserve progress`
- [x] `test_remove_vacates_leaf_and_old_epoch_secrets_fail_authentication` → `remove vacates leaf and old epoch secrets fail authentication`
- [x] `test_exposed_identity_key_does_not_supply_group_secrets` → `exposed identity key does not supply group secrets`
- [x] `test_retained_epoch_secrets_allow_same_epoch_history_decryption` → `retained epoch secrets allow same epoch history decryption`

### `tests/test_group_state_codec.py` → `tests/groupStateCodec.test.ts`

- [x] `test_round_trip_preserves_exact_founder_state` → `round trip preserves exact founder state`
- [x] `test_restored_founder_can_add_first_member` → `restored founder can add first member`
- [x] `test_encode_rejects_sender_progress_even_at_epoch_zero` → `encode rejects sender progress even at epoch zero`
- [x] `test_encode_rejects_a_ratchet_entry_with_zero_messages` → `encode rejects a ratchet entry with zero messages`
- [x] `test_restored_founder_can_rotate_after_seven_messages` → `restored founder can rotate after seven messages`
- [x] `test_encode_rejects_inconsistent_founder_state` → `encode rejects inconsistent founder state`
- [x] `test_decode_rejects_invalid_snapshot_fields[version-2-Unsupported]` → `decode rejects invalid snapshot fields (unsupported version 2)`
- [x] `test_decode_rejects_invalid_snapshot_fields[version-True-invalid epoch-zero snapshot version]` → `decode rejects invalid snapshot fields (boolean version)`
- [x] `test_decode_rejects_invalid_snapshot_fields[epoch-1-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (nonzero epoch)`
- [x] `test_decode_rejects_invalid_snapshot_fields[epoch-False-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (boolean epoch)`
- [x] `test_decode_rejects_invalid_snapshot_fields[own_leaf_index-1-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (nonzero founder leaf)`
- [x] `test_decode_rejects_invalid_snapshot_fields[group_id-7-Invalid group ID or title]` → `decode rejects invalid snapshot fields (numeric group ID)`
- [x] `test_decode_rejects_invalid_snapshot_fields[title-tampered title-transcript hash mismatch]` → `decode rejects invalid snapshot fields (tampered title)`
- [x] `test_decode_rejects_invalid_snapshot_fields[leaf_private_key-invalid base64!-Invalid binary]` → `decode rejects invalid snapshot fields (invalid base64 leaf key)`
- [x] `test_decode_rejects_invalid_snapshot_fields[founder_signing_public_key-AA==-Invalid binary]` → `decode rejects invalid snapshot fields (short signing key)`
- [x] `test_decode_rejects_invalid_snapshot_fields[transcript_hash-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=-transcript hash mismatch]` → `decode rejects invalid snapshot fields (incorrect 32-byte transcript hash)`
- [x] `test_decode_rejects_invalid_snapshot_fields[epoch_secrets-value10-Invalid fields]` → `decode rejects invalid snapshot fields (incomplete epoch secrets)`
- [x] `test_decode_rejects_invalid_snapshot_fields[sender_ratchets-value11-Invalid fields]` → `decode rejects invalid snapshot fields (unexpected sender ratchet field)`
- [x] `test_decode_rejects_missing_field_and_invalid_epoch_secret` → `decode rejects missing field and invalid epoch secret`
- [x] `test_invalid_json_does_not_leak_input[\xff]` → `invalid json does not leak input (invalid UTF-8 byte)`
- [x] `test_invalid_json_does_not_leak_input[not JSON]` → `invalid json does not leak input (non-JSON text)`
- [x] `test_invalid_json_does_not_leak_input[{"version":1,"version":1}]` → `invalid json does not leak input (duplicate version key)`
- [x] `test_decode_rejects_another_accounts_signing_key` → `decode rejects another accounts signing key`

### `tests/test_server_security.py` → `tests/serverSecurity.test.ts`

- [x] `test_verify_key_package_binds_exact_user_id_and_pinned_signing_key` → `verify key package binds exact user id and pinned signing key`

## Run the baseline

The [TypeScript API guide](README.md) includes import examples and the browser build and smoke check.

From `SecurityTS/` with Node.js 22.18 or newer:

```sh
npm ci
npx tsc --noEmit --pretty false
npm test
npm run test:interop
npm run typecheck:browser
```

TypeScript checks the source and test files. `npm test` uses the [Node test runner](https://nodejs.org/api/test.html) with [native TypeScript type stripping](https://nodejs.org/api/typescript.html#type-stripping).

The interop test starts the Python peer using `python` on the path. To use another interpreter, set `SECURITY_INTEROP_PYTHON` to the Python executable in the repository's test environment. The test uses fresh test-owned identities, Python's existing membership artifact codecs, and both public API façades. It checks KeyPackage verification and Add Commit and Welcome processing in both directions, exchanges messages before and after a seven-message rotation and a removal, and confirms the removed member cannot authenticate the new epoch's message.

## Wire compatibility

- Canonical JSON uses Python's ASCII escaping, compact separators, and lexicographic key order, including numeric-looking object keys. The epoch-zero decoder rejects duplicate keys, malformed UTF-8, noncanonical base64 and float tokens in integer fields.
- Key packages sign five length-prefixed fields with unsigned 32-bit big-endian lengths. Tree HPKE node indices and message sender/generation fields are also unsigned 32-bit big-endian values. Protocol counters represented as TypeScript numbers are restricted to safe integers, while Python integers can exceed that range.
- Ed25519 uses raw 32-byte seeds and public keys, and 64-byte signatures. X25519 uses raw 32-byte keys. Generated X25519 private keys are clamped to match Python's generated representation, while loaded raw keys round-trip unchanged. The key-package verifier also checks canonical public encodings and rejects unusable keys. The TypeScript dependencies use RFC 8032 Ed25519 verification rather than the optional ZIP 215 mode. [Noble Curves](https://github.com/paulmillr/noble-curves)
- The epoch transition uses HKDF with SHA-256. The epoch, tree and application keys use HKDF-Expand with SHA-256 and their respective domain labels. Application envelopes use AES-128-GCM with its 16-byte tag, the derived nonce XORed with the 12-byte reuse guard, and the existing AAD. [Noble Hashes](https://github.com/paulmillr/noble-hashes) · [Noble Ciphers](https://github.com/paulmillr/noble-ciphers)
- HPKE uses base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-128-GCM (suite IDs `0x0020/0x0001/0x0001`). The wire value is the 32-byte encapsulated key followed by ciphertext and tag. Browser HPKE uses Web Crypto and returns a Promise. Await tree, Welcome, and group operations before mutating their inputs. The message ratchet operations are synchronous. [hpke-js](https://github.com/dajiaji/hpke-js)
- Python dataclasses with no methods can be TypeScript interfaces. Bytes are `Uint8Array` values, and key maps use `Map`. Callers should treat bytes as immutable. The signed Welcome reader matches Python's JSON byte-encoding detection and requires string group ID and title fields, as emitted by the Python writer.

### Cross-language vectors

`tests/vectors.json` is generated by Python with synthetic keys only. The tests directly compare the package bytes and signature, genesis and Commit encodings, epoch snapshot, epoch and tree key schedules, and the Welcome body and signature. The application vector fixes the reuse guard and checks the header, AAD, signature, encrypted metadata, and ciphertext. HPKE, Welcome, and tree path ciphertext retain fresh encapsulation randomness. The TypeScript tests open and verify the committed Python samples.

Run these commands from the repository root to regenerate the fixtures and check the reverse direction. The second command uses fresh TypeScript randomness. Python verifies the HPKE ciphertext and opens the Welcome, application message, and update path.

```sh
python -m SecurityTS.tests.generate_vectors --write
node SecurityTS/tests/emitInterop.ts | python -m SecurityTS.tests.generate_vectors --verify-typescript
```
