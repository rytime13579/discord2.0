# Python to TypeScript parity checklist

Reference implementation: the checked-in `SecurityPY/` package, renamed from `Security/`.
An unchecked item is planned work. The TypeScript entry point and its import smoke test are ready.

## Modules and API

Paths on the left are relative to `SecurityPY/`. Paths on the right are relative to `SecurityTS/`.
Public methods list their proposed TypeScript names and Python return types. Model fields are Python identifiers.
Use camelCase in TypeScript APIs and preserve the existing field names and bytes at protocol and persistence boundaries.

- [ ] `__init__.py` → `src/index.ts`
  - Package exports: `AddMemberResult`, `ApplicationMessage`, `ClientSecurity`, `DecryptedMessage`, `EPOCH_MESSAGE_LIMIT`, `EncryptedMessage`, `EpochRotationResult`, `EpochSecrets`, `GeneratedKeyPackage`, `ManagedGroupState`, `MissingSenderGeneration`, `PrivateKeyPackage`, `Proposal`, `PublicKeyPackage`, `RatchetTree`, `RemoveMemberResult`, `SenderRatchet`, `ServerSecurity`, `SignedCommit`, `StagedCommit`, `TreeNode`, `TrustedIdentity`, `UpdatePath`, `UpdatePathNode`, `Welcome`, `decode_epoch_zero`, `encode_epoch_zero`.
- [ ] `_services/group_services/group_service.py` → `src/internal/groupServices/groupService.ts`
  - `_GroupService` → `GroupService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_create_group`, `_add_member`, `_rotate_epoch`, `_remove_member`, `_stage_remove`, `_apply_commit`, `_accept_welcome`, `_stage_add`, `_finish`, `_nodes`, `_init_secret`.
- [ ] `_services/group_services/group_service_helpers/commit_codec.py` → `src/internal/groupServices/groupServiceHelpers/commitCodec.ts`
  - Internal functions: `_genesis_transcript_hash`, `_encode_context`, `_encode_body`, `_encode`.
- [ ] `_services/group_services/group_service_helpers/epoch_key_schedule.py` → `src/internal/groupServices/groupServiceHelpers/epochKeySchedule.ts`
  - Internal functions: `_derive_next_seed`, `_derive_epoch_secrets`.
- [ ] `_services/group_services/group_service_helpers/group_state_codec.py` → `src/internal/groupServices/groupServiceHelpers/groupStateCodec.ts`
  - `encode_epoch_zero` → `encodeEpochZero` → `bytes`
  - `decode_epoch_zero` → `decodeEpochZero` → `ManagedGroupState`
  - Internal functions: `_fixed_bytes`, `_encode_binary`, `_decode_binary`, `_unique_object`, `_fields`, `_check_scope`, `_check_genesis`, `_restore_epoch_zero`.
- [ ] `_services/group_services/group_service_helpers/welcome_service.py` → `src/internal/groupServices/groupServiceHelpers/welcomeService.ts`
  - `_WelcomeInfo` → `WelcomeInfo` (internal) extends `TypedDict`. Fields: `package_id`, `group_id`, `title`, `epoch`, `sender_leaf_index`, `leaf_index`, `signing_keys`, `leaves`, `parents`, `transcript_hash`, `seed_hash`.
  - `_WelcomeService` → `WelcomeService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_build_welcome`, `_open_welcome`, `_restore_tree`, `_parents`, `_welcome_context`, `_encode`, `_validate_slots`.
- [ ] `_services/group_services/key_services/key_package_service.py` → `src/internal/groupServices/keyServices/keyPackageService.ts`
  - Internal functions: `_generate_packages`, `_verify_package`, `_consume_package`, `_replenish_packages`.
  - `TrustedIdentity`. Fields: `credential`, `signing_public_key`.
- [ ] `_services/group_services/key_services/tree_key_service.py` → `src/internal/groupServices/keyServices/treeKeyService.ts`
  - `_TreeUpdateSecrets` → `TreeUpdateSecrets` (internal). Fields: `commit_secret`, `private_tree_keys`.
  - `_BuiltUpdate` → `BuiltUpdate` (internal). Fields: `update_path`, `secrets`.
  - `_TreeKeyService` → `TreeKeyService` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_derive_path_secret`, `_build_update`, `_process_updates`, `_path_steps`, `_iter_leaves`, `_expand`, `_hpke_info`.
- [ ] `_services/message_services/message_service.py` → `src/internal/messageServices/messageService.ts`
  - `_RatchetStep` → `RatchetStep` (internal). Fields: `message_key`, `nonce`, `next_ratchet`.
  - `MissingSenderGeneration` extends `ValueError`.
  - `_MessageService` → `MessageService` (internal).
    - Internal methods: `_advance_ratchet`, `_encrypt`, `_decrypt`, `_decrypt_with_sender`, `_open_envelope`, `_open_sender_data`, `_open_payload`, `_ratchet`, `_sender_data`, `_require_state`, `_member_key`, `_context`, `_application_context`, `_nonce`, `_expand`.
- [ ] `client.py` → `src/client.ts`
  - Internal functions: `_commit_base`.
  - `GeneratedKeyPackage`. Fields: `public_package`, `private_package`.
  - `EncryptedMessage`. Fields: `envelope`, `state`.
  - `DecryptedMessage`. Fields: `sender_leaf_index`, `plaintext`, `state`.
  - `_StagedCommit` → `StagedCommit` (internal).
    - `__init__` → `constructor`
    - Internal methods: `_consume`.
  - `type StagedCommit = _StagedCommit`.
  - `ClientSecurity`.
    - `__init__` → `constructor`
    - `signing_public_key` → `signingPublicKey` → `bytes` (property)
    - `generate_key_packages` → `generateKeyPackages` → `list[GeneratedKeyPackage]`
    - `verify_key_package` → `verifyKeyPackage` → `bool`
    - `create_group` → `createGroup` → `ManagedGroupState`
    - `add_member` → `addMember` → `AddMemberResult`
    - `remove_member` → `removeMember` → `RemoveMemberResult`
    - `rotate_epoch` → `rotateEpoch` → `EpochRotationResult`
    - `process_commit` → `processCommit` → `StagedCommit`
    - `merge_commit` → `mergeCommit` → `ManagedGroupState`
    - `join_group` → `joinGroup` → `ManagedGroupState`
    - `encrypt_message` → `encryptMessage` → `EncryptedMessage`
    - `decrypt_message` → `decryptMessage` → `DecryptedMessage`
    - The constructor takes a user ID, display name, and raw Ed25519 private key. Key-package generation defaults to one package.
    - Internal methods: `_user`, `_check_local_leaf`.
- [ ] `models/_user.py` → `src/models/user.ts`
  - `_User` → `User` (internal). Fields: `user_id`, `display_name`, `signing_key`, `private_packages`, `groups`.
- [ ] `models/group_models/add_member_result.py` → `src/models/groupModels/addMemberResult.ts`
  - `AddMemberResult`. Fields: `commit`, `welcome`, `state`.
- [ ] `models/group_models/epoch_rotation_result.py` → `src/models/groupModels/epochRotationResult.ts`
  - `EpochRotationResult`. Fields: `commit`, `state`.
- [ ] `models/group_models/group_state.py` → `src/models/groupModels/groupState.ts`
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
- [ ] `models/group_models/managed_group_state.py` → `src/models/groupModels/managedGroupState.ts`
  - `ManagedGroupState` extends `GroupState`. Fields: `member_signing_keys`, `transcript_hash`.
    - `require_active_signing_key` → `requireActiveSigningKey` → `bytes`
- [ ] `models/group_models/ratchet_tree.py` → `src/models/groupModels/ratchetTree.ts`
  - `RatchetTree`.
    - `__init__` → `constructor`
    - `insert_leaf` → `insertLeaf` → `int`
    - `get_leaf` → `getLeaf` → `TreeNode`
    - `iter_leaves` → `iterLeaves` → `Iterator[TreeNode]`
    - Internal methods: `_insert_member`, `_blank_leaf`, `_print_tree`.
  - `TreeNode`. Fields: `node_index`, `public_key`, `parent`, `left`, `right`.
    - `is_leaf` → `isLeaf` → `bool`
- [ ] `models/group_models/remove_member_result.py` → `src/models/groupModels/removeMemberResult.ts`
  - `RemoveMemberResult`. Fields: `commit`, `state`.
- [ ] `models/key_models/key_package.py` → `src/models/keyModels/keyPackage.ts`
  - `type Credential = bytes`.
  - `PublicKeyPackage`. Fields: `package_id`, `credential`, `init_public_key`, `leaf_public_key`, `signing_public_key`, `signature`.
    - `serialize_unsigned` → `serializeUnsigned` → `bytes`
  - `PrivateKeyPackage`. Fields: `package_id`, `_init_private_key`, `_leaf_private_key`.
    - `init_private_key` → `initPrivateKey` → `X25519PrivateKey` (property)
    - `leaf_private_key` → `leafPrivateKey` → `X25519PrivateKey` (property)
- [ ] `models/key_models/protocols/application_message.py` → `src/models/keyModels/protocols/applicationMessage.ts`
  - `ApplicationMessage`. Fields: `group_id`, `epoch`, `encrypted_sender_data`, `ciphertext`.
- [ ] `models/key_models/protocols/commit.py` → `src/models/keyModels/protocols/commit.ts`
  - `Commit`. Fields: `group_id`, `epoch`, `sender_leaf_index`, `proposals`, `update_path`, `confirmation_tag`.
  - `SignedCommit` extends `Commit`. Fields: `signature`.
- [ ] `models/key_models/protocols/proposal.py` → `src/models/keyModels/protocols/proposal.ts`
  - Internal functions: `_require_payload`.
  - `Proposal`. Fields: `group_id`, `epoch`, `sender_leaf_index`, `action`, `invitee`, `target_leaf_index`.
    - `__post_init__` validates on construction.
  - `UpdatePath`. Fields: `leaf_public_key`, `nodes`.
  - `UpdatePathNode`. Fields: `node_index`, `public_key`, `encrypted_path_secrets`.
- [ ] `models/key_models/protocols/welcome.py` → `src/models/keyModels/protocols/welcome.ts`
  - `Welcome`. Fields: `package_id`, `encrypted_group_secrets`, `encrypted_group_info`.
- [ ] `server.py` → `src/server.ts`
  - `ServerSecurity`.
    - `verify_key_package` → `verifyKeyPackage` → `bool`
    - Verification binds the package to the exact user ID and pinned raw Ed25519 public key.

## Tests

The inventory contains all 35 collected package cases. Each planned case retains the corresponding Python assertions.

- `tests/__init__.py` is the Python test package marker. The Node test runner discovers files directly.
- [ ] `tests/protocol_services.py` → `tests/protocolServices.ts` for the `ProtocolGroups`, `ProtocolMessages` test adapters.

### `tests/test_client_security.py` → `tests/clientSecurity.test.ts`

- [ ] `test_messages_stage_ratchets_without_advancing_supplied_state` → `messages stage ratchets without advancing supplied state`
- [ ] `test_merge_commit_requires_current_state_and_consumes_transition_once` → `merge commit requires current state and consumes transition once`

### `tests/test_epoch_rotation.py` → `tests/epochRotation.test.ts`

- [ ] `test_ratchet_advances_only_after_signature_verification` → `ratchet advances only after signature verification`
- [ ] `test_seven_messages_rotate_and_repeat` → `seven messages rotate and repeat`
- [ ] `test_early_rotation_and_replay_do_not_advance` → `early rotation and replay do not advance`
- [ ] `test_membership_change_resets_count` → `membership change resets count`

### `tests/test_group_lifecycle.py` → `tests/groupLifecycle.test.ts`

- [ ] `test_add_welcome_and_existing_member_commit` → `add welcome and existing member commit`
- [ ] `test_ratchet_gaps_and_authentication_failures_preserve_progress` → `ratchet gaps and authentication failures preserve progress`
- [ ] `test_remove_vacates_leaf_and_old_epoch_secrets_fail_authentication` → `remove vacates leaf and old epoch secrets fail authentication`
- [ ] `test_exposed_identity_key_does_not_supply_group_secrets` → `exposed identity key does not supply group secrets`
- [ ] `test_retained_epoch_secrets_allow_same_epoch_history_decryption` → `retained epoch secrets allow same epoch history decryption`

### `tests/test_group_state_codec.py` → `tests/groupStateCodec.test.ts`

- [ ] `test_round_trip_preserves_exact_founder_state` → `round trip preserves exact founder state`
- [ ] `test_restored_founder_can_add_first_member` → `restored founder can add first member`
- [ ] `test_encode_rejects_sender_progress_even_at_epoch_zero` → `encode rejects sender progress even at epoch zero`
- [ ] `test_encode_rejects_a_ratchet_entry_with_zero_messages` → `encode rejects a ratchet entry with zero messages`
- [ ] `test_restored_founder_can_rotate_after_seven_messages` → `restored founder can rotate after seven messages`
- [ ] `test_encode_rejects_inconsistent_founder_state` → `encode rejects inconsistent founder state`
- [ ] `test_decode_rejects_invalid_snapshot_fields[version-2-Unsupported]` → `decode rejects invalid snapshot fields (unsupported version 2)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[version-True-invalid epoch-zero snapshot version]` → `decode rejects invalid snapshot fields (boolean version)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[epoch-1-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (nonzero epoch)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[epoch-False-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (boolean epoch)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[own_leaf_index-1-founder at leaf 0 in epoch 0]` → `decode rejects invalid snapshot fields (nonzero founder leaf)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[group_id-7-Invalid group ID or title]` → `decode rejects invalid snapshot fields (numeric group ID)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[title-tampered title-transcript hash mismatch]` → `decode rejects invalid snapshot fields (tampered title)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[leaf_private_key-invalid base64!-Invalid binary]` → `decode rejects invalid snapshot fields (invalid base64 leaf key)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[founder_signing_public_key-AA==-Invalid binary]` → `decode rejects invalid snapshot fields (short signing key)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[transcript_hash-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=-transcript hash mismatch]` → `decode rejects invalid snapshot fields (incorrect 32-byte transcript hash)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[epoch_secrets-value10-Invalid fields]` → `decode rejects invalid snapshot fields (incomplete epoch secrets)`
- [ ] `test_decode_rejects_invalid_snapshot_fields[sender_ratchets-value11-Invalid fields]` → `decode rejects invalid snapshot fields (unexpected sender ratchet field)`
- [ ] `test_decode_rejects_missing_field_and_invalid_epoch_secret` → `decode rejects missing field and invalid epoch secret`
- [ ] `test_invalid_json_does_not_leak_input[\xff]` → `invalid json does not leak input (invalid UTF-8 byte)`
- [ ] `test_invalid_json_does_not_leak_input[not JSON]` → `invalid json does not leak input (non-JSON text)`
- [ ] `test_invalid_json_does_not_leak_input[{"version":1,"version":1}]` → `invalid json does not leak input (duplicate version key)`
- [ ] `test_decode_rejects_another_accounts_signing_key` → `decode rejects another accounts signing key`

### `tests/test_server_security.py` → `tests/serverSecurity.test.ts`

- [ ] `test_verify_key_package_binds_exact_user_id_and_pinned_signing_key` → `verify key package binds exact user id and pinned signing key`

## Run the baseline

From `SecurityTS/` with Node.js 22.18 or newer:

```sh
npm ci
npx tsc --noEmit --pretty false
npm test
```

TypeScript checks the source and test files. `npm test` uses the [Node test runner](https://nodejs.org/api/test.html) with [native TypeScript type stripping](https://nodejs.org/api/typescript.html#type-stripping).
The only runnable TypeScript test at this milestone loads `src/index.ts`.
