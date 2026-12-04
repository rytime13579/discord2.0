# Durable membership delivery

All three endpoints require the account's bearer token.

## Publish an Add or Remove

The founder sends `PUT /api/groups/{group_id}/epochs/{epoch}` with
`member_user_ids` for the next consecutive epoch. An Add also supplies the
claimed `invitation_id`. For durable delivery, include:

```json
{
  "member_user_ids": ["alice", "bob"],
  "invitation_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "membership": {
    "leaf_user_ids": ["alice", "bob"],
    "deliveries": [
      {
        "delivery_id": "199efcec-c3e2-4533-8567-fde4f74a3dbe",
        "recipient_user_id": "bob",
        "kind": "welcome",
        "payload": "<standard Base64 of the encrypted Welcome artifact>"
      }
    ]
  }
}
```

A durable publication adds or removes one member. Leaf zero is the founder.
An Add appends a leaf. A Remove leaves a null slot and omits the invitation
ID. Continuing members other than the founder each receive a `commit`.
The joining member receives a `welcome`. The removed member receives a
`removed` notice with an empty payload. The server enforces these recipient
sets. Clients verify and apply the signed Commit or encrypted Welcome with
`SecurityPY`. Private snapshots and unencrypted epoch secrets stay in SQLite.

The roster, deliveries, and invitation completion commit together. Repeating
the same request returns the saved epoch even after recipients have
acknowledged it. Reusing an epoch with different contents or reusing a
delivery ID for another publication returns 409. Legacy roster-only updates remain available before a group publishes durable
deliveries. At the archive limit, a same-roster publication requires durable
rotation delivery. For older roster-only epochs, the server reconstructs
leaf positions from the recorded membership transitions.

## Replay and acknowledge

`GET /api/membership-inbox` returns pending deliveries for the authenticated
recipient in group and epoch order. Each entry includes the delivery's ID,
recipient, kind, and Base64 payload, plus `group_id`, `group_name`,
`founder_user_id`, `epoch`, `leaf_user_ids`, and nullable
`invitation_id` and `package_id`. The package ID is present for a Welcome.

Clients defer deliveries with missing prerequisites. Once a client saves
the applied state and delivery receipt in one local transaction,
`PUT /api/membership-inbox/{delivery_id}/ack` returns 204. Repeating the
acknowledgment returns 204. Another recipient gets 404. A delivery stays
pending until acknowledgment. The server retains acknowledged records to
check exact publication retries.

## Archive ordering and rotation

The group row lock serializes new archive writes and epoch publication.
Seven accepted IDs in one epoch close its remaining upload slots. An exact
authorized replay returns the original receipt even after the epoch advances.
A new upload gets HTTP 409 with `X-Archive-Rejection: epoch-full` while the
epoch awaits publication, or `epoch-closed` once a later epoch is active.
Other conflicts, such as changing a previously accepted message, have no
archive rejection header.

`GET /api/groups/{group_id}/messages/status?epoch=N` returns the active
epoch, the requested epoch, its accepted count, and the limit. Omit the
query parameter to inspect the active epoch. Status and archive reads
require current membership and membership in each returned epoch. An
older archive with more than seven messages remains readable in its
original transcript order. Rotation can proceed after draining all of them.

The founder syncs the archive and stages one signed rotation once all
accepted entries are accounted for. Publish it through the existing epoch
endpoint. Supply the identical leaf roster, including any vacant slots,
and one `rotation` delivery per continuing member other than the founder.
A solo founder includes a delivery to itself so the publication can be
replayed and verified after a lost response. All rotation deliveries carry
the same signed Commit. The inbox and new epoch commit atomically.

An Add, Remove, or rotation can win the next epoch. The first publication
accepted under the group lock determines the transition. A conflicting
publication for that epoch receives 409. A client with a staged operation
replays it before attempting another transition. A member waiting for the
founder keeps its pending send and can retry once the founder syncs.

## Client catch-up and outbox recovery

Before applying a Commit or rotation, the client compares the closed
epoch’s accepted count to the number of locally committed entries and
drains the archive while that epoch’s ratchets are still available. Missing
messages or Commit deliveries defer the dependent transition. Once the
new epoch and delivery receipt are committed in SQLite, the former epoch’s
ratchet snapshot is removed in the same transaction. A removed member’s
secrets are dropped when its removal notice is applied because archive
authorization has ended. Confirmed history stays in SQLite.

`retry_chat(group_id, message_id)` submits the original saved envelope.
`recover_chat(group_id, message_id)` also starts with an exact retry. Only
an explicit closed-epoch rejection allows it to encrypt the plaintext
again, and only after a newer epoch has been applied. Recovery allocates
a fresh ID and links it to the closed attempt. The visible history shows
the newest linked attempt once.

SQLite upgrades to schema version 6 on open.

## Browser delivery retention

Browser-founded publications include the founder's copy of the signed Commit
and the count of messages the founder drained. PostgreSQL checks the count under
the lock used for uploads. `GET /api/groups/{group_id}/epochs/{epoch}/messages`
returns the accepted count and the ordered encrypted envelopes in a single
snapshot. Access follows the requested epoch's roster. A removed member can
finish its last entitled epoch and gets an empty removal payload for the
transition. A newly enrolled device begins at its Welcome.

Each device acknowledges its membership deliveries in epoch order after
persisting its updated state in IndexedDB. The closing delivery records which
devices have advanced. The prior epoch's recorded roster determines who must
acknowledge, including the founder. The server prunes the batch's envelopes and
Commit payloads after all eligible members have acknowledged. It keeps IDs,
ordering metadata, and digests so exact upload and publication retries still
succeed. A pruned batch returns HTTP 410 to an entitled caller.

Sign-out and session expiry leave retention eligibility intact. Explicit
revocation releases the device's obligations and pauses uploads until a
founder-issued Remove Commit excludes the device. The archive's retention
policy leaves personal history in the client's local database.
