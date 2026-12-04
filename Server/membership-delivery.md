# Durable membership delivery

These endpoints authenticate a device through a browser session or a bearer credential.

## Group policy and publication

Create a group with `PUT /api/groups/{group_id}`. Send `group_name`,
`policy` set to `equal-member`, and the creator's initial public leaf key
as Base64 in `founder_leaf_public_key`. The policy is part of the
authenticated group transcript and Welcome. Existing groups keep their
recorded policy and verification format. The creator ID remains historical
metadata after the creator's device leaves.

An active, unrevoked device in an equal-member group can publish an Add,
Remove, or Rotate to `PUT /api/groups/{group_id}/epochs/{epoch}`. The path
names the next epoch. Supply `member_user_ids`, `previous_message_count`,
and `membership` with the full `leaf_user_ids` array and durable
`deliveries`. Include the claimed `invitation_id` for an Add. An account
invitation can be accepted once by an eligible enrolled browser. Acceptance
records that browser and its signed key package together. The issuing device
publishes the Add, and the accepting browser uses its signing key to verify
the Welcome.

An Add appends a leaf. A Remove leaves a null slot and keeps every continuing
device at its existing index. A device can remove a different device,
including the creator's. Removal excludes the target from new epoch key
material. Rotation preserves the leaf array. Each base-epoch device
receives a delivery containing the same signed Commit, with kind `commit`,
`removed`, or `rotation` as appropriate. An added device receives a
`welcome` bound to its key package. The server validates the publisher,
signature, group, base epoch, action, and roster change before accepting
an equal-member publication. Clients independently verify the protocol
artifacts before applying them.

Any active member can change who receives future messages. Membership
removal operates on individual device leaves. Account-wide removal,
self-removal, and closing a group through removal of its last leaf are
outside this protocol.

The roster, deliveries, and invitation completion commit together. Repeating
the same request returns the saved epoch even after recipients have
acknowledged it. Competing publication requests receive HTTP 409.
Historical legacy groups retain their existing roster-only and durable
publication formats. For older roster-only epochs, the server reconstructs
leaf positions from the recorded membership transitions.

## Replay and acknowledge

`GET /api/membership-inbox` returns pending deliveries for the authenticated
recipient in group and epoch order. Each entry includes the delivery's ID,
recipient, kind, and Base64 payload, plus `group_id`, `group_name`,
`founder_user_id`, `epoch`, `leaf_user_ids`, and nullable
`invitation_id` and `package_id`. The package ID is present for a Welcome.
Equal-member inbox entries identify the authenticated `committer_user_id`.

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

An equal-member browser verifies its active state and durably processes
all seven accepted archive entries before posting its Base64
`transcript_hash` to `/api/groups/{group_id}/epochs/{epoch}/rotation`.
The path identifies the base epoch. PostgreSQL checks current membership,
revocation, the transcript, and the accepted count under the group lock.

The server ranks connected devices by their continuous authenticated
WebSocket start time, then by device ID. Overlapping tabs count as one device.
The oldest device has a three-second turn, even if it is still catching up.
Losing authenticated presence or timing out advances the turn. A ready
browser can rotate over HTTP when no eligible live connection can take
the turn. The response supplies a `token` for the selected ready browser.
A null token means the browser should check again after `retry_after_ms`.
Presence changes also wake live
clients through the existing WebSocket sync hint.

Publish a signed Rotate with the returned UUID as `rotation_token`. The
token applies to that browser and base epoch. A lost turn returns HTTP 409
with `X-Archive-Rejection: rotation-turn`. Save the token with the staged
publication so an exact retry can recover a committed rotation after a lost
response. Use the identical leaf roster, including vacant slots. All rotation
deliveries carry the same signed Commit. The inbox and new epoch commit
atomically. Legacy groups use their existing founder rotation path.

An Add, Remove, or rotation can win the next epoch. The first publication
accepted under the group lock determines the transition. A conflicting
publication for that epoch receives 409. A client with a staged operation
replays it before attempting another transition. A member waiting for the
epoch to advance keeps its pending send and can retry once it syncs.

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

Browser publications include the publisher's copy of the signed Commit
and the count of messages the publisher drained. PostgreSQL checks the count under
the lock used for uploads. `GET /api/groups/{group_id}/epochs/{epoch}/messages`
returns the accepted count and the ordered encrypted envelopes in a single
snapshot. Access follows the requested epoch's roster. A removed member can
finish its last entitled epoch. Equal-member groups send it the authenticated
Remove Commit. Legacy groups send an empty removal notice. A newly enrolled
device begins at its Welcome.

Each device acknowledges its membership deliveries in epoch order after
persisting its updated state in IndexedDB. The closing delivery records which
devices have advanced. The prior epoch's recorded roster determines who must
acknowledge. The server prunes the batch's envelopes and
Commit payloads after all eligible members have acknowledged. It keeps IDs,
ordering metadata, and digests so exact upload and publication retries still
succeed. A pruned batch returns HTTP 410 to an entitled caller.

Sign-out and session expiry leave retention eligibility intact. Explicit
revocation releases the device's obligations and pauses uploads until a
Remove Commit from an authorized device excludes the revoked leaf. The archive's retention
policy leaves personal history in the client's local database.
