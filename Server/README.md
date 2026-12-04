# Chat server

Start the PostgreSQL database, Alembic migration service, and FastAPI server
with `docker compose up --build -d --wait` from the repository root. Follow
the [root setup instructions](../README.md#start-the-server) to set the database
passwords. The API and PostgreSQL ports are published on loopback by default.
The migration service applies all revisions through Alembic head.

To allow new accounts, set `SERVER_PUBLIC_SIGNUP_ENABLED=true` in `.env`.
Set it to `false` to close signup and apply the change with
`docker compose up -d api`. Existing accounts use their stored credentials.
Use HTTPS for signup and bearer-token requests over a network.

Swagger UI lives at `http://127.0.0.1:8000/docs`. Use **Authorize** with an
issued bearer token. `PUT /api/users/{user_id}` updates the caller's profile.
`GET /api/users` includes peer addresses and registered signing keys.

## Browser accounts

Set `SERVER_BROWSER_ORIGIN` to the browser app's exact origin to enable browser sessions. The browser and API should share an HTTPS origin outside loopback. Under `/api/browser`, password signup and sign-in issue an opaque, HttpOnly, Secure, SameSite=Strict cookie. The server verifies the configured Origin and a custom request header for browser writes, including cookie-authenticated group and membership calls. Session renewal rotates the cookie and retains its device binding. Sign-out invalidates the session, and device revocation blocks sessions bound to that device.

A password account can own multiple browser devices. Enrollment requires an Ed25519 signature over a session-specific challenge. Each device gets a separate protocol user ID, signing key, key package, and group leaf when admitted. The Alembic migration adds accounts, devices, and sessions while preserving existing desktop users, bearer credentials, roster IDs, and delivery acknowledgements. Revocation blocks API access right away. A group's founder still needs to remove the revoked leaf to replace the group's epoch secrets.

## Invite a member

1. The founder sends `POST /api/groups/{group_id}/invitations` with
   `{"invitee_user_id": "bob"}`. Equivalent retries return the active invitation.
2. Bob polls `GET /api/invitations?direction=incoming&status=pending`. He sends
   `PUT /api/invitations/{invitation_id}/decision` with `{"decision": "decline"}`
   or with `"decision": "accept"` and a fresh signed `key_package`.
3. The founder polls outgoing `accepted` and `claimed` invitations separately,
   then calls `POST /api/invitations/{invitation_id}/claim`. Retries return the
   same package. Clients exchange their signed Commit and encrypted Welcome.
4. The founder publishes the full roster using
   `PUT /api/groups/{group_id}/epochs/{epoch}` with `invitation_id` and
   `member_user_ids`. Each epoch can add one invited member. The server commits
   the roster and marks the invitation completed in the same transaction.
   Retry with the same invitation ID and roster. Rotations and removals
   require only the roster.

A founder can create 20 new invitations per rolling minute across all groups.
Equivalent retries do not use that quota. Pending and accepted invitations
expire after 24 hours. Claimed invitations remain resumable past that deadline.
A package bound to an expired invitation stays reserved to that invitation.
Legacy package-claim records remain in PostgreSQL.

## Registration protocol

A challenge expires after five minutes. Sign a concatenation of
four-byte unsigned big-endian length-prefixed fields in this order:

1. UTF-8 string `6200 registration v1`
2. Canonical lowercase hyphenated challenge UUID text in UTF-8
3. Raw nonce bytes decoded from `challenge_b64`
4. User ID in UTF-8, using the submitted spelling and whitespace
5. Display name in UTF-8, with surrounding whitespace stripped
6. WebSocket URL in UTF-8, using the submitted text
7. Raw 32-byte Ed25519 public key

Send canonical standard Base64 for the public key and the 64-byte Ed25519
signature, including padding. User IDs and display names can contain up to
255 characters and exclude NUL. The listener URL can contain up to 2048
characters and excludes whitespace and ASCII controls. Preserve the exact
issued bearer token. The database digest is SHA-256 of that token's UTF-8
bytes without trimming.

The single-worker API tracks rate limits in memory using the TCP peer
address. Compose disables proxy header processing, so forwarded headers
cannot change the limiter key. The limits are 20 challenge requests and 10
registration requests per peer per 60-second window. Each endpoint keeps
at most 4096 active peer windows. At capacity, new peers wait for a window
to expire. Clients reaching the API through a shared proxy share its limit.

Run the cleanup command periodically to remove expired challenges:

    docker compose run --rm --no-deps --volume "./Server/tools:/app/Server/tools:ro" api python -m Server.tools.prune_registration_challenges

Run `python run_all_tests.py` from the repository root to exercise the API,
including migrations and concurrency on a disposable PostgreSQL database.
See [durable membership delivery](membership-delivery.md) for archive and
membership ordering.
