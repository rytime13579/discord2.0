# BrowserClient

The browser client supports password accounts, device enrollment, and encrypted group chat. It keeps signing keys, private group state, pending sends, and personal message history in IndexedDB. The chat service uses the public SecurityTS API.

## Run the browser client

Start the [HTTPS Compose stack](../README.md#start-the-https-stack) and open its public origin. For loopback, trust the local CA as described in the root setup instructions. Browser sessions use a host-only Secure cookie and expire after seven days by default. Set `SERVER_BROWSER_SESSION_SECONDS` on FastAPI to choose a shorter lifetime.

For frontend development, install locked dependencies with `npm ci` and use `npm run dev` from this directory. Set `BROWSER_CLIENT_API_URL` to a separately started development FastAPI server. The Vite proxy forwards the API and both WebSockets. Configure FastAPI's browser origin as `http://127.0.0.1:5173` for this loopback workflow.

Use a separate browser profile to enroll a second device for the same account. Signing out clears the session and preserves the local device key for the next sign-in. Revocation blocks the device's sessions and removes it from the archive's retention requirements. Its groups pause uploads until the founder publishes a signed Remove Commit. Browser founders do this during sync. A revoked founder cannot sign a Remove Commit, so its group remains paused.

Create a group and invite the other browser using its device ID. In the invited profile, use **Sync chat** and accept the invitation. In the founder profile, sync and select **Enroll device**. Sync again in the invited profile to apply the Welcome. Opening the app or choosing **Sync chat** receives new messages and retries any pending send using its saved envelope.

## People

Search for a username in **Discover users** and choose **Send request**. The recipient can accept or decline in **Inbox** from any browser signed in to that account. Use **Refresh people** to load requests or decisions made in another browser. An accepted request appears in both accounts' **Friends** lists.

**Devices** shows the browser and operating system when available, with **Current device** beside the browser you're using. Add or edit a label to distinguish similar browsers. Clear the input and save to remove a label. Existing device IDs remain available for group invitations and device management.

`Account.tsx` mounts `People.tsx` and the existing `GroupChatPanel.tsx`. The People view uses `chat/people.ts` for account discovery and friendships and `Devices.tsx` for device management. The friend request Inbox is the integration point for the account invitation UI. Account IDs are available on friend and discovery rows, while `chat/browserAuth.ts` continues to supply the enrolled device ID to chat. See the [People API contract](../Server/README.md#people-api).

## Group delivery

On reconnect, the browser drains each missed epoch before applying its closing Commit. It saves the updated ratchets and history before acknowledging the transition. A closed batch remains available until every eligible device has acknowledged it or been explicitly revoked. Signing out, closing the browser, and session expiration preserve that obligation. The browser keeps its personal history in IndexedDB after the server prunes the batch.

While connected, the browser receives WebSocket hints after PostgreSQL commits group or personal-history changes. The hints trigger the same HTTP reconciliation used on reconnect and by **Sync chat**. Group envelopes, membership events, and acknowledgments travel through the durable HTTP endpoints.

If the server rejects a pending send because its epoch closed, sync to the next epoch and use **Recover send** beside that message. The browser saves the replacement before retrying upload and shows one confirmed message after recovery.

In PowerShell environments that block script execution, use `npm.cmd` and `npx.cmd` for the commands below.

BrowserClient consumes the public `discord2-security-ts` package as a local dependency. Run `npm ci` in this directory again after changing the sibling SecurityTS package to refresh the installed copy.

## Verify

From `BrowserClient/`, run:

```sh
npx playwright install chromium
npx tsc --noEmit --pretty false
npm test
```

On systems that already have Chromium or Edge installed, set `BROWSER_CLIENT_CHROMIUM_PATH` to its executable path to use it for the test run. `npm test` builds the production bundle and serves it on a dynamically assigned loopback port for the Playwright smoke tests. Run `python run_all_tests.py` from the repository root for all Python, PostgreSQL, TypeScript, browser, and interoperability checks. The runner also starts the production HTTPS Compose stack with a disposable PostgreSQL database to test browser authentication, live delivery, offline catch-up, retention, and history recovery.

See the [desktop recovery guide](CUTOVER.md) for accessing data saved by the old desktop app.

## Personal history

Open **Personal history** and enter a separate, strong history passphrase. The
first unlock creates an encrypted key backup. Use the same passphrase on
another enrolled browser to restore your saved messages. After a page reload
or sign-out, enter the passphrase again to resume history sync.

The browser keeps a pending personal copy with each confirmed local message
and encrypts it before uploading. Messages collected while history is locked
are queued for the next unlock. PostgreSQL stores the encrypted copies
independently of their group delivery batches.

**Rotate history key** updates the encrypted backup before the browser uses
the new key. The backup retains older keys for earlier messages. An unlocked
browser reads the latest backup as it syncs. Keep the history passphrase
available for new browsers because the server only stores encrypted history
and cannot recover the passphrase.

An unlocked browser can show a recovery secret for you to save privately.
Enter it under **Restore with recovery secret** in a newly signed-in browser,
even when the original browser is offline. The recovery secret can unlock the
backup on its own. Existing history passphrases still work with the same
backups, and key rotation keeps every saved key version available.

For browser-to-browser restore, choose **Request history pairing** in the new
browser. Copy the displayed code into an already unlocked browser signed in
to the same account. Verify the code and explicitly approve it there. The
code binds the request to the new browser's temporary public key, and the
approving browser encrypts the unlock material to that key. The relay expires
within two minutes or when the requesting session reaches its original
expiration, and each request can deliver once. A restored browser still
needs its own group invitations and Welcomes for future live group messages.
