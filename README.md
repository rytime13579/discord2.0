# Forward-Secure Group Messaging Protocol

## Run the demo

Use Python 3.10 or newer, a running Docker Engine with Linux container
support, and Docker Compose 2.24.4 or newer. Run as your desktop user with
Docker access. With Docker Desktop, allow access to the checkout. The
first build may need internet access.

### Enable the demo in `.env`

From the repository root on `Final-Secure-State`, copy `.env.example` to
`.env` if it does not already exist. On Linux or macOS, run
`cp .env.example .env`. In PowerShell, run
`Copy-Item .env.example .env`.

Open a Python shell by running `python`, then enter these lines. Each call
prints a separate URL-safe value generated from 32 random bytes.

```python
import secrets
print(secrets.token_urlsafe(32))  # POSTGRES_PASSWORD
print(secrets.token_urlsafe(32))  # CHAT_APP_PASSWORD
print(secrets.token_urlsafe(32))  # DEMO_KEY
```

Exit the Python shell with `exit()`. Edit `.env` in the repository root,
replace the placeholder values with the generated values, and **set
`ENABLE_DEMO=true`**. Keep the existing database passwords if the demo
database has already been initialized.

```dotenv
POSTGRES_PASSWORD=<first generated value>
CHAT_APP_PASSWORD=<second generated value>
ENABLE_DEMO=true
DEMO_KEY=<third generated value>
```

Save `.env`, then run the demo from the repository root:

```sh
python run_demo.py
```

### What the `.env` settings do

| Setting | Purpose |
| --- | --- |
| `POSTGRES_PASSWORD` | Password for the PostgreSQL administrator used to initialize the demo database. |
| `CHAT_APP_PASSWORD` | Password for the application database user. Compose uses it to build the server's database URL. |
| `ENABLE_DEMO` | Set to `true` to enable the Inspector, live protocol view, and client capture controls. |
| `DEMO_KEY` | Shared secret used by the demo services for Inspector access. Use a separate value for each branch's isolated demo. |
| `SERVER_PUBLIC_SIGNUP_ENABLED` | The launcher enables signup for this run so the five clients can register. |
| `SERVER_DEMO_IDENTITIES` | Optional preconfigured identities. Leave the template entry alone for a normal launcher run, which defaults to an empty list of preconfigured identities. |

The launcher starts five clients: Alice, Bob, Edith, Fred, and Greg. On
Linux it tries native X11 or XWayland when `xauth` and `xdpyinfo` are available
and the clients can access the display. It falls back to a browser desktop
when the native check fails. On macOS and Windows it uses the browser
desktop. Open the URL printed in the terminal and enter the printed password
if prompted. You can explicitly select the browser desktop with
`python run_demo.py --mode browser`.

Use disposable demo data. The live protocol view and capture controls
intentionally expose decryption material for the demonstration. Keep
captures and message keys out of Git and logs, and clear the clipboard
when finished. Press Ctrl+C in the launcher terminal to stop the demo.

### Demo endpoints

| Endpoint | Purpose |
| --- | --- |
| [http://127.0.0.1:8766/](http://127.0.0.1:8766/) | **Malory's Message Decryption Tool**. Loads the archived transcript from a demo capture and tests captured state or an individual message key against archived messages. |
| [http://127.0.0.1:8766/visual](http://127.0.0.1:8766/visual) | Live protocol view. Shows each connected client's tree, applied epoch, sender generations, and observed message-key derivations. |
| [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) | Interactive documentation for the chat API. The clients use this API service for registration, discovery, invitations, membership, and the ciphertext archive. |
| [http://127.0.0.1:8000/openapi.json](http://127.0.0.1:8000/openapi.json) | Machine-readable API schema. Docker Compose also uses it to check API readiness. |
| `127.0.0.1:15432` | PostgreSQL port published by Compose. It serves the API's database and takes PostgreSQL connections. |
| `http://127.0.0.1:<port>/vnc.html` | Browser desktop for the five client windows. The launcher prints the full URL and chooses a free loopback port by default. |

## Instructor walkthrough

### System and threat model

The demo uses one group with **five active members** in each build. Alice
creates it, then Bob, Edith, Fred, and Greg join one at a time. Members can
join or be removed mid-conversation. The founder invites each new member,
the invitee accepts, and the founder completes the join. The founder can
also remove members. Clients use **Sync membership** to apply changes.

The attacker is a passive network observer who records ciphertext and
visible metadata. At **time T**, the attacker obtains Greg's long-term
**Ed25519 identity signing key**. That key allows signatures as Greg,
subject to the protocol's other checks. It supplies neither another
member's signing key nor the material needed to decrypt chat messages in
either build. Without decryption material, the observer can still see
visible metadata such as the group ID and epoch.

The live comparison models an additional disclosure at T: Greg's current
**chat decryption state**. Take both captures after message **#7**. In the
fixed-key build the capture discloses the shared AES key and its fixed
nonce, which can open all recorded messages protected by that pair. In the
ratcheted build the capture discloses active-epoch decryption context and
per-sender receive state. It can open messages reachable from those chains
in the captured epoch. It cannot recover the earlier epoch or give access
to a subsequent rekeyed epoch. The walkthrough sends #8–#12 in the
captured epoch to show the scope of the disclosure.

### Live comparison

#### 1. Fixed-key build on `Final-Insecure-State`

Use the [`Final-Insecure-State` branch](https://github.com/crmart216/6200FINAL/tree/Final-Insecure-State)
for the mandatory no-ratchet failure case. Use a separate checkout and a
fresh Compose project for each build. For example, set
`COMPOSE_PROJECT_NAME=chat6200-insecure` in the insecure checkout's `.env`
and `COMPOSE_PROJECT_NAME=chat6200-secure` in the secure checkout's `.env`.
Enable the demo in both checkouts using the setup above. Stop the first
launcher before starting the second because both use the same host ports.

1. Launch the insecure build and create a group as Alice. For each of Bob,
   Edith, Fred, and Greg, use **Directory → Invite selected user** in
   Alice's client, **Invitations → Accept** in the invitee's client, and
   **Complete join** in Alice's client. Sync membership and confirm the
   roster contains all five before sending.
2. Send one message at a time in this order: Alice, Bob, Edith, Fred, Greg,
   Alice, Bob. Confirm that the transcript shows **#1–#7** with all five
   members represented.
3. At T, use **Copy demo capture** in Greg's chat to copy the fixed group
   key and nonce. Copy the group ID into **Malory's Message Decryption
   Tool**, click **Inspect Encrypted Messages**, then enter the captured
   key and nonce and click **Decrypt**. Confirm that #1–#7 decrypt.
4. Send one more message from each of Alice, Bob, Edith, Fred, and Greg.
   Reload the transcript and click **Decrypt** with the same key and nonce.
   Confirm that all rows **#1–#12** decrypt. The fixed pair stays the same
   across messages, so one disclosure recovers ciphertext from both sides
   of T.
5. Stop the insecure build and start the secure build with fresh demo data.

#### 2. Ratcheted build on `Final-Secure-State`

1. Create a group as Alice and repeat the same invite, accept, complete,
   and sync steps for Bob, Edith, Fred, and Greg. Confirm all five clients
   show the same roster before sending.
2. Open the [live protocol view](http://127.0.0.1:8766/visual). In chat
   click **Copy group ID**, paste it into the live view, and click
   **Connect**. Switch between clients using **View as** and confirm they
   show the same applied epoch.
3. Send **#1–#6** in order from Alice, Bob, Edith, Fred, Greg, then Alice.
   Send serially and confirm each message receives an index before sending
   the next one. Select one of Alice's messages in the live view and compare
   her sender trace with another member's receiver trace. Compare Alice's
   two sends to see her generation advance and the message key and
   effective nonce change. Pin the **Trace epoch** if needed. After #6,
   save a separate **Copy demo capture** from Greg for the TA's earlier-epoch
   key test.
4. Send **#7** as Bob. Pause sends while Alice's client publishes the
   seven-message rotation. Click **Sync membership** in Alice's client if
   needed, then sync all five clients until they show the new epoch.
5. At T, click **Copy demo capture** in Greg's chat. Verify the capture
   shows the new applied epoch and cutoff **#7**. Paste it into **Demo
   capture JSON** in [Malory's Message Decryption Tool](http://127.0.0.1:8766/).
   Keep it separate from the earlier-epoch capture.
6. Send **#8–#12** in order from Alice, Bob, Edith, Fred, and Greg. Click
   **Inspect Encrypted Messages** with Greg's cutoff-#7 capture still in
   the input. Compare the results with the fixed-key build.

| Transcript indices | Time relative to T | Fixed key and nonce | Ratcheted cutoff-#7 capture |
| --- | --- | --- | --- |
| #1–#7 | Before T, including the cutoff | **Decrypted** | **Authentication failed** |
| #8–#12 | After T, within the captured epoch | **Decrypted** | **Decrypted** |

### TA-selected message and key test

Keep `/visual` connected before and during the sends so it records the
live ratchet traces. Ask the TA to pick any transcript index from #1–#12.
In **Malory's Message Decryption Tool**, find that row and identify its
epoch and result under Greg's cutoff-#7 capture.

1. In `/visual`, choose the selected row's **Trace epoch** and select the
   message. Show the sender generation, message key, effective nonce,
   and next chain state. Copy the complete **Message key** value including
   its `v1.` prefix. It contains that message's AES-GCM key and effective nonce.
2. Load the capture for that row's epoch and click **Inspect Encrypted
   Messages**. Use the separate cutoff-#6 capture for #1–#7 and the main
   cutoff-#7 capture for #8–#12. Paste the matching value into **Message
   key** on the chosen row and click **Try key**. Expect **Decrypted**
   with verified plaintext.
3. Copy the value for a different message in the same epoch and try it on
   the TA's chosen row. Expect **Authentication failed**. This checks
   that the chosen row requires its own message key and nonce even within
   the same epoch.
4. Try the matching key again with the other epoch's capture loaded.
   Expect **Missing capture context**, which means the tool lacks the epoch
   context required for that test. Reload the main cutoff-#7 capture to
   restore the before-and-after comparison.

### Membership changes and message authentication

Continue in the same secure group and return `/visual` to the live epoch.

1. In Alice's **Members** tab, select Edith and click **Remove selected
   member**. Sync membership and compare the rosters and epochs in
   `/visual`. Send a message and confirm the four remaining members can
   read it. Edith's old state cannot decrypt it. Edith retains any
   plaintext she already received while authorized.
2. Invite Edith back, accept in her client, complete the join in Alice's
   client, and sync all five clients. Send a new message and confirm Edith
   receives it. Her new epoch state supplies no keys for the ciphertext
   sent while she was out of the group.
3. Inspect a successfully opened row. **Verified plaintext** indicates
   successful AES-GCM authentication and verification of the sender's
   **Ed25519** signature. A member with shared decryption material can
   read authorized traffic but cannot use that material to sign as
   another member.

Per-sender ratchets advance within an epoch, and rotations and membership
changes establish fresh epoch secrets for the resulting roster. Archived
messages keep their original epoch and transcript index. Adding or removing
a member therefore requires rekeying the current group, with no need to
reencrypt the archived history.

## Reset the demo

From the same checkout and with the same Compose project configuration, run:

```sh
python reset_demo.py
```

Type the Compose project name shown by the script to confirm. Reset removes
the demo containers and the project's PostgreSQL and client SQLite volumes.
It erases demo accounts, groups, and chat history while preserving `.env`,
source files, and images. Use `python reset_demo.py --dry-run` to review the
volumes first. The next launch creates fresh demo data.

## Run all tests

Use Python 3.12 or newer with Tkinter, and Node.js 20.19+ in the 20.x series
or Node.js 22.12 or newer with npm. From the repository root, run:

```sh
python -m pip install -r requirements.txt -r Client/requirements.txt -r Server/requirements-dev.txt -r Inspector/backend/requirements.txt basedpyright
npm ci --prefix Inspector/frontend
python run_all_tests.py
```

The runner checks the Python suites, Inspector frontend tests and production
build, TypeScript, and repository-wide BasedPyright. Docker Compose and a
local Linux-container engine are required for the Server and Inspector
PostgreSQL integration tests. The runner starts PostgreSQL in a separate
Compose project and cleans up its resources afterward. The live demo can
remain stopped. Set `RUN_INSPECTOR_TK=1` with a graphical display to include
the rehearsal that exercises the Tk capture button.

## Project overview

- `Client/` contains the desktop client, local state, and live protocol feed.
- `Inspector/` contains the transcript tool and live protocol visualizer.
- `Security/` contains the group key schedule, tree updates, and message ratchets.
- `Server/` contains the FastAPI service and PostgreSQL migrations for
  registration, membership delivery, and ciphertext archives.
