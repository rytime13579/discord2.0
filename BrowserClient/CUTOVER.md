# Recover desktop data after cutover

The browser starts with a password account and a separately enrolled signing
identity. Create browser groups and invite the new device IDs for future
messages. The cutover preserves existing PostgreSQL records and does not
convert desktop accounts, pending sends, live group keys, or plaintext
history into browser accounts or browser personal history.

## Preserve existing desktop data

Keep a private backup of every directory formerly passed as the desktop
data directory. Stop the desktop process before copying the directory so
the snapshot includes any SQLite journal files. Each `client.sqlite` can
contain the account signing key and bearer credential, pending invitation
keys, group and ratchet state, unsent messages, and local plaintext history.
Keep the original backup unchanged.

The last checkout with the full desktop runtime is pinned in the
[`544c3e0` recovery checkout](https://github.com/rytime13579/discord2.0/tree/544c3e004f5e44e7511c41afe63da2a2c0876164).
Create a detached worktree from a full clone so recovery can use a copy of
the saved data without switching the browser deployment:

```sh
git worktree add --detach ../discord2-desktop-recovery 544c3e004f5e44e7511c41afe63da2a2c0876164
```

That checkout's desktop guide lists its dependencies and options. Use a
copied data directory and keep the backup available until recovery is
complete. The old desktop software and data formats are available at that
commit for recovery.

## Read previously saved messages offline

Python's SQLite module can read the locally saved message rows from a
schema 5 or 6 desktop database, including pending rows with no transcript
index. The command opens the database read-only and prints plaintext JSON
lines. Run it locally against the copied database in a private terminal:

```sh
python - /path/to/copied/client.sqlite <<'PY'
import json
import sqlite3
import sys
from pathlib import Path

uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
with sqlite3.connect(uri, uri=True) as db:
    db.row_factory = sqlite3.Row
    for message in db.execute("""
        SELECT gid AS group_id, mid AS message_id, sender, epoch,
               idx AS transcript_index, body
        FROM chat_entry
        ORDER BY gid, idx IS NULL, idx, mid
    """):
        print(json.dumps(dict(message), ensure_ascii=False))
PY
```

Only messages already saved in this SQLite file are available through the
query. Browser history recovery secrets and trusted-browser pairing apply
to backups previously created by BrowserClient.
