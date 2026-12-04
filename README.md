# Forward-Secure Group Chat

A Tkinter desktop client and a FastAPI server backed by PostgreSQL. Clients register their own identities, manage groups through invitations, and encrypt and decrypt chat locally. The server stores ciphertext for live and offline synchronization.

## Start the server

Install Python 3.12 or newer with Tkinter and Docker with Linux containers and Docker Compose 2.24.4 or newer. Run the commands from the repository root.

1. Copy `.env.example` to `.env` if it does not exist. Use `Copy-Item .env.example .env` in PowerShell or `cp .env.example .env` in a POSIX shell.
2. Run the following command twice. Put the two different values in `.env` as `POSTGRES_PASSWORD` and `CHAT_APP_PASSWORD`. If you are reusing an initialized database volume, keep its existing passwords.
   ```sh
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Set `SERVER_PUBLIC_SIGNUP_ENABLED=true` in `.env` to allow new accounts, then start the database, migrations, and API.
   ```sh
   docker compose up --build -d --wait
   ```

The API documentation is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). Stop the stack with `docker compose stop`. The named PostgreSQL volume retains accounts, membership, and encrypted history.

## Start two clients

Install the desktop dependencies in your Python environment.

```sh
python -m pip install -r Client/requirements.txt
```

Run one command per terminal. Each instance needs its own data directory and an advertised WebSocket address reachable by its peers.

```sh
python -m Client.client_runner --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8765/chat --data-dir ./.client-data/alice
python -m Client.client_runner --server-url http://127.0.0.1:8000 --websocket-url ws://127.0.0.1:8766/chat --data-dir ./.client-data/bob
```

1. Register as Alice in the first window and Bob in the second. In Alice's **Your groups** tab, create and select a group. Open **Available users**, click **Refresh**, select Bob, and click **Invite**.
2. In Bob's **Invitations** tab, click **Refresh**, select the incoming invitation, and click **Accept**. In Alice's window refresh invitations, select the accepted outgoing invitation, and click **Complete join**. In Bob's window click **Sync membership**.
3. In each window select the group under **Your groups** and click **Open chat**. Send a message from Alice. Bob should see it automatically. Close Bob, send another message from Alice, then restart Bob with the same command and check that the missing message appears. Keep each data directory to reuse its identity and local history.

See [client settings](Client/README.md) for separate hosts and [server administration](Server/README.md) for signup and protocol details.

## Run the browser client

See the [BrowserClient guide](BrowserClient/README.md) for password accounts, device enrollment, and browser startup. The [desktop cutover inventory](BrowserClient/CUTOVER.md) tracks the remaining chat workflows.

## Run tests

Install the development dependencies into the same Python environment. The runner starts a disposable PostgreSQL Compose project on a dynamically assigned loopback port and cleans up its resources afterward.

```sh
python -m pip install -r requirements.txt -r Client/requirements.txt -r Server/requirements-dev.txt basedpyright
npm ci --prefix SecurityTS
npm ci --prefix BrowserClient
npm exec --prefix BrowserClient -- playwright install chromium
python run_all_tests.py
```

Use Node.js 22.18 or newer. The runner also runs the BrowserClient production browser tests, the standalone SecurityTS and Python interoperability suites, and the package type checks. See the [BrowserClient guide](BrowserClient/README.md#verify) to use an installed Chromium-based browser.

Run just the desktop client suite with `python -m Client.run_tests`. Run Python type checking with `python -m basedpyright --pythonpath <path-to-your-python>`.

See the [Python Security API](SecurityPY/README.md), the [TypeScript Security API](SecurityTS/README.md), and the [TypeScript parity checklist](SecurityTS/PARITY.md) for supported imports, verification commands, and protocol coverage.
