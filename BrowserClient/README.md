# BrowserClient

This React and TypeScript scaffold renders the Group Chat entry point and checks that its bundled SecurityTS API can generate and verify a signed key package in the browser. The check uses a temporary identity and stores no account data. The headless entry point for future chat work is [chatService.ts](src/chat/chatService.ts).

## Run the scaffold

Use Node.js 22.18 or newer. From `BrowserClient/`, run:

```sh
npm ci
npm run dev
```

Open the loopback URL printed by Vite. Browser encryption requires a secure context such as loopback or HTTPS. The scaffold works without a running FastAPI server. The existing Python client still handles enrollment and chat.

In PowerShell environments that block script execution, use `npm.cmd` and `npx.cmd` for the commands below.

BrowserClient consumes the public `discord2-security-ts` package as a local dependency. Run `npm ci` in this directory again after changing the sibling SecurityTS package to refresh the installed copy.

## Verify

From `BrowserClient/`, run:

```sh
npx playwright install chromium
npx tsc --noEmit --pretty false
npm test
```

On systems that already have Chromium or Edge installed, set `BROWSER_CLIENT_CHROMIUM_PATH` to its executable path to use it for the test run. `npm test` builds the production bundle and serves it on a dynamically assigned loopback port for the Playwright smoke tests. Run `python run_all_tests.py` from the repository root for all Python, PostgreSQL, TypeScript, browser, and interoperability checks.

See the [desktop client cutover inventory](CUTOVER.md) for the routes, persistence, and coverage that still rely on the Python client.
