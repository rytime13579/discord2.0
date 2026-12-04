import { defineConfig } from "@playwright/test";
import scaffold from "./playwright.config";

const baseURL = process.env.BROWSER_CLIENT_AUTH_URL;
const certificateKey = process.env.BROWSER_CLIENT_TEST_CERT_KEY;
if (!baseURL || !certificateKey) throw new Error("Run the browser auth suite with the HTTPS Compose test runner.");

export default defineConfig(scaffold, {
  testMatch: "**/auth.integration.ts",
  use: {
    ...scaffold.use,
    baseURL,
    trace: "retain-on-failure",
    launchOptions: {
      ...scaffold.use?.launchOptions,
      // Exercise HTTPS and WebSocket upgrades over the same loopback TCP transport.
      args: ["--disable-quic", "--disable-http2", "--ignore-certificate-errors-spki-list=" + certificateKey],
    },
  },
});
