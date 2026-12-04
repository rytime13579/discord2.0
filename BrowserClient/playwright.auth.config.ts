import { defineConfig } from "@playwright/test";
import scaffold from "./playwright.config";

const baseURL = process.env.BROWSER_CLIENT_AUTH_URL;
if (!baseURL) throw new Error("Run the browser auth suite with the PostgreSQL test runner.");

export default defineConfig(scaffold, {
  testMatch: "**/auth.integration.ts",
  use: { ...scaffold.use, baseURL },
});
