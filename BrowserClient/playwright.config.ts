import { defineConfig } from "@playwright/test";

const executablePath = process.env.BROWSER_CLIENT_CHROMIUM_PATH;

export default defineConfig({
  testDir: "./tests",
  reporter: "list",
  use: {
    browserName: "chromium",
    ...(executablePath ? { launchOptions: { executablePath } } : {}),
  },
});
