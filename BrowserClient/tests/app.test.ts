import { expect, test } from "@playwright/test";
import { preview } from "vite";
import type { PreviewServer } from "vite";

let server: PreviewServer | undefined;
let appUrl: string;

test.beforeAll(async () => {
  server = await preview({ preview: { host: "127.0.0.1", port: 0 } });
  const address = server.httpServer.address();
  if (!address || typeof address === "string") throw new Error("Missing browser preview address.");
  appUrl = "http://127.0.0.1:" + address.port;
});

test.afterAll(async () => {
  await server?.close();
});

test.beforeEach(async ({ page }) => {
  await page.route("**/api/browser/session", (route) => route.fulfill({
    status: 401, json: { detail: "Browser session expired or invalid" },
  }));
});

test("the production React entry point loads the public SecurityTS package", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { name: "Group Chat" })).toBeVisible();
  await expect(page.getByRole("status")).toHaveText("Browser encryption is ready.");
  expect(errors).toEqual([]);
});

for (const condition of ["insecure origin", "missing Web Crypto", "cryptographic initialization fails"] as const) {
  test("the entry point reports unavailable encryption when " + condition, async ({ page }) => {
    await page.addInitScript((condition) => {
      if (condition === "insecure origin") {
        Object.defineProperty(globalThis, "isSecureContext", { value: false });
      } else if (condition === "missing Web Crypto") {
        Object.defineProperty(globalThis.crypto, "subtle", { value: undefined });
      } else {
        Object.defineProperty(globalThis.crypto, "getRandomValues", {
          value: () => { throw new Error("Browser random number generator unavailable."); },
        });
      }
    }, condition);
    await page.goto(appUrl);
    await expect(page.getByRole("status")).toHaveText("Browser encryption is unavailable.");
  });
}
