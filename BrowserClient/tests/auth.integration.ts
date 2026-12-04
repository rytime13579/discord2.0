import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const cookieName = "__Host-chat-session";
const password = "test-only long passphrase";

async function authenticate(page: Page, username: string, register = false) {
  await page.goto("/");
  if (register) await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: register ? "Register" : "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: username })).toBeVisible();
  const device = page.locator("p code");
  await expect(device).toHaveText(/^browser-[a-f0-9]{32}$/);
  return device.innerText();
}

test("profiles share an account and keep separate identities across reload, renewal and revocation", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser authentication test URL.");
  const firstContext = await browser.newContext({ baseURL });
  const secondContext = await browser.newContext({ baseURL });
  try {
    const first = await firstContext.newPage();
    const second = await secondContext.newPage();
    const one = await authenticate(first, "shared-account", true);
    const two = await authenticate(second, "shared-account");
    expect(two).not.toBe(one);

    const original = (await firstContext.cookies()).find((cookie) => cookie.name === cookieName);
    expect(original).toMatchObject({ httpOnly: true, secure: true, sameSite: "Strict", path: "/" });
    expect(original!.expires).toBeGreaterThan(Date.now() / 1000);
    expect(await first.evaluate(() => document.cookie)).not.toContain(cookieName);
    await first.reload();
    await expect(first.locator("p code")).toHaveText(one);

    const renewedResponse = first.waitForResponse((response) => response.url().endsWith("/api/browser/session/renew"));
    await first.getByRole("button", { name: "Renew session" }).click();
    expect((await renewedResponse).status()).toBe(200);
    expect((await firstContext.cookies()).find((cookie) => cookie.name === cookieName)?.value).not.toBe(original!.value);
    await expect(first.locator("p code")).toHaveText(one);
    await expect(first.getByRole("button", { name: "Sign out" })).toBeEnabled();
    await first.reload();
    const secondRow = first.getByRole("listitem").filter({ hasText: two });
    await secondRow.getByRole("button", { name: "Revoke" }).click();
    await expect(secondRow).toContainText("Revoked");
    await second.reload();
    await expect(second.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    expect((await second.request.get("/api/users")).status()).toBe(401);

    await first.getByRole("button", { name: "Sign out" }).click();
    await expect(first.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    expect((await firstContext.cookies()).find((cookie) => cookie.name === cookieName)).toBeUndefined();
    expect(await authenticate(first, "shared-account")).toBe(one);
  } finally {
    await firstContext.close();
    await secondContext.close();
  }
});

test("expired browser sessions require password sign-in and preserve local enrollment", async ({ page }) => {
  const deviceId = await authenticate(page, "expiring-account", true);
  await expect.poll(async () => (await page.request.get("/api/browser/session")).status(), { timeout: 15_000 }).toBe(401);
  await page.reload();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
  expect(await authenticate(page, "expiring-account")).toBe(deviceId);
});
