import { test } from "node:test";

test("loads the package entry point", async () => {
  await import("discord2-security-ts");
});
