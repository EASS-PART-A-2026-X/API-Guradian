import { test as base, expect } from "@playwright/test";
import { randomUUID } from "node:crypto";

// Every browser test models a separate client. The test-only server partitions
// the production sign-in throttle by this identity; production never trusts it.
export const test = base.extend<{ isolateAuthClient: void }>({
  isolateAuthClient: [
    async ({ context }, use) => {
      await context.setExtraHTTPHeaders({
        "X-Guardian-Test-Client": randomUUID(),
      });
      await use();
    },
    { auto: true },
  ],
});

export { expect };
