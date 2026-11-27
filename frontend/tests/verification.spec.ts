import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";

test.beforeEach(async ({ page }) => {
  const registered = await page.request.post("/api/auth/register", {
    headers: { "X-API-Guardian": "1" },
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "test-password-123",
    },
  });
  expect(registered.status()).toBe(201);
});

test("level 4 traces request input to the dangerous operation and original source line", async ({
  page,
}) => {
  const response = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Unsafe code review" },
  });
  const project = await response.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/unsafe-code.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await page
    .getByLabel("Code security filter", { exact: true })
    .selectOption("4");
  const finding = page.getByRole("article", {
    name: "Caller input reaches a shell command",
    exact: true,
  });
  await expect(finding).toBeVisible();
  await expect(finding).toContainText("LEVEL 4");
  await finding
    .getByRole("button", {
      name: "Inspect finding code.shell-input at unsafe-code/app.py line 12",
      exact: true,
    })
    .click();
  const source = page.getByRole("region", { name: "Source code viewer" });
  await expect(
    source.getByLabel("unsafe-code/app.py, line 12", { exact: true }),
  ).toHaveAttribute("aria-current", "location");
  await expect(source).toContainText("shell=True");
  await page.screenshot({
    path: test.info().outputPath("level-4-desktop.png"),
    fullPage: true,
  });
});

test("level 5 demonstrates cross-account access in the trusted lab and keeps evidence private", async ({
  page,
}) => {
  const response = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Controlled verification" },
  });
  const project = await response.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("../backend/examples/verification-lab-source.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await page
    .getByRole("navigation", { name: "Discovered entry points" })
    .getByRole("button")
    .filter({ hasText: "/vulnerable/records/" })
    .click();
  await page
    .getByText("Level 5 · Controlled runtime verification", { exact: true })
    .click();
  await page
    .getByRole("button", { name: "Use included demo lab values" })
    .click();
  await page.getByRole("checkbox", { name: /I am authorized to test/ }).check();
  const consent = page.locator(".verification-consent");
  expect((await consent.boundingBox())!.height).toBeLessThan(300);
  await page
    .getByRole("button", { name: "Run controlled verification", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Unauthorized access demonstrated",
      exact: true,
    }),
  ).toBeVisible();
  const result = page.locator(".verification-result");
  await expect(result).toContainText("cross account access · demonstrated");
  await expect(result).toContainText("Identity and canary controls: passed");
  await expect(
    page.getByLabel("Owner bearer token", { exact: true }),
  ).toHaveValue("");
  await expect(result).not.toContainText("guardian-demo-owner-token-2026");
  await expect(result).not.toContainText("guardian-demo-private-marker-2026");
  await page.screenshot({
    path: test.info().outputPath("level-5-desktop.png"),
    fullPage: true,
  });
  await page.reload();
  await page
    .getByRole("navigation", { name: "Discovered entry points" })
    .getByRole("button")
    .filter({ hasText: "/vulnerable/records/" })
    .click();
  await page
    .getByText("Level 5 · Controlled runtime verification", { exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Unauthorized access demonstrated",
      exact: true,
    }),
  ).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect((await consent.boundingBox())!.height).toBeLessThan(350);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: test.info().outputPath("level-5-mobile.png"),
    fullPage: true,
  });
});
