import { expect, test } from "./fixtures";
import { randomUUID } from "node:crypto";

test("public Sentinel homepage works without the backend and exposes the approved sections", async ({
  page,
}) => {
  const apiRequests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/"))
      apiRequests.push(request.url());
  });
  await page.route("**/api/**", (route) => route.abort());
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toContainText(
    "Before they do.",
  );
  await expect(page.getByRole("link", { name: /^Get started/ })).toHaveCount(3);
  for (const link of await page
    .getByRole("link", { name: /^Get started/ })
    .all())
    await expect(link).toHaveAttribute("href", "/app");
  const workflow = page.getByRole("region", {
    name: "Product walkthrough",
    exact: true,
  });
  await workflow.getByRole("button", { name: /Follow the evidence/ }).click();
  await expect(page.locator("#sentinel-work-trace")).toBeVisible();
  await expect(page.locator("#sentinel-work-import")).toBeHidden();
  await workflow
    .getByRole("button", { name: /Make your next change count/ })
    .click();
  await expect(page.locator("#sentinel-work-review")).toContainText(
    "owner=request.user",
  );
  await expect(page.locator("#sentinel-work-trace")).toBeHidden();
  await page.getByRole("link", { name: "AI review", exact: true }).click();
  const vision = page.getByRole("region", {
    name: "AI-assisted security review",
  });
  await expect(vision).toBeInViewport();
  await expect(vision).toContainText("Code + intelligence");
  await expect(vision).toContainText("AI reasoning");
  await page
    .getByText("Does Guardian change my code?", { exact: true })
    .click();
  await expect(
    page
      .locator("details")
      .filter({ hasText: "Does Guardian change my code?" }),
  ).toHaveAttribute("open", "");
  expect(apiRequests).toEqual([]);
  await expect
    .poll(async () =>
      Math.round((await page.locator(".ag-public-header").boundingBox())!.y),
    )
    .toBe(0);
  await page.screenshot({
    path: test.info().outputPath("sentinel-desktop.png"),
    fullPage: true,
  });
});

test("Get started enters existing account and CRUD flow, including a returning signed-in user", async ({
  page,
}) => {
  await page.goto("/");
  await page
    .locator(".ag-hero")
    .getByRole("link", { name: /^Get started/ })
    .click();
  await expect(page).toHaveURL(/\/app$/);
  await expect(
    page.getByRole("heading", { name: "Welcome back", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await page
    .getByLabel("Username", { exact: true })
    .fill(`landing_${randomUUID().replaceAll("-", "").slice(0, 20)}`);
  await page
    .getByLabel("Password", { exact: true })
    .fill("browser-password-123");
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await page.getByRole("button", { name: "New project", exact: true }).click();
  await page
    .getByLabel("Project name", { exact: true })
    .fill("From the landing page");
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await page.reload();
  await expect(
    page.getByRole("article", { name: "From the landing page", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("link", { name: "API Guardian home", exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(
    "Before they do.",
  );
  await page
    .getByRole("navigation", { name: "Main navigation", exact: true })
    .getByRole("link", { name: /^Get started/ })
    .click();
  await expect(
    page.getByRole("article", { name: "From the landing page", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back", exact: true }),
  ).toBeVisible();
  expect((await page.request.get("/api/projects")).status()).toBe(401);
});

test("mobile homepage fits and old project links still reach the workspace", async ({
  page,
}) => {
  await page.goto("/");
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
    ).toBeTruthy();
    await expect(
      page
        .getByRole("navigation", { name: "Main navigation", exact: true })
        .getByRole("link", { name: /^Get started/ }),
    ).toBeVisible();
  }
  await page.screenshot({
    path: test.info().outputPath("sentinel-mobile.png"),
    fullPage: true,
  });
  await page.request.post("/api/auth/register", {
    headers: { "X-API-Guardian": "1" },
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "test-password-123",
    },
  });
  const response = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Existing project link" },
  });
  const project = await response.json();
  await page.goto(`/#projects/${project.id}`);
  await expect(page).toHaveURL(new RegExp(`/app#projects/${project.id}$`));
  await expect(
    page.getByRole("heading", { name: "Existing project link", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "All projects" }).click();
  await expect(
    page.getByRole("button", { name: "New project", exact: true }),
  ).toBeVisible();
});
