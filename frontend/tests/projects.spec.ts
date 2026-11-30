import { test, expect } from "./fixtures";
import type { Page } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

test.beforeEach(async ({ page }) => {
  const response = await page.request.post("/api/auth/register", {
    headers: { "X-API-Guardian": "1" },
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "test-password-123",
    },
  });
  expect(response.status()).toBe(201);
});

test("source ZIP discovers entry points with evidence and persists the last good report", async ({
  page,
}) => {
  await page.goto("/app");
  await fillProject(page, "Source project");
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await page.getByRole("link", { name: "Open analysis" }).click();
  await expect(
    page.getByRole("heading", { name: "Upload your project" }),
  ).toBeVisible();
  await expect(page.getByLabel("Base URL")).toHaveCount(0);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/python-project.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  const routes = page.getByRole("navigation", {
    name: "Discovered entry points",
  });
  await expect(routes.getByRole("button")).toHaveCount(4);
  await routes.getByRole("button").filter({ hasText: "/private" }).click();
  const detail = page.getByRole("article", { name: "Entry point analysis" });
  await expect(detail).toContainText("Authentication evidence detected");
  await expect(detail).toContainText("How we reached this finding");
  await detail.getByRole("tab", { name: /Authentication trace/ }).click();
  await expect(detail).toContainText("fastapi.security.HTTPBearer");
  await expect(detail).toContainText("example/app.py:8");
  await detail
    .getByRole("button", { name: "View example/app.py line 8", exact: true })
    .first()
    .click();
  const code = detail.getByRole("region", { name: "Source code viewer" });
  await expect(code).toContainText("example/app.py");
  await expect(
    code.getByLabel("example/app.py, line 8", { exact: true }),
  ).toHaveAttribute("aria-current", "location");
  await expect(code).toContainText("HTTPBearer()");
  await page.screenshot({
    path: test.info().outputPath("source-desktop.png"),
    fullPage: true,
  });
  await page
    .getByLabel("Finding", { exact: true })
    .selectOption("no_auth_detected");
  await expect(routes.getByRole("button")).toHaveCount(1);
  await expect(detail).toContainText("/public");
  await expect(detail).toContainText("Potential authentication gap");
  await page.reload();
  await expect(routes.getByRole("button")).toHaveCount(4);
  await routes.getByRole("button").filter({ hasText: "/cross-file" }).click();
  await detail.getByRole("tab", { name: /Authentication trace/ }).click();
  await detail
    .getByRole("button", { name: "View example/auth.py line 7", exact: true })
    .first()
    .click();
  await expect(
    code.getByLabel("example/auth.py, line 7", { exact: true }),
  ).toHaveAttribute("aria-current", "location");
  await expect(code).toContainText("def get_current_user");
  await page.getByLabel("Project source ZIP").setInputFiles({
    name: "broken.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("not a ZIP"),
  });
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await expect(page.getByRole("alert")).toContainText(
    "readable, unencrypted ZIP",
  );
  await expect(routes.getByRole("button")).toHaveCount(4);
  await page
    .getByRole("searchbox", { name: "Search entry points" })
    .fill("absent");
  await expect(
    page.getByRole("heading", { name: "No matching entry points" }),
  ).toBeVisible();
  await page.getByRole("searchbox", { name: "Search entry points" }).fill("");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({
    path: test.info().outputPath("source-mobile.png"),
    fullPage: true,
  });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
});

test("invalid source uploads explain the error before any report exists", async ({
  page,
}) => {
  const created = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Upload validation" },
  });
  expect(created.status()).toBe(201);
  const project = await created.json();
  await page.goto(`/#projects/${project.id}`);
  await expect(
    page.getByRole("button", { name: "Analyze source", exact: true }),
  ).toBeDisabled();
  await page.getByLabel("Project source ZIP").setInputFiles({
    name: "project.py",
    mimeType: "text/plain",
    buffer: Buffer.from("print('never execute')"),
  });
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await expect(page.getByRole("alert")).toContainText("Choose a source ZIP");
  expect(
    await (
      await page.request.get(`/api/projects/${project.id}/source-analysis`)
    ).json(),
  ).toBeNull();
});

test("levels 2 and 3 show code findings, input traces, and preserve declared-auth distinctions", async ({
  page,
}) => {
  const created = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Code security review" },
  });
  const project = await created.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/code-security.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  const routes = page.getByRole("navigation", {
    name: "Discovered entry points",
  });
  await expect(routes.getByRole("button")).toHaveCount(4);
  await page
    .getByLabel("Code security filter", { exact: true })
    .selectOption("2");
  await expect(routes.getByRole("button")).toHaveCount(1);
  const signature = page.getByRole("article", {
    name: "JWT signature verification disabled",
    exact: true,
  });
  await expect(signature).toBeVisible();
  await signature
    .getByRole("button", {
      name: "Inspect finding auth.jwt-verify_signature-disabled at security-example/sample/validators.py line 4",
      exact: true,
    })
    .click();
  const source = page.getByRole("region", { name: "Source code viewer" });
  await expect(source).toContainText("security-example/sample/validators.py");
  await expect(
    source.getByLabel("security-example/sample/validators.py, line 4", {
      exact: true,
    }),
  ).toHaveAttribute("aria-current", "location");
  await expect(signature).toContainText("Exploitability unverified");
  await page
    .getByLabel("Code security filter", { exact: true })
    .selectOption("3");
  await expect(routes.getByRole("button")).toHaveCount(2);
  await routes
    .getByRole("button")
    .filter({ hasText: "/api/messages/" })
    .click();
  const ownership = page.getByRole("article", {
    name: "Caller-controlled record lookup without resolved ownership scope",
    exact: true,
  });
  await expect(ownership).toBeVisible();
  await expect(ownership).toContainText("security-example/sample/views.py");
  await expect(
    page.getByRole("article", { name: "Entry point analysis", exact: true }),
  ).toContainText("LEVEL 1");
  await page.screenshot({
    path: test.info().outputPath("code-security-desktop.png"),
    fullPage: true,
  });
  await page.reload();
  await page
    .getByLabel("Code security filter", { exact: true })
    .selectOption("3");
  await expect(routes.getByRole("button")).toHaveCount(2);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
});

test("Django upload resolves class views and distinguishes JWT configuration from required authentication", async ({
  page,
}) => {
  const created = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Django investigation" },
  });
  const project = await created.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/django-project.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  const routes = page.getByRole("navigation", {
    name: "Discovered entry points",
  });
  await expect(routes.getByRole("button")).toHaveCount(2);
  await expect(page.getByText("Detected frameworks:")).toContainText("Django");
  await routes.getByRole("button").filter({ hasText: "/api/notes/" }).click();
  const detail = page.getByRole("article", { name: "Entry point analysis" });
  await expect(detail).toContainText("Potential authentication gap");
  await detail.getByRole("tab", { name: /Authentication trace/ }).click();
  await expect(detail).toContainText(
    "Authentication classes identify credentials but do not by themselves require login",
  );
  await detail
    .getByRole("button", {
      name: "View django-example/project/settings.py line 3",
      exact: true,
    })
    .click();
  await expect(
    detail.getByRole("region", { name: "Source code viewer" }),
  ).toContainText("JWTAuthentication");
  await routes
    .getByRole("button")
    .filter({ hasText: "/api/private-notes/" })
    .click();
  await expect(detail).toContainText("Authentication evidence detected");
  await expect(detail).toContainText("Django REST Framework");
  await detail.getByRole("tab", { name: /Authentication trace/ }).click();
  await detail
    .getByRole("button", {
      name: "View django-example/sample/views.py line 11",
      exact: true,
    })
    .click();
  await expect(
    detail.getByLabel("django-example/sample/views.py, line 11", {
      exact: true,
    }),
  ).toHaveAttribute("aria-current", "location");
  await page.screenshot({
    path: test.info().outputPath("django-investigation.png"),
    fullPage: true,
  });
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/django-dynamic.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: /Django.*detected: no supported routes resolved/,
    }),
  ).toBeVisible();
  await expect(
    page.getByText(/Unsupported URL pattern construction/),
  ).toBeVisible();
});

test("GitHub import and ZIP upload share the analysis and source viewer", async ({
  page,
}) => {
  const created = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "GitHub choice" },
  });
  const project = await created.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByRole("button", { name: "Import from GitHub", exact: true })
    .click();
  await expect(page.getByLabel("Project source ZIP")).toHaveCount(0);
  await page
    .getByLabel("GitHub repository", { exact: true })
    .fill("https://github.com/api-guardian-test/python-project");
  await page.getByLabel("Branch, tag, or commit").fill("feature/security");
  await page
    .getByRole("button", { name: "Import and analyze", exact: true })
    .click();
  const routes = page.getByRole("navigation", {
    name: "Discovered entry points",
  });
  await expect(routes.getByRole("button")).toHaveCount(4);
  const provenance = page.getByRole("region", {
    name: "Imported GitHub revision",
  });
  await expect(provenance).toContainText("api-guardian-test/python-project");
  await expect(provenance).toContainText("feature/security");
  await expect(provenance).toContainText("Commit aaaaaaaaaaaa");
  await expect(
    page.getByRole("region", { name: "Source code viewer" }),
  ).toContainText("example/app.py");
  await page.reload();
  await expect(provenance).toContainText("feature/security");
  await page
    .getByRole("button", { name: "Import from GitHub", exact: true })
    .click();
  await page
    .getByLabel("GitHub repository", { exact: true })
    .fill("api-guardian-test/missing");
  await page
    .getByRole("button", { name: "Import and analyze", exact: true })
    .click();
  await expect(page.getByRole("alert")).toContainText(
    "Repository or revision not found",
  );
  await expect(routes.getByRole("button")).toHaveCount(4);
  await expect(provenance).toContainText("python-project");
  await page
    .getByLabel("GitHub repository", { exact: true })
    .fill("api-guardian-test/python-project");
  await page.screenshot({
    path: test.info().outputPath("github-import-desktop.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: test.info().outputPath("github-import-mobile.png"),
    fullPage: true,
  });
  await page.getByRole("button", { name: "Upload ZIP", exact: true }).click();
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/python-project.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  await expect(provenance).toHaveCount(0);
  await expect(routes.getByRole("button")).toHaveCount(4);
});

test("older reports explain that source must be uploaded again", async ({
  page,
}) => {
  const created = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Older report" },
  });
  const project = await created.json();
  const uploaded = await page.request.put(
    `/api/projects/${project.id}/source-analysis`,
    {
      headers: { "X-API-Guardian": "1", "Content-Type": "application/zip" },
      data: await readFile("tests/fixtures/python-project.zip"),
    },
  );
  expect(uploaded.status()).toBe(200);
  await page.route(
    `**/api/projects/${project.id}/source-analysis`,
    async (route) => {
      const response = await route.fetch();
      const report = await response.json();
      delete report.source_available;
      for (const endpoint of report.endpoints) delete endpoint.assessment;
      await route.fulfill({ response, json: report });
    },
  );
  await page.goto(`/#projects/${project.id}`);
  await expect(
    page.getByRole("region", { name: "Source code viewer" }),
  ).toContainText("Upload the project ZIP again");
  await expect(
    page.getByRole("article", { name: "Entry point analysis" }),
  ).toContainText("earlier analysis");
});

test("accounts register, sign out, sign in, and see only their own projects", async ({
  page,
}) => {
  await page.goto("/app");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back" }),
  ).toBeVisible();
  const alice = `alice_${randomUUID().replaceAll("-", "").slice(0, 20)}`;
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await page.getByLabel("Username", { exact: true }).fill(alice);
  await page
    .getByLabel("Password", { exact: true })
    .fill("browser-password-123");
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await fillProject(page, "Alice private API");
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await expect(
    page.getByRole("article", { name: "Alice private API" }),
  ).toBeVisible();
  const records = await (await page.request.get("/api/projects")).json();
  const id = records[0].id;
  await page
    .getByRole("article", { name: "Alice private API" })
    .getByRole("link", { name: "Open analysis" })
    .click();
  await expect(
    page.getByRole("heading", { name: "Alice private API", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back" }),
  ).toBeVisible();
  expect((await page.request.get(`/api/projects/${id}`)).status()).toBe(401);
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await page
    .getByLabel("Username", { exact: true })
    .fill(`bob_${randomUUID().replaceAll("-", "").slice(0, 20)}`);
  await page
    .getByLabel("Password", { exact: true })
    .fill("browser-password-123");
  await page
    .getByRole("button", { name: "Create account", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Make room for your first API" }),
  ).toBeVisible();
  expect((await page.request.get(`/api/projects/${id}`)).status()).toBe(404);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Username", { exact: true }).fill(alice);
  await page.getByLabel("Password", { exact: true }).fill("wrong-password-123");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText(
    "Incorrect username or password",
  );
  await page
    .getByLabel("Password", { exact: true })
    .fill("browser-password-123");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    page.getByRole("article", { name: "Alice private API" }),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("article", { name: "Alice private API" }),
  ).toBeVisible();
});

test("expired sessions return to sign-in and clear the account workspace", async ({
  page,
}) => {
  await page.goto("/app");
  await expect(page.getByRole("button", { name: "New project" })).toBeVisible();
  await page.context().clearCookies();
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Welcome back" }),
  ).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("session has expired");
  await expect(page.getByRole("button", { name: "New project" })).toHaveCount(
    0,
  );
});

async function fillProject(page: Page, name = "Payments API") {
  await page.getByRole("button", { name: "New project" }).click();
  await page.getByLabel("Project name").fill(name);
  await page.getByLabel("Description").fill("Payments and refunds");
}

test("register, persist across reload, search, edit, and delete through the real backend", async ({
  page,
}) => {
  const request = page.request;
  await page.goto("/app");
  await expect(
    page.getByRole("heading", { name: "Make room for your first API" }),
  ).toBeVisible();
  await fillProject(page);
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await expect(
    page.getByRole("article", { name: "Payments API" }),
  ).toBeVisible();
  const records = await (await request.get("/api/projects")).json();
  expect(records).toHaveLength(1);
  expect(records[0].description).toBe("Payments and refunds");
  await page.reload();
  const card = page.getByRole("article", { name: "Payments API" });
  await expect(card).toBeVisible();
  await page.getByRole("searchbox").fill("absent");
  await expect(
    page.getByRole("heading", { name: "No matching projects" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Clear search" }).click();
  await card.getByRole("button", { name: "Edit project" }).click();
  await page.getByLabel("Project name").fill("Billing API");
  await page.getByLabel("Description").fill("");
  await page.getByRole("button", { name: "Save changes" }).click();
  await page.reload();
  const updated = page.getByRole("article", { name: "Billing API" });
  await expect(updated).toBeVisible();
  expect(
    (await (await request.get(`/api/projects/${records[0].id}`)).json())
      .description,
  ).toBeNull();
  await updated.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(updated).toBeVisible();
  await updated.getByRole("button", { name: "Delete", exact: true }).click();
  await page
    .getByRole("button", { name: "Delete project", exact: true })
    .click();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "Make room for your first API" }),
  ).toBeVisible();
  expect(await (await request.get("/api/projects")).json()).toEqual([]);
});

test("backend validation preserves the draft and allows correction", async ({
  page,
}) => {
  await page.goto("/app");
  await fillProject(page);
  await page.route("**/api/projects", async (route) => {
    const body = route.request().postDataJSON();
    await route.continue({ postData: JSON.stringify({ ...body, name: "" }) });
  });
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await expect(page.getByRole("alert")).toContainText("at least 1 character");
  await expect(page.getByLabel("Project name")).toHaveValue("Payments API");
  await page.unroute("**/api/projects");
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await expect(
    page.getByRole("article", { name: "Payments API" }),
  ).toBeVisible();
});

test("backend outage shows recovery guidance and refresh reconnects", async ({
  page,
}) => {
  await page.route("**/api/projects", (route) => route.abort());
  await page.goto("/app");
  await expect(page.getByRole("alert")).toContainText(
    "Cannot reach the backend",
  );
  await page.unroute("**/api/projects");
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Make room for your first API" }),
  ).toBeVisible();
});

test("lost confirmation after a committed write prevents duplicate submission", async ({
  page,
}) => {
  const request = page.request;
  await page.goto("/app");
  await fillProject(page);
  let writes = 0;
  await page.route("**/api/projects", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    writes += 1;
    await route.fetch();
    await route.abort();
  });
  await page
    .getByRole("button", { name: "Create project", exact: true })
    .click();
  await expect(page.getByRole("alert")).toContainText("did not confirm");
  await expect(page.getByLabel("Description")).toHaveValue(
    "Payments and refunds",
  );
  await expect(
    page.getByRole("button", { name: "Create project", exact: true }),
  ).toBeDisabled();
  expect(writes).toBe(1);
  await page
    .getByRole("button", { name: "Close and refresh project list" })
    .click();
  await expect(
    page.getByRole("article", { name: "Payments API" }),
  ).toBeVisible();
  expect(await (await request.get("/api/projects")).json()).toHaveLength(1);
});

test("loading state and mobile form remain usable", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  let release: () => void = () => {};
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/api/projects", async (route) => {
    await pending;
    await route.continue();
  });
  await page.goto("/app");
  await expect(page.getByRole("status")).toHaveText("Loading projects…");
  release();
  await expect(
    page.getByRole("heading", { name: "Make room for your first API" }),
  ).toBeVisible();
  await fillProject(page);
  await expect(page.getByRole("dialog")).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});
