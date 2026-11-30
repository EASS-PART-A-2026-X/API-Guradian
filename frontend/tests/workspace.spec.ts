import { expect, test } from "./fixtures";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

const headers = { "X-API-Guardian": "1" };
test.beforeEach(async ({ page }) => {
  const response = await page.request.post("/api/auth/register", {
    headers,
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "workspace-password-123",
    },
  });
  expect(response.status()).toBe(201);
});

test("workspace navigation connects inventory, evidence, persisted triage, dependencies and history", async ({
  page,
}) => {
  const project = await (
    await page.request.post("/api/projects", {
      headers,
      data: { name: "Workspace review" },
    })
  ).json();
  const upload = await page.request.put(
    `/api/projects/${project.id}/source-analysis`,
    {
      headers: { ...headers, "Content-Type": "application/zip" },
      data: await readFile("tests/fixtures/security-review.zip"),
    },
  );
  expect(upload.status()).toBe(200);
  const analysis = await upload.json();
  await page.goto("/app#overview");
  const navigation = page.getByRole("navigation", {
    name: "Workspace navigation",
  });
  await expect(navigation.getByRole("link")).toHaveCount(8);
  await expect(page.locator(".sidebar")).toHaveCSS(
    "background-color",
    "rgb(16, 37, 31)",
  );
  await expect(page.locator(".ws-metrics")).toContainText(
    String(analysis.endpoints.length),
  );
  await page.screenshot({
    path: test.info().outputPath("workspace-overview.png"),
    fullPage: true,
  });
  await navigation.getByRole("link", { name: "Findings", exact: true }).click();
  await page
    .getByRole("combobox", { name: "Category", exact: true })
    .selectOption("4");
  await page
    .getByRole("link", {
      name: "Caller input reaches a shell command",
      exact: true,
    })
    .first()
    .click();
  await expect(page).toHaveURL(/#findings\?.*finding=/);
  await expect(page.locator(".ws-table")).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "Back to findings" }),
  ).toBeInViewport();
  const review = page.getByRole("region", {
    name: "Finding review",
    exact: true,
  });
  await expect(
    review.getByRole("region", { name: "Source code viewer" }),
  ).toBeVisible();
  await review
    .getByRole("combobox", { name: "Review status", exact: true })
    .selectOption("reviewing");
  await review
    .getByLabel("Review note")
    .fill("Confirm shell command input is validated.");
  await review.getByRole("button", { name: "Save review" }).click();
  await expect(review.getByRole("status")).toContainText("Review saved");
  await page.reload();
  await expect(review.getByLabel("Review note")).toHaveValue(
    "Confirm shell command input is validated.",
  );
  await page.getByRole("link", { name: "Back to findings" }).click();
  await expect(
    page.getByRole("combobox", { name: "Category", exact: true }),
  ).toHaveValue("4");
  await expect(
    page.getByRole("region", { name: "Finding review", exact: true }),
  ).toHaveCount(0);
  await page.goBack();
  await expect(review.getByLabel("Review note")).toHaveValue(
    "Confirm shell command input is validated.",
  );
  await navigation
    .getByRole("link", { name: "Entry points", exact: true })
    .click();
  const endpoint = analysis.endpoints.at(-1);
  await page.getByLabel("Search entry points").fill(endpoint.path);
  await page
    .locator(".ws-table")
    .getByRole("link", { name: endpoint.path, exact: true })
    .first()
    .click();
  await expect(page).toHaveURL(
    new RegExp(`entry=${encodeURIComponent(endpoint.id)}`),
  );
  await expect(
    page.getByRole("article", { name: "Entry point analysis" }),
  ).toContainText(endpoint.path);
  await navigation
    .getByRole("link", { name: "Dependencies", exact: true })
    .click();
  await expect(page.locator(".ws-table")).toContainText("flask");
  await page
    .getByRole("combobox", { name: "Project to inspect" })
    .selectOption(String(project.id));
  await expect(
    page.getByRole("button", { name: "Scan dependencies with OSV" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Scan dependencies with OSV" })
    .click();
  await expect(page.locator(".dependency-scan-state")).toContainText(
    "Lookup completed",
  );
  await expect(page.locator(".ws-table")).toContainText("GHSA-fixture-0001");
  await navigation
    .getByRole("link", { name: "Scan history", exact: true })
    .click();
  await expect(page.locator(".ws-history")).toContainText("Workspace review");
  await expect(page.locator(".ws-history")).toContainText(analysis.sha256);
  await page.request.put(`/api/projects/${project.id}/source-analysis`, {
    headers: { ...headers, "Content-Type": "application/zip" },
    data: await readFile("tests/fixtures/python-project.zip"),
  });
  await page.getByRole("button", { name: "Refresh workspace" }).click();
  await expect(page.locator(".ws-history")).toContainText(
    "Compared with the previous source analysis",
  );
  await page.screenshot({
    path: test.info().outputPath("workspace-history.png"),
    fullPage: true,
  });
});

test("saved report stays unchanged after another source import and exports Markdown and JSON", async ({
  page,
}) => {
  const project = await (
    await page.request.post("/api/projects", {
      headers,
      data: { name: "Release API" },
    })
  ).json();
  await page.request.put(`/api/projects/${project.id}/source-analysis`, {
    headers: { ...headers, "Content-Type": "application/zip" },
    data: await readFile("tests/fixtures/python-project.zip"),
  });
  await page.goto("/app#reports");
  await page.getByLabel("Report title").fill("Release review");
  await page.getByRole("button", { name: "Save report", exact: true }).click();
  const saved = page.getByRole("region", { name: "Saved report", exact: true });
  await expect(saved).toContainText("Release API");
  await expect(saved).toContainText("4 entry points");
  const downloadEvent = page.waitForEvent("download");
  await saved.getByRole("button", { name: "Download Markdown" }).click();
  expect((await downloadEvent).suggestedFilename()).toMatch(/\.md$/);
  const jsonEvent = page.waitForEvent("download");
  await saved.getByRole("button", { name: "Download JSON" }).click();
  expect((await jsonEvent).suggestedFilename()).toMatch(/\.json$/);
  await page.request.put(`/api/projects/${project.id}/source-analysis`, {
    headers: { ...headers, "Content-Type": "application/zip" },
    data: await readFile("tests/fixtures/security-review.zip"),
  });
  await page.reload();
  await page
    .getByRole("button", { name: "Release review", exact: true })
    .click();
  await expect(saved).toContainText("4 entry points");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete report" }).click();
  await expect(page.getByText("No saved reports yet.")).toBeVisible();
});

test("settings persist and mobile navigation remains usable without horizontal page overflow", async ({
  page,
}) => {
  await page.goto("/app#settings");
  await page.getByLabel("Display name").fill("Guardian reviewer");
  await page.getByLabel("Default workspace page").selectOption("overview");
  await page.getByLabel("Default findings severity").selectOption("high");
  await page.getByRole("button", { name: "Save preferences" }).click();
  await expect(page.getByRole("status")).toContainText("Preferences saved");
  await page.goto("/app");
  await expect(page).toHaveURL(/#overview$/);
  await expect(page.locator(".sidebar-footer")).toContainText(
    "Guardian reviewer",
  );
  await page.goto("/app#findings");
  await expect(
    page.getByRole("combobox", { name: "Severity", exact: true }),
  ).toHaveValue("high");
  await page.setViewportSize({ width: 390, height: 844 });
  await page
    .getByRole("button", { name: "Toggle workspace navigation" })
    .click();
  const navigation = page.getByRole("navigation", {
    name: "Workspace navigation",
  });
  await expect(navigation).toBeVisible();
  await page.screenshot({
    path: test.info().outputPath("workspace-mobile-navigation.png"),
  });
  await navigation.getByRole("link", { name: "Findings", exact: true }).click();
  await expect(
    page.getByRole("combobox", { name: "Severity", exact: true }),
  ).toHaveValue("high");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page
    .getByRole("button", { name: "Toggle workspace navigation" })
    .click();
  await navigation.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByLabel("Display name")).toHaveValue(
    "Guardian reviewer",
  );
  await page.screenshot({
    path: test.info().outputPath("workspace-mobile.png"),
    fullPage: true,
  });
});
