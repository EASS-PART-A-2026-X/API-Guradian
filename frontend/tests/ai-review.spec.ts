import { expect, test } from "./fixtures";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

test("local AI review previews source, saves separately, links to code and preserves a saved review on failure", async ({
  page,
}) => {
  const headers = { "X-API-Guardian": "1" };
  await page.request.post("/api/auth/register", {
    headers,
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "ai-review-password-123",
    },
  });
  const project = await (
    await page.request.post("/api/projects", {
      headers,
      data: { name: "AI source review" },
    })
  ).json();
  const analysis = await (
    await page.request.put(`/api/projects/${project.id}/source-analysis`, {
      headers: { ...headers, "Content-Type": "application/zip" },
      data: await readFile("tests/fixtures/security-review.zip"),
    })
  ).json();
  await page.goto("/app#findings");
  await page
    .getByRole("button", {
      name: "Caller input reaches a shell command",
      exact: true,
    })
    .click();
  const panel = page.getByRole("region", {
    name: "AI review",
    exact: true,
  });
  await panel.getByRole("button", { name: "Open AI review" }).click();
  await expect(
    panel.getByRole("button", { name: "Generate AI review", exact: true }),
  ).toBeDisabled();
  await panel.getByText(/Preview source sent to Google Gemini/).click();
  await expect(panel).toContainText(
    "Google’s free tier may use submitted content",
  );
  await expect(panel.locator(".ai-source-preview")).toContainText(
    "security-review/app.py",
  );
  await panel.getByRole("checkbox").check();
  await panel
    .getByRole("button", { name: "Generate AI review", exact: true })
    .click();
  const result = panel.getByRole("article", {
    name: "AI-generated explanation",
  });
  await expect(result).toContainText("offline-browser-model");
  await expect(result).toContainText("AI-generated · unverified");
  await result.locator(".source-jump").first().click();
  await expect(
    page.getByRole("region", { name: "Source code viewer" }),
  ).toContainText("security-review/service.py");
  expect(
    await (
      await page.request.get(`/api/projects/${project.id}/source-analysis`)
    ).json(),
  ).toEqual(analysis);
  await page.reload();
  await page
    .getByRole("button", {
      name: "Caller input reaches a shell command",
      exact: true,
    })
    .click();
  await panel.getByRole("button", { name: "Open AI review" }).click();
  await expect(result).toContainText(
    "Review the operation before trusting request input.",
  );
  await page.route(`**/api/projects/${project.id}/ai-review`, (route) =>
    route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({
        detail: "Local AI is unavailable. Saved reviews are preserved.",
      }),
    }),
  );
  await panel.getByRole("checkbox").check();
  await panel.getByRole("button", { name: "Generate a new AI review" }).click();
  await expect(panel.getByRole("alert")).toContainText(
    "Local AI is unavailable",
  );
  await expect(result).toContainText(
    "Review the operation before trusting request input.",
  );
  await page.screenshot({
    path: test.info().outputPath("local-ai-review.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});

test("missing local model explains setup while deterministic findings remain usable", async ({
  page,
}) => {
  const headers = { "X-API-Guardian": "1" };
  await page.request.post("/api/auth/register", {
    headers,
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "ai-offline-password-123",
    },
  });
  const project = await (
    await page.request.post("/api/projects", {
      headers,
      data: { name: "Offline AI" },
    })
  ).json();
  await page.request.put(`/api/projects/${project.id}/source-analysis`, {
    headers: { ...headers, "Content-Type": "application/zip" },
    data: await readFile("tests/fixtures/security-review.zip"),
  });
  await page.route("**/api/ai/status", (route) =>
    route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ ready: false }),
    }),
  );
  await page.goto("/app#findings");
  await page
    .getByRole("button", {
      name: "Caller input reaches a shell command",
      exact: true,
    })
    .click();
  const panel = page.getByRole("region", {
    name: "AI review",
    exact: true,
  });
  await panel.getByRole("button", { name: "Open AI review" }).click();
  await expect(panel).toContainText("AI is not ready");
  await expect(
    panel.getByRole("button", { name: "Generate AI review", exact: true }),
  ).toBeDisabled();
  await expect(
    page.getByRole("region", { name: "Source code viewer" }),
  ).toBeVisible();
});
