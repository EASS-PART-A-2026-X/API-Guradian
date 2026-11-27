import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";

test("dashboard prioritizes findings, trace navigation and suggestions remain source-linked, dependency scan persists", async ({
  page,
}) => {
  await page.request.post("/api/auth/register", {
    headers: { "X-API-Guardian": "1" },
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "test-password-123",
    },
  });
  const response = await page.request.post("/api/projects", {
    headers: { "X-API-Guardian": "1" },
    data: { name: "Security investigation" },
  });
  const project = await response.json();
  await page.goto(`/#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/security-review.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  const dashboard = page.getByRole("region", {
    name: "Security dashboard",
    exact: true,
  });
  await expect(dashboard).toContainText("High-severity code findings");
  await expect(dashboard).toContainText(
    "Static patterns · exploitability unverified",
  );
  await dashboard
    .getByRole("button", { name: /high Caller input reaches a shell command/ })
    .click();
  const finding = page.getByRole("article", {
    name: "Caller input reaches a shell command",
    exact: true,
  });
  await expect(finding).toBeVisible();
  await expect(finding).toContainText("Untrusted input");
  await expect(finding).toContainText("Local helper call");
  await expect(finding).toContainText("Flagged operation");
  await finding
    .getByRole("button", {
      name: "Open trace path 1 step 3: security-review/service.py line 4",
      exact: true,
    })
    .click();
  const source = page.getByRole("region", { name: "Source code viewer" });
  await expect(
    source.getByLabel("security-review/service.py, line 4", { exact: true }),
  ).toHaveAttribute("aria-current", "location");
  await finding.getByText("Review fix suggestion", { exact: true }).click();
  await expect(finding).toContainText("shell=False");
  await expect(finding).toContainText("not an applied or tested project patch");
  await page.screenshot({
    path: test.info().outputPath("trace-suggestions-desktop.png"),
    fullPage: true,
  });
  const deps = page.getByRole("region", {
    name: "Dependency security",
    exact: true,
  });
  await expect(deps).toContainText(
    "1 exact versions · 1 unresolved declarations",
  );
  await deps
    .getByRole("button", { name: "Scan dependencies with OSV", exact: true })
    .click();
  await expect(deps).toContainText("Lookup completed");
  await expect(deps).toContainText("GHSA-fixture-0001");
  await expect(deps).toContainText("Advisory-listed fixed releases: 1.0");
  await deps
    .getByRole("button", {
      name: "security-review/requirements.txt:1 ↗",
      exact: true,
    })
    .click();
  await expect(
    deps.getByRole("region", { name: "Source code viewer" }),
  ).toContainText("Flask==0.12.2");
  await expect(dashboard).toContainText("Dependency advisory matches");
  await page.reload();
  await expect(deps).toContainText("GHSA-fixture-0001");
  await expect(deps).toContainText("package-version match");
  await page.screenshot({
    path: test.info().outputPath("dashboard-dependencies-desktop.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: test.info().outputPath("dashboard-dependencies-mobile.png"),
    fullPage: true,
  });
});
