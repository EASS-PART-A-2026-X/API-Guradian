import { expect, test } from "./fixtures";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

test("private company invitations, shared finding discussions and removal work across two accounts", async ({
  page,
  browser,
}) => {
  const headers = { "X-API-Guardian": "1" };
  const ownerName = "owner_" + randomUUID().replaceAll("-", "").slice(0, 12);
  const memberName = "member_" + randomUUID().replaceAll("-", "").slice(0, 12);
  await page.request.post("/api/auth/register", {
    headers,
    data: { username: ownerName, password: "company-browser-password" },
  });
  const memberContext = await browser.newContext({
    baseURL: "http://127.0.0.1:5174",
    extraHTTPHeaders: { "X-Guardian-Test-Client": randomUUID() },
  });
  try {
    const memberPage = await memberContext.newPage();
    const registered = await memberContext.request.post("/api/auth/register", {
      headers,
      data: { username: memberName, password: "company-browser-password" },
    });
    const memberId = (await registered.json()).id;
    await page.goto("/app#settings");
    await page
      .getByRole("button", { name: "Create company", exact: true })
      .click();
    await page
      .getByLabel("Company name", { exact: true })
      .fill("Guardian engineering");
    await page.getByRole("button", { name: "Create private company" }).click();
    const companyId = (
      await (await page.request.get("/api/companies")).json()
    )[0].id;
    await expect(page.getByLabel("Active workspace")).toHaveValue(
      String(companyId),
    );
    const management = page.getByRole("region", { name: "Company management" });
    await management
      .getByRole("button", { name: "Invitations", exact: true })
      .click();
    await management
      .getByLabel("Invite by username")
      .fill(memberName.toUpperCase());
    await management.getByRole("button", { name: "Send invitation" }).click();
    await expect(management).toContainText(`@${memberName}`);
    await memberPage.goto("/app#settings");
    await expect(
      memberPage.getByRole("region", { name: "Your company invitations" }),
    ).toContainText("Guardian engineering");
    await memberPage
      .getByRole("button", { name: "Accept", exact: true })
      .click();
    await memberPage
      .getByLabel("Active workspace")
      .selectOption(String(companyId));
    await expect(memberPage).toHaveURL(/#overview$/);
    await memberPage
      .getByRole("link", { name: "View company members" })
      .click();
    await expect(
      memberPage.getByRole("region", { name: "Company management" }),
    ).toContainText(`@${memberName}`);
    await expect(
      memberPage.getByRole("button", { name: "Invitations", exact: true }),
    ).toHaveCount(0);
    await memberPage.getByRole("link", { name: "Back to overview" }).click();
    await page.goto("/app#overview");
    await page
      .getByRole("link", { name: "Manage company", exact: true })
      .click();
    await expect(
      page.getByRole("region", { name: "Company management" }),
    ).toContainText(`@${memberName}`);
    await expect(
      page.getByRole("region", { name: "Profile & account" }),
    ).toHaveCount(0);
    await page.goto("/app#projects");
    await page.getByRole("button", { name: "New project" }).click();
    await page
      .getByLabel("Project name", { exact: true })
      .fill("Team security review");
    await expect(page.getByLabel("Project workspace")).toHaveValue(
      String(companyId),
    );
    await page
      .getByRole("button", { name: "Create project", exact: true })
      .click();
    await expect(page.locator(".project-card")).toContainText(
      "Team security review",
    );
    const project = (
      await (
        await page.request.get("/api/projects", {
          headers: { "X-Company-ID": String(companyId) },
        })
      ).json()
    )[0];
    const analysis = await (
      await page.request.put(`/api/projects/${project.id}/source-analysis`, {
        headers: { ...headers, "Content-Type": "application/zip" },
        data: await readFile("tests/fixtures/security-review.zip"),
      })
    ).json();
    const finding = analysis.code_findings.find(
      (f: { title: string }) =>
        f.title === "Caller input reaches a shell command",
    );
    const findingHash = `#findings?project=${project.id}&finding=${encodeURIComponent(finding.id)}`;
    await memberPage.goto(`/app${findingHash}`);
    const discussion = memberPage.getByRole("region", {
      name: "Finding discussion",
    });
    await discussion
      .getByLabel("Add a comment")
      .fill("I will review validation in this helper.");
    await discussion.getByRole("button", { name: "Post comment" }).click();
    await expect(discussion.getByRole("article")).toContainText(
      `@${memberName}`,
    );
    await page.goto(`/app${findingHash}`);
    await expect(
      page.getByRole("region", { name: "Finding discussion" }),
    ).toContainText("I will review validation in this helper.");
    await memberPage.reload();
    await expect(discussion).toContainText(
      "I will review validation in this helper.",
    );
    await memberPage
      .getByRole("navigation", { name: "Workspace navigation" })
      .getByRole("link", { name: "Projects", exact: true })
      .click();
    await expect(
      memberPage.getByRole("button", { name: "Delete", exact: true }),
    ).toBeDisabled();
    await page.goto("/app#settings");
    await management
      .getByRole("button", { name: "Members", exact: true })
      .click();
    await page.getByLabel(`Role for ${memberName}`).selectOption("admin");
    await expect(page.getByLabel(`Role for ${memberName}`)).toHaveValue(
      "admin",
    );
    page.once("dialog", (d) => d.accept());
    await management
      .getByRole("button", { name: "Remove", exact: true })
      .click();
    await expect(management).not.toContainText(`@${memberName}`);
    expect(
      (await memberPage.request.get(`/api/projects/${project.id}`)).status(),
    ).toBe(404);
    expect(
      (
        await memberPage.request.get(
          `/api/projects/${project.id}/source-analysis`,
        )
      ).status(),
    ).toBe(404);
    await memberPage.goto("/app#settings");
    // Membership refresh returns the removed user to their personal workspace.
    await memberPage
      .getByRole("button", { name: "Refresh company access" })
      .click();
    await expect(memberPage.getByLabel("Active workspace")).toHaveValue(
      "personal",
    );
    await expect(
      memberPage.getByRole("region", { name: "Company association" }),
    ).toContainText("You have no company memberships yet.");
    expect(memberId).toBeGreaterThan(0);
    await page.getByLabel("Active workspace").selectOption("personal");
    await page.goto("/app#projects");
    await expect(page.locator(".project-card")).toHaveCount(0);
  } finally {
    await memberContext.close();
  }
});

test("company controls remain usable on mobile", async ({ page }) => {
  await page.request.post("/api/auth/register", {
    headers: { "X-API-Guardian": "1" },
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "company-mobile-password",
    },
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/app#settings");
  await page
    .getByRole("button", { name: "Create company", exact: true })
    .click();
  await page
    .getByLabel("Company name", { exact: true })
    .fill("Mobile security team");
  await page.getByRole("button", { name: "Create private company" }).click();
  await expect(
    page.getByRole("region", { name: "Company management" }),
  ).toContainText("Mobile security team");
  await page.goto("/app#overview");
  await page.getByRole("link", { name: "Manage company", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Company management" }),
  ).toContainText("owner");
  await expect(
    page.getByRole("link", { name: "Back to overview" }),
  ).toBeInViewport();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: test.info().outputPath("company-management-mobile.png"),
    fullPage: true,
  });
});
