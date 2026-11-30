import { expect, test } from "./fixtures";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { Browser, Page } from "@playwright/test";

const headers = { "X-API-Guardian": "1" };
async function register(page: Page) {
  const username = "audit_" + randomUUID().replaceAll("-", "").slice(0, 16);
  const response = await page.request.post("/api/auth/register", {
    headers,
    data: { username, password: "adversarial-browser-password" },
  });
  expect(response.status()).toBe(201);
  return { ...(await response.json()), username };
}
async function account(browser: Browser) {
  const context = await browser.newContext({
    baseURL: "http://127.0.0.1:5174",
    extraHTTPHeaders: { "X-Guardian-Test-Client": randomUUID() },
  });
  const page = await context.newPage();
  return { context, page, user: await register(page) };
}
async function company(page: Page) {
  const response = await page.request.post("/api/companies", {
    headers,
    data: { name: "Adversarial review team" },
  });
  expect(response.status()).toBe(201);
  return (await response.json()).id as number;
}

test("lost company creation confirmation blocks duplicate submission until reconciliation", async ({
  page,
}) => {
  await register(page);
  await page.goto("/app#settings");
  await page
    .getByRole("button", { name: "Create company", exact: true })
    .click();
  await page
    .getByLabel("Company name", { exact: true })
    .fill("Created despite lost response");
  await page.route("**/api/companies", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    expect((await route.fetch()).status()).toBe(201);
    await route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Synthetic lost confirmation" }),
    });
  });
  await page.getByRole("button", { name: "Create private company" }).click();
  await expect(
    page
      .getByRole("region", { name: "Company association" })
      .getByRole("alert"),
  ).toContainText("confirm");
  await expect(
    page.getByRole("button", { name: "Create private company" }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "Refresh company access" }).click();
  await expect(
    page.getByRole("button", { name: "Create private company" }),
  ).toHaveCount(0);
  expect(await (await page.request.get("/api/companies")).json()).toHaveLength(
    1,
  );
  await expect(
    page.getByRole("region", { name: "Company association" }),
  ).toContainText("Created despite lost response");
});

test("unknown usernames, revoked invitations and declining recover without granting access", async ({
  page,
  browser,
}) => {
  await register(page);
  const recipient = await account(browser);
  try {
    const cid = await company(page);
    await page.goto("/app#overview");
    await page.getByLabel("Active workspace").selectOption(String(cid));
    await page
      .getByRole("link", { name: "Manage company", exact: true })
      .click();
    const management = page.getByRole("region", { name: "Company management" });
    await management
      .getByRole("button", { name: "Invitations", exact: true })
      .click();
    await management
      .getByLabel("Invite by username")
      .fill("missing_" + randomUUID().slice(0, 8));
    await management.getByRole("button", { name: "Send invitation" }).click();
    await expect(
      page
        .getByRole("region", { name: "Company workspace management" })
        .getByRole("alert"),
    ).toContainText("No registered user");
    await management
      .getByLabel("Invite by username")
      .fill(recipient.user.username);
    await management.getByRole("button", { name: "Send invitation" }).click();
    await expect(management).toContainText(`@${recipient.user.username}`);
    await recipient.page.goto("/app#settings");
    await expect(
      recipient.page.getByRole("button", { name: "Accept", exact: true }),
    ).toBeVisible();
    await management
      .getByRole("button", { name: "Revoke", exact: true })
      .click();
    await expect(
      management.getByRole("button", { name: "Revoke", exact: true }),
    ).toHaveCount(0);
    await recipient.page
      .getByRole("button", { name: "Accept", exact: true })
      .click();
    await expect(
      recipient.page
        .getByRole("region", { name: "Company association" })
        .getByRole("alert"),
    ).toContainText("not found or expired");
    expect(
      await (await recipient.page.request.get("/api/companies")).json(),
    ).toEqual([]);
    await recipient.page
      .getByRole("button", { name: "Refresh company access" })
      .click();
    await expect(
      recipient.page.getByRole("button", { name: "Accept", exact: true }),
    ).toHaveCount(0);
    await management
      .getByLabel("Invite by username")
      .fill(recipient.user.username);
    await management.getByRole("button", { name: "Send invitation" }).click();
    await expect(
      management.getByRole("button", { name: "Revoke", exact: true }),
    ).toBeVisible();
    await recipient.page
      .getByRole("button", { name: "Refresh company access" })
      .click();
    await recipient.page
      .getByRole("button", { name: "Decline", exact: true })
      .click();
    await expect(
      recipient.page.getByRole("button", { name: "Accept", exact: true }),
    ).toHaveCount(0);
    expect(
      await (await recipient.page.request.get("/api/companies")).json(),
    ).toEqual([]);
  } finally {
    await recipient.context.close();
  }
});

test("an admin demoted while their invitation form is open cannot invite or appoint users", async ({
  page,
  browser,
}) => {
  await register(page);
  const admin = await account(browser);
  const target = await account(browser);
  try {
    const cid = await company(page);
    expect(
      (
        await page.request.post(`/api/companies/${cid}/invitations`, {
          headers,
          data: { username: admin.user.username },
        })
      ).status(),
    ).toBe(201);
    expect(
      (
        await admin.page.request.post(
          `/api/company-invitations/${cid}/accept`,
          { headers },
        )
      ).status(),
    ).toBe(200);
    expect(
      (
        await page.request.put(
          `/api/companies/${cid}/members/${admin.user.id}`,
          { headers, data: { role: "admin" } },
        )
      ).status(),
    ).toBe(200);
    await admin.page.goto("/app#overview");
    await admin.page.getByLabel("Active workspace").selectOption(String(cid));
    await admin.page
      .getByRole("link", { name: "Manage company", exact: true })
      .click();
    await expect(
      admin.page.getByRole("button", { name: "Make owner", exact: true }),
    ).toHaveCount(0);
    await expect(
      admin.page.getByRole("combobox", { name: /Role for/ }),
    ).toHaveCount(0);
    await admin.page
      .getByRole("button", { name: "Invitations", exact: true })
      .click();
    await admin.page
      .getByLabel("Invite by username")
      .fill(target.user.username);
    expect(
      (
        await page.request.put(
          `/api/companies/${cid}/members/${admin.user.id}`,
          { headers, data: { role: "member" } },
        )
      ).status(),
    ).toBe(200);
    await admin.page.getByRole("button", { name: "Send invitation" }).click();
    await expect(
      admin.page
        .getByRole("region", { name: "Company workspace management" })
        .getByRole("alert"),
    ).toContainText("owner or admin");
    expect(
      await (await target.page.request.get("/api/company-invitations")).json(),
    ).toEqual([]);
    await admin.page.reload();
    await expect(
      admin.page.getByRole("button", { name: "Invitations", exact: true }),
    ).toHaveCount(0);
    await expect(
      admin.page.getByRole("button", { name: "Remove", exact: true }),
    ).toHaveCount(0);
  } finally {
    await admin.context.close();
    await target.context.close();
  }
});

test("late responses from a company cannot overwrite the personal workspace after switching", async ({
  page,
}) => {
  await register(page);
  const cid = await company(page);
  await page.request.post("/api/projects", {
    headers,
    data: { name: "Personal private project" },
  });
  await page.request.post("/api/projects", {
    headers,
    data: { name: "Company shared project", company_id: cid },
  });
  await page.goto("/app#projects");
  let release!: () => void;
  let started!: () => void;
  let finished!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const pending = new Promise<void>((resolve) => {
    started = resolve;
  });
  const done = new Promise<void>((resolve) => {
    finished = resolve;
  });
  await page.route("**/api/workspace", async (route) => {
    if (route.request().headers()["x-company-id"] !== String(cid))
      return route.continue();
    const response = await route.fetch();
    started();
    await gate;
    try {
      await route.fulfill({ response });
    } finally {
      finished();
    }
  });
  await page.getByLabel("Active workspace").selectOption(String(cid));
  await pending;
  await page.getByLabel("Active workspace").selectOption("personal");
  release();
  await done;
  await page
    .getByRole("navigation", { name: "Workspace navigation" })
    .getByRole("link", { name: "Projects", exact: true })
    .click();
  await expect(page.locator(".project-card")).toContainText(
    "Personal private project",
  );
  await expect(page.locator(".project-card")).not.toContainText(
    "Company shared project",
  );
  await expect(page.getByLabel("Active workspace")).toHaveValue("personal");
});

test("signing out of a company clears its workspace for a different account", async ({
  page,
  browser,
}) => {
  await register(page);
  const target = await account(browser);
  try {
    const cid = await company(page);
    await page.request.post("/api/projects", {
      headers,
      data: { name: "Company confidential project", company_id: cid },
    });
    await page.goto("/app#overview");
    await page.getByLabel("Active workspace").selectOption(String(cid));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page
      .getByLabel("Username", { exact: true })
      .fill(target.user.username);
    await page
      .getByLabel("Password", { exact: true })
      .fill("adversarial-browser-password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByLabel("Active workspace")).toHaveValue("personal");
    await expect(
      page.getByLabel("Active workspace").getByRole("option"),
    ).toHaveCount(1);
    await expect(
      page.getByRole("link", { name: "Manage company", exact: true }),
    ).toHaveCount(0);
    await page.goto("/app#projects");
    await expect(page.locator(".project-card")).toHaveCount(0);
    expect((await page.request.get(`/api/companies/${cid}`)).status()).toBe(
      404,
    );
  } finally {
    await target.context.close();
  }
});

test("discussion text is escaped and own edits and moderation persist through reload", async ({
  page,
  browser,
}) => {
  const owner = await register(page);
  const member = await account(browser);
  try {
    const cid = await company(page);
    await page.request.post(`/api/companies/${cid}/invitations`, {
      headers,
      data: { username: member.user.username },
    });
    await member.page.request.post(`/api/company-invitations/${cid}/accept`, {
      headers,
    });
    const pid = (
      await (
        await page.request.post("/api/projects", {
          headers,
          data: { name: "Comment review", company_id: cid },
        })
      ).json()
    ).id;
    const analysis = await (
      await page.request.put(`/api/projects/${pid}/source-analysis`, {
        headers: { ...headers, "Content-Type": "application/zip" },
        data: await readFile("tests/fixtures/security-review.zip"),
      })
    ).json();
    const fid = analysis.code_findings[0].id;
    const link = `/app#findings?project=${pid}&finding=${encodeURIComponent(fid)}`;
    await member.page.goto("/app#overview");
    await member.page.getByLabel("Active workspace").selectOption(String(cid));
    await member.page.goto(link);
    const discussion = member.page.getByRole("region", {
      name: "Finding discussion",
    });
    const content = '<img src=x onerror="alert(1)"> is source text, not markup';
    await discussion.getByLabel("Add a comment").fill(content);
    await discussion.getByRole("button", { name: "Post comment" }).click();
    await expect(discussion.getByRole("article")).toContainText(content);
    await expect(discussion.locator("img")).toHaveCount(0);
    await discussion.getByRole("button", { name: "Edit comment" }).click();
    await discussion
      .getByLabel("Edit your comment")
      .fill("Edited by the original author");
    await discussion.getByRole("button", { name: "Save comment" }).click();
    await expect(discussion.getByRole("article")).toContainText("edited");
    await member.page.reload();
    await expect(discussion).toContainText("Edited by the original author");
    await page.goto("/app#overview");
    await page.getByLabel("Active workspace").selectOption(String(cid));
    await page.goto(link);
    const moderation = page.getByRole("region", { name: "Finding discussion" });
    await expect(
      moderation.getByRole("button", { name: "Edit comment" }),
    ).toHaveCount(0);
    page.once("dialog", (d) => d.accept());
    await moderation.getByRole("button", { name: "Delete comment" }).click();
    await expect(moderation.getByRole("article")).toHaveCount(0);
    await moderation.getByText(/Review activity/).click();
    await expect(moderation).toContainText(
      `@${owner.username} removed a comment`,
    );
    await member.page.reload();
    await expect(discussion.getByRole("article")).toHaveCount(0);
  } finally {
    await member.context.close();
  }
});
