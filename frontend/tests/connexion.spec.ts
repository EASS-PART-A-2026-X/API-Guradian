import { test, expect } from "./fixtures";
import { randomUUID } from "node:crypto";

test("Connexion source upload links OpenAPI registration and Python finding evidence", async ({
  page,
}) => {
  const headers = { "X-API-Guardian": "1" };
  await page.request.post("/api/auth/register", {
    headers,
    data: {
      username: randomUUID().replaceAll("-", ""),
      password: "connexion-browser-password",
    },
  });
  const project = await (
    await page.request.post("/api/projects", {
      headers,
      data: { name: "Connexion analysis" },
    })
  ).json();
  await page.goto(`/app#projects/${project.id}`);
  await page
    .getByLabel("Project source ZIP")
    .setInputFiles("tests/fixtures/connexion-project.zip");
  await page
    .getByRole("button", { name: "Analyze source", exact: true })
    .click();
  const routes = page.getByRole("navigation", {
    name: "Discovered entry points",
  });
  await expect(routes.getByRole("button")).toHaveCount(1);
  await routes
    .getByRole("button")
    .filter({ hasText: "/v1/items/{item_id}" })
    .click();
  const detail = page.getByRole("article", { name: "Entry point analysis" });
  await detail.getByRole("tab", { name: /Authentication trace/ }).click();
  await expect(detail).toContainText("operationId handlers.read");
  await detail
    .getByRole("button", {
      name: /View connexion-project\/specs\/api.json line/,
    })
    .first()
    .click();
  await expect(
    detail.getByRole("region", { name: "Source code viewer" }),
  ).toContainText('"operationId": "handlers.read"');
  await page
    .getByRole("navigation", { name: "Workspace navigation" })
    .getByRole("link", { name: "Findings", exact: true })
    .click();
  await page
    .getByRole("link", {
      name: "Caller input reaches a shell command",
      exact: true,
    })
    .click();
  await expect(
    page.getByRole("region", { name: "Finding review", exact: true }),
  ).toContainText("connexion-project/handlers.py");
});
