import { expect, test } from "@playwright/test";

import { mockLangGraphAPI } from "./utils/mock-api";

test.describe("Skill gallery", () => {
  test("a member can toggle their custom skill while shared skills are read-only", async ({
    page,
  }) => {
    const personal = {
      name: "personal-skill",
      description: "Member skill",
      category: "custom",
      enabled: true,
    };
    mockLangGraphAPI(page, {
      skills: [
        personal,
        {
          name: "shared-skill",
          description: "Built-in skill",
          category: "public",
          enabled: true,
        },
      ],
    });
    await page.route("**/api/v1/auth/me", (route) =>
      route.fulfill({
        json: {
          id: "ordinary",
          email: "ordinary@example.com",
          system_role: "user",
          needs_setup: false,
          permissions: [],
        },
      }),
    );
    await page.route("**/api/skills/personal-skill", async (route) => {
      if (route.request().method() !== "PUT") return route.fallback();
      const { enabled } = route.request().postDataJSON() as {
        enabled: boolean;
      };
      personal.enabled = enabled;
      return route.fulfill({ json: personal });
    });

    await page.goto("/workspace/capabilities");
    await expect(
      page.getByRole("textbox", { name: "Search plugins by name or purpose" }),
    ).toBeEnabled();
    // The preview starts with an SSR admin, so refresh auth before opening Skills.
    const refreshed = page.waitForResponse("**/api/v1/auth/me");
    await page.evaluate(() =>
      document.dispatchEvent(new Event("visibilitychange")),
    );
    await refreshed;
    await page.getByRole("tab", { name: "Skills", exact: true }).click();
    await expect(
      page.getByRole("switch", { name: /shared-skill/ }),
    ).toBeDisabled();
    await page.getByRole("tab", { name: "My skills", exact: true }).click();

    const toggle = page.getByRole("switch", { name: /personal-skill/ });
    await expect(toggle).toBeChecked();
    await toggle.click();
    await expect(toggle).not.toBeChecked();
    await toggle.click();
    await expect(toggle).toBeChecked();
  });

  test("shows a failure and keeps the toggle state when disabling a skill is rejected", async ({
    page,
  }) => {
    mockLangGraphAPI(page, {
      skills: [
        {
          name: "toggle-skill",
          description: "Test skill",
          category: "public",
          enabled: true,
        },
      ],
    });

    void page.route("**/api/suggestions/config", (route) => {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ enabled: false }),
      });
    });

    void page.route("**/api/skills/toggle-skill", (route) => {
      if (route.request().method() === "PUT") {
        return route.fulfill({
          status: 403,
          contentType: "application/json",
          body: JSON.stringify({ detail: "Skill toggle denied" }),
        });
      }
      return route.fallback();
    });

    await page.goto("/workspace/capabilities?tab=skills");
    const toggle = page.getByRole("switch", { name: /toggle-skill/ });

    await expect(page.getByText("toggle-skill")).toBeVisible();
    await expect(toggle).toBeChecked();
    await toggle.click();

    await expect(page.getByText("Skill toggle denied")).toBeVisible();
    await expect(toggle).toBeChecked();
  });
});
