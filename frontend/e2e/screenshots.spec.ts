import { expect, test } from "@playwright/test";
import { newPerson, turnOnTwoSteps } from "./helpers";

/* Not a check: makes the pictures for the README. Run with SCREENSHOTS=1. */
test("screenshots", async ({ page }) => {
  test.skip(!process.env.SCREENSHOTS);
  const shot = (name: string) =>
    page.screenshot({ path: `../docs/images/${name}.png`, fullPage: true });
  await page.setViewportSize({ width: 1000, height: 760 });
  await page.goto("/login");
  await expect(page.getByRole("link", { name: "Continue with Demo provider" })).toBeVisible();
  await shot("login");
  await newPerson(page, "ann");
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create" }).click();
  await page.getByLabel("Project name").fill("Website");
  await page.getByRole("button", { name: "Add project" }).click();
  await page.getByLabel("Key name").fill("CI");
  await page.getByRole("button", { name: "Create key" }).click();
  await expect(page.getByLabel("New API key")).toBeVisible();
  await page.reload(); // do not photograph the key
  await expect(page.getByText("Website")).toBeVisible();
  await expect(page.getByText("api_key.created")).toBeVisible();
  await shot("organization");
  await turnOnTwoSteps(page);
  await expect(page.getByText("10 backup codes left")).toBeVisible();
  await shot("security");
  await page.setViewportSize({ width: 390, height: 800 });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/settings/sessions");
  await expect(page.getByText("This device")).toBeVisible();
  await shot("devices-phone");
});
