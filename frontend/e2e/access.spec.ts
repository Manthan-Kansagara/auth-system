import { expect, test } from "@playwright/test";
import {
  fillLogin,
  mailLink,
  newEmail,
  newPerson,
  signUp,
  signedIn,
  turnOnTwoSteps,
} from "./helpers";

test("invite someone, limit what they can do, use an API key", async ({
  page,
  browser,
  request,
}) => {
  await newPerson(page, "owner");
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create" }).click();
  await page.getByLabel("Project name").fill("Website");
  await page.getByRole("button", { name: "Add project" }).click();
  await expect(page.getByText("Website")).toBeVisible();

  const guest = newEmail("guest");
  await page.getByLabel("Email to invite").fill(guest);
  await page.getByLabel("Role", { exact: true }).selectOption("viewer");
  await page.getByRole("button", { name: "Invite", exact: true }).click();
  await expect(page.getByText(guest).first()).toBeVisible();

  // The invited person has no account yet. After signing up they land on the invitation.
  const other = await (await browser.newContext()).newPage();
  const invitation = await mailLink(guest, "You have been invited");
  await signUp(other, guest);
  await other.goto(invitation);
  await other.getByLabel("Email").fill(guest);
  await other.getByLabel("Password").fill("violet anchor teapot 7291");
  await other.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(other.getByRole("heading", { name: "Join Acme" })).toBeVisible();
  await other.getByRole("button", { name: "Accept invitation" }).click();
  await expect(other.getByText("Website")).toBeVisible();
  await expect(other.getByRole("button", { name: "Add project" })).toHaveCount(0);

  await page.getByLabel("Key name").fill("CI");
  await page.getByRole("button", { name: "Create key" }).click();
  const secret = await page.getByLabel("New API key").innerText();
  const org = page.url().split("/").pop();
  const headers = { Authorization: `Bearer ${secret}` };
  const read = await request.get(`/api/orgs/${org}/projects`, { headers });
  expect((await read.json())[0].name).toBe("Website");
  const write = await request.post(`/api/orgs/${org}/projects`, { headers, data: { name: "x" } });
  expect(write.status()).toBe(403);
});

test("an admin suspends a user", async ({ page, browser }) => {
  const { ADMIN_EMAIL = "", ADMIN_PASSWORD = "" } = process.env;
  test.skip(!ADMIN_EMAIL, "needs ADMIN_EMAIL and ADMIN_PASSWORD of a new admin");
  const other = await (await browser.newContext()).newPage();
  const target = await newPerson(other, "target");

  await fillLogin(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await signedIn(page, ADMIN_EMAIL);
  await page.getByRole("link", { name: "Admin" }).click();
  await expect(page.getByText("needs two-step verification")).toBeVisible();
  await turnOnTwoSteps(page);
  await page.getByRole("link", { name: "Admin" }).click();
  await page.getByLabel("Search by name or email").fill(target);
  await expect(page.getByText("1 found")).toBeVisible();
  await page.getByRole("button", { name: "Suspend" }).click();
  await page.getByRole("button", { name: "Yes, continue" }).click();
  await expect(page.getByText("suspended", { exact: true })).toBeVisible();
  await other.goto("/settings");
  await expect(other.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText("user.suspended").first()).toBeVisible();
});
