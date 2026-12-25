import { expect, test } from "@playwright/test";
import {
  PASSWORD,
  fillLogin,
  mailLink,
  newEmail,
  newPerson,
  signedIn,
  turnOnTwoSteps,
} from "./helpers";

test("sign up, stay signed in after a reload, sign out in every tab", async ({ page, context }) => {
  const email = await newPerson(page, "ann");
  await page.reload();
  await signedIn(page, email);
  // Nothing useful for a script that runs in the page.
  expect(await page.evaluate(() => JSON.stringify(localStorage) + document.cookie)).toBe("{}");
  const second = await context.newPage();
  await second.goto("/settings");
  await signedIn(second, email);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(second.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("wrong password shows an error", async ({ page }) => {
  await fillLogin(page, newEmail("nobody"), "wrong password");
  await expect(page.getByRole("alert")).toHaveText("Wrong email or password");
});

test("reset a forgotten password", async ({ page, browser }) => {
  const email = await newPerson(page, "ann");
  const other = await (await browser.newContext()).newPage();
  await other.goto("/forgot-password");
  await other.getByLabel("Email").fill(email);
  await other.getByRole("button", { name: "Send link" }).click();
  await other.goto(await mailLink(email, "Reset your password"));
  await other.getByLabel("New password").fill("maple river candle 5528");
  await other.getByRole("button", { name: "Save password" }).click();
  await expect(other.getByText("Your password was changed")).toBeVisible();
  await page.goto("/settings"); // the first browser was signed out
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await fillLogin(page, email, "maple river candle 5528");
  await signedIn(page, email);
});

test("sign in with an email link", async ({ page, browser }) => {
  const email = await newPerson(page, "ann");
  const other = await (await browser.newContext()).newPage();
  await other.goto("/login");
  await other.getByRole("button", { name: "Email me a sign-in link" }).click();
  await other.getByLabel("Email").fill(email);
  await other.getByRole("button", { name: "Email me a link" }).click();
  await other.goto(await mailLink(email, "Your sign-in link"));
  await other.getByRole("button", { name: "Sign in" }).click();
  await signedIn(other, email);
});

test("two-step verification with app and backup code", async ({ page }) => {
  const email = await newPerson(page, "ann");
  const { codes, nextCode } = await turnOnTwoSteps(page);
  await expect(page.getByText("10 backup codes left")).toBeVisible();

  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await fillLogin(page, email);
  await page.getByLabel("6-digit code").fill("000000");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toHaveText("That code is not correct");
  await page.getByLabel("6-digit code").fill(nextCode());
  await page.getByRole("button", { name: "Continue" }).click();
  await signedIn(page, email);

  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await fillLogin(page, email);
  await page.getByRole("button", { name: "Use a backup code" }).click();
  await page.getByLabel("Backup code").fill(codes[0]);
  await page.getByRole("button", { name: "Continue" }).click();
  await signedIn(page, email);
});

test("add a passkey and sign in with it", async ({ page, context }) => {
  // Chrome's built-in virtual device does what a fingerprint reader does.
  const devtools = await context.newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const email = await newPerson(page, "ann");
  await page.goto("/settings/security");
  await page.getByLabel("Name for this device").fill("Test laptop");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByText("Test laptop")).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByRole("button", { name: "Use a passkey" }).click();
  await signedIn(page, email);
});

test("social login, then return to the page that was asked for", async ({ page }) => {
  const email = newEmail("social");
  await page.goto("/settings/activity");
  await page.getByRole("link", { name: "Continue with Demo provider" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Allow" }).click();
  await signedIn(page, email);
  await expect(page).toHaveURL(/\/settings\/activity$/);
  await expect(page.getByText("identity.linked")).toBeVisible();
});

test("the next person does not land on the page of the person before", async ({ page }) => {
  await newPerson(page, "ann");
  await page.goto("/settings/activity");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await newPerson(page, "bob");
  await expect(page).toHaveURL(/\/organizations$/);
});

test("linking an account that belongs to someone else explains why", async ({ page, browser }) => {
  const taken = newEmail("social");
  const other = await (await browser.newContext()).newPage();
  await other.goto("/login");
  await other.getByRole("link", { name: "Continue with Demo provider" }).click();
  await other.getByLabel("Email").fill(taken);
  await other.getByRole("button", { name: "Allow" }).click();
  await signedIn(other, taken);
  await newPerson(page, "bob");
  await page.goto("/settings/security");
  await page.getByRole("button", { name: "Link Demo provider" }).click();
  await page.getByLabel("Email").fill(taken);
  await page.getByRole("button", { name: "Allow" }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "That account is already linked to another user",
  );
});

test("end the session of another device", async ({ page, browser }) => {
  const email = await newPerson(page, "ann");
  const phone = await (await browser.newContext({ userAgent: "Pocket phone" })).newPage();
  await fillLogin(phone, email);
  await signedIn(phone, email);
  await page.goto("/settings/sessions");
  const row = page.getByRole("listitem").filter({ hasText: "Pocket phone" });
  await row.getByRole("button", { name: "Sign out" }).click();
  await expect(row).toHaveCount(0);
  await phone.reload();
  await expect(phone.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("a sensitive action asks for the password again", async ({ page }) => {
  await newPerson(page, "ann");
  await page.goto("/settings/security");
  // Pretend that the last sign-in was long ago.
  let first = true;
  await page.route("**/api/me/totp/setup", async (route) => {
    if (!first) return route.continue();
    first = false;
    await route.fulfill({ status: 403, json: { code: "reauth_required", message: "Confirm" } });
  });
  await page.getByRole("button", { name: "Set up" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password").fill("not my password");
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog.getByRole("alert")).toHaveText("That password is not correct");
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByLabel("Setup key")).toBeVisible();
});
