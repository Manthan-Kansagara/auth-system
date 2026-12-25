import { expect, type Page } from "@playwright/test";
import { TOTP } from "otpauth";

const MAIL = process.env.MAIL_URL ?? "http://localhost:8025";
export const PASSWORD = "violet anchor teapot 7291";

export const newEmail = (name: string) =>
  `${name}-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`;

/** Wait for an email and return the link in it. */
export async function mailLink(to: string, subject: string): Promise<string> {
  let link = "";
  await expect(async () => {
    const query = encodeURIComponent(`to:"${to}" subject:"${subject}"`);
    const found = await (await fetch(`${MAIL}/api/v1/search?query=${query}`)).json();
    const mail = await (await fetch(`${MAIL}/api/v1/message/${found.messages[0].ID}`)).json();
    link = mail.Text.match(/https?:\/\/\S+/)[0];
  }).toPass({ timeout: 10_000 });
  return link;
}

export async function signUp(page: Page, email: string) {
  await page.goto("/signup");
  await page.getByLabel("Name").fill("Test Person");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Check your email" })).toBeVisible();
  await page.goto(await mailLink(email, "Confirm your email address"));
  await page.getByRole("button", { name: "Confirm email" }).click();
  await expect(page.getByText("Your account is ready")).toBeVisible();
}

export async function fillLogin(page: Page, email: string, password = PASSWORD) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

export async function signedIn(page: Page, email: string) {
  await expect(page.locator(".who")).toHaveText(email);
}

export async function newPerson(page: Page, name: string) {
  const email = newEmail(name);
  await signUp(page, email);
  await fillLogin(page, email);
  await signedIn(page, email);
  return email;
}

export async function turnOnTwoSteps(page: Page) {
  await page.goto("/settings/security");
  await page.getByRole("button", { name: "Set up" }).click();
  const secret = await page.getByLabel("Setup key").innerText();
  const totp = new TOTP({ secret });
  await page.getByLabel("6-digit code").fill(totp.generate());
  await page.getByRole("button", { name: "Turn on" }).click();
  const codes = (await page.getByLabel("Backup codes").innerText()).split("\n");
  await page.getByRole("button", { name: "I saved them" }).click();
  // Each code works once, so later steps use the code of the next 30 seconds.
  return { codes, nextCode: () => totp.generate({ timestamp: Date.now() + 30_000 }) };
}
