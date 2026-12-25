import { defineConfig } from "@playwright/test";

const baseURL = process.env.BASE_URL ?? "http://localhost:5173";

/* The API must be running with an empty rate limiter. See "End-to-end tests" in the README. */
export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  workers: 4,
  fullyParallel: true,
  reporter: "list",
  use: { baseURL, channel: process.env.CI ? undefined : "chrome", trace: "retain-on-failure" },
  webServer: process.env.BASE_URL
    ? undefined
    : { command: "npm run dev", url: baseURL, reuseExistingServer: true },
});
