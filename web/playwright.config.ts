// SPDX-License-Identifier: Apache-2.0
import { defineConfig, devices } from "@playwright/test";

// Runs against the compose stack (test/e2e/docker-compose.e2e.yml); see CONTRIBUTING.md, "make e2e".
export default defineConfig({
  testDir: "e2e",
  // The tests share one server, so they run one at a time in a fixed order.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],
  outputDir: "test-results",
  use: {
    baseURL: process.env.STASHYARD_E2E_URL ?? "http://localhost:8080",
    // Kept only for failed tests, as CI artifacts.
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
