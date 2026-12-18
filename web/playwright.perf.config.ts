// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "@playwright/test";

// The portal's performance budget (perf/portal.perf.ts), against the node test/perf/portal.sh starts.
export default defineConfig({
  testDir: "perf",
  testMatch: "*.perf.ts",
  // One page load at a time, so loads do not compete for the runner's CPUs; and no retries: a retry would hide
  // a slow p95, which is what the budget is for.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [["list"]],
  outputDir: "perf-results/test-output",
  use: { browserName: "chromium", trace: "off", screenshot: "off", video: "off" },
});
