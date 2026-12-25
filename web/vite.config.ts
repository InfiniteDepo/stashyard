// SPDX-License-Identifier: Apache-2.0
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The dev server proxies the API and repository paths to a running node (make run, or the compose stack).
const target = process.env.STASHYARD_URL ?? "http://localhost:8080";
const proxied = [
  "/ansible",
  "/api",
  "/apk",
  "/apt",
  "/bazel",
  "/cargo",
  "/chef",
  "/composer",
  "/conan",
  "/cocoapods",
  "/conda",
  "/cran",
  "/generic",
  "/gitlfs",
  "/go",
  "/helm",
  "/hex",
  "/huggingface",
  "/maven",
  "/npm",
  "/nuget",
  "/pub",
  "/puppet",
  "/pypi",
  "/rpm",
  "/rubygems",
  "/swift",
  "/terraform",
  "/v2",
  "/vagrant",
  "/healthz",
  "/.well-known",
];

export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: {
    // Embedded in the Go binary by internal/portal. public/.gitkeep keeps the directory in git.
    outDir: "../internal/portal/dist",
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    proxy: Object.fromEntries(proxied.map((p) => [p, { target, changeOrigin: false }])),
  },
  test: {
    environment: "jsdom",
    setupFiles: ["src/test-setup.ts", "src/test-teardown-check.ts"],
    include: ["src/**/*.test.{ts,tsx}", "perf/**/*.test.ts"],
    css: false,
  },
});
