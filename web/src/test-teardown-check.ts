// SPDX-License-Identifier: Apache-2.0
import { afterAll } from "vitest";

// After a file's tests, take window away for a moment, as Vitest does when it tears down the file's DOM, and let
// whatever is still pending run. Work left behind (a tree still mounted, a timer, a React scheduler task) then
// fails this file with "window is not defined" on every run, instead of now and then in CI when it happens to run
// in the moment between the teardown and the worker's exit.
afterAll(async () => {
  const g = globalThis as Record<string, unknown>;
  const w = g.window;
  delete g.window;
  try {
    await new Promise((resolve) => setTimeout(resolve, 100));
  } finally {
    g.window = w;
  }
});
