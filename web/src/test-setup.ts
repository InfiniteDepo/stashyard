// SPDX-License-Identifier: Apache-2.0
import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom does not implement scrolling.
window.scrollTo = () => {};

// Unmount what each test rendered, then let React's scheduler run what it still has queued. Testing Library
// unmounts on its own only where test globals are on, and they are not. A tree left mounted keeps rendering after
// the file's DOM is torn down (a response arriving late), and a scheduler task queued by the last render (passive
// effects) still runs after the unmount; either reads window.event, and fails with "window is not defined" outside
// any test.
afterEach(async () => {
  cleanup();
  await new Promise((resolve) => setTimeout(resolve, 0));
});
