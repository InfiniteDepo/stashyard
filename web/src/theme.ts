// SPDX-License-Identifier: Apache-2.0
// Light and dark themes: follow the system by default, or the choice saved in this browser.

export type Theme = "system" | "light" | "dark";
const key = "stashyard.theme";

export function savedTheme(): Theme {
  const v = localStorage.getItem(key);
  return v === "light" || v === "dark" ? v : "system";
}

export function applyTheme(t: Theme) {
  if (t === "system") {
    localStorage.removeItem(key);
    delete document.documentElement.dataset.theme;
  } else {
    localStorage.setItem(key, t);
    document.documentElement.dataset.theme = t;
  }
}
