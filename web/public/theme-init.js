// SPDX-License-Identifier: Apache-2.0
// Applies the saved theme before the first paint, so an explicit light or dark choice never flashes the system
// theme. A classic, blocking script loaded from <head>: the CSP allows only same-origin scripts (script-src 'self').
// Keep the key and the colours in step with src/theme.ts.
(function () {
  var t = null;
  try {
    t = localStorage.getItem("stashyard.theme");
  } catch {
    // Storage can be blocked (private modes); fall back to the system theme.
  }
  if (t !== "light" && t !== "dark") return;
  var root = document.documentElement;
  root.dataset.theme = t;
  var metas = document.querySelectorAll('meta[name="theme-color"]');
  for (var i = 0; i < metas.length; i++)
    metas[i].setAttribute("content", t === "dark" ? "#11161d" : "#ffffff");
})();
