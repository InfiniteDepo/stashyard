// SPDX-License-Identifier: Apache-2.0
// Checks the colour tokens numerically: every pair the portal draws meets WCAG 2.1 AA in both themes, with the
// relative-luminance formula of WCAG 2.1 (4.5:1 for text, 3:1 for borders, focus rings and other UI boundaries).
// The focus ring sits 2px outside the control (outline-offset), so it is checked against the surfaces only.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(join(import.meta.dirname, "tokens.css"), "utf8");
const components = readFileSync(join(import.meta.dirname, "components.css"), "utf8");

/** The light and dark value of each token defined with light-dark(#rrggbb, #rrggbb). */
function colourTokens(source: string): Map<string, [string, string]> {
  const out = new Map<string, [string, string]>();
  for (const m of source.matchAll(/(--[\w-]+):\s*light-dark\((#[0-9a-f]{6}),\s*(#[0-9a-f]{6})\)/gi)) {
    out.set(m[1] as string, [m[2] as string, m[3] as string]);
  }
  return out;
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  }) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const text = 4.5;
const ui = 3;
const surfaces = ["--bg", "--surface-1", "--surface-2"];
const tints = ["--accent-tint", "--success-tint", "--warning-tint", "--danger-tint", "--info-tint"];

/** [foreground, background, minimum ratio] for every pair the stylesheets use. */
const pairs: [string, string, number][] = [
  ...surfaces.flatMap((s): [string, string, number][] => [
    ["--text", s, text],
    ["--text-muted", s, text],
    ["--text-faint", s, text],
    ["--link", s, text],
    ["--danger", s, text],
    ["--success", s, text],
    ["--warning", s, text],
    ["--info", s, text],
    ["--border-strong", s, ui],
    ["--focus", s, ui],
    ["--accent", s, ui],
    ["--chart-1", s, ui],
    ["--chart-1-hover", s, ui],
  ]),
  // A hovered chart column stands on the hover band.
  ["--chart-1", "--surface-3", ui],
  ["--chart-1-hover", "--surface-3", ui],
  ["--text", "--surface-3", text],
  ["--text-muted", "--surface-3", text],
  ["--accent", "--bg", text],
  ["--accent", "--surface-1", text],
  ["--on-accent", "--accent", text],
  ["--on-accent", "--accent-hover", text],
  // The current-page indicator: an accent bar on the accent tint.
  ["--accent", "--accent-tint", ui],
  ...tints.flatMap((t): [string, string, number][] => [
    ["--text", t, text],
    ["--text-muted", t, text],
    ["--link", t, text],
  ]),
  ["--success", "--success-tint", text],
  ["--warning", "--warning-tint", text],
  ["--danger", "--danger-tint", text],
  ["--info", "--info-tint", text],
  ["--violet", "--violet-tint", text],
  ...["critical", "high", "medium", "low", "unknown"].map((s): [string, string, number] => [
    `--sev-${s}`,
    `--sev-${s}-tint`,
    text,
  ]),
  // Every badge tone: its text and icon colour on its own background, read from components.css.
  ...badgePairs(components),
];

/** [--badge-fg, --badge-bg] of the base .badge rule and of each .badge-<tone> rule. */
function badgePairs(source: string): [string, string, number][] {
  const out: [string, string, number][] = [];
  for (const m of source.matchAll(/\.badge(?:-[\w]+)? \{([^}]*)\}/g)) {
    const fg = /--badge-fg:\s*var\((--[\w-]+)\)/.exec(m[1] as string)?.[1];
    const bg = /--badge-bg:\s*var\((--[\w-]+)\)/.exec(m[1] as string)?.[1];
    if (fg && bg) out.push([fg, bg, text]);
  }
  return out;
}

describe("colour tokens", () => {
  const tokens = colourTokens(css);

  it("reads every colour token defined with light-dark()", () => {
    expect(tokens.size).toBe(css.match(/^\s*--[\w-]+:\s*light-dark\(#/gm)?.length);
    expect(tokens.size).toBeGreaterThan(30);
  });

  it("checks the colours of every badge tone", () => {
    // neutral (the base rule) plus 6 roles and 5 severities
    expect(badgePairs(components)).toHaveLength(12);
  });

  for (const [theme, index] of [
    ["light", 0],
    ["dark", 1],
  ] as const) {
    it.each(pairs)(`${theme}: %s on %s meets %d:1`, (fg, bg, min) => {
      const f = tokens.get(fg)?.[index];
      const b = tokens.get(bg)?.[index];
      expect(f, fg).toBeDefined();
      expect(b, bg).toBeDefined();
      expect(contrast(f as string, b as string)).toBeGreaterThanOrEqual(min);
    });
  }
});
