// SPDX-License-Identifier: Apache-2.0
// Icons: the vendored Lucide subset (lucide.ts) plus a few shapes of our own. Icons are decoration by default
// (aria-hidden); give a label only when the icon is the sole content of its control or carries meaning alone.

import { createElement } from "react";
import { lucide, type IconNode } from "./lucide";

/** Filled shapes for the vulnerability severity scale, so severity never relies on colour alone. */
const own = {
  "sev-critical": [["polygon", { points: "12 2.5 21.5 12 12 21.5 2.5 12", fill: "currentColor" }]],
  "sev-high": [["polygon", { points: "12 3.5 21.5 20 2.5 20", fill: "currentColor" }]],
  "sev-medium": [["circle", { cx: "12", cy: "12", r: "7.5", fill: "currentColor" }]],
  "sev-low": [["polygon", { points: "2.5 4 21.5 4 12 20.5", fill: "currentColor" }]],
  "sev-unknown": [["circle", { cx: "12", cy: "12", r: "7" }]],
} satisfies Record<string, IconNode>;

const icons: Record<string, IconNode> = { ...lucide, ...own };

export type IconName = keyof typeof lucide | keyof typeof own;

export function Icon({
  name,
  size = 16,
  label,
  className,
}: {
  name: IconName;
  /** Pixels; 16 in tables and buttons, 20 in navigation. */
  size?: number;
  /** The accessible name, when the icon stands alone. */
  label?: string;
  className?: string;
}) {
  const nodes = icons[name] ?? [];
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className ? `icon ${className}` : "icon"}
      focusable="false"
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })}
    >
      {nodes.map(([tag, attrs], i) => createElement(tag, { key: i, ...attrs }))}
    </svg>
  );
}

/** The Stashyard mark: a 2×2 yard of containers with one lit, "the stash". Original artwork. */
export function LogoMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      className="logo-mark"
      aria-hidden="true"
      focusable="false"
    >
      <rect className="logo-tile" x="3" y="3" width="12" height="12" rx="3" />
      <rect className="logo-tile" x="17" y="3" width="12" height="12" rx="3" />
      <rect className="logo-tile" x="3" y="17" width="12" height="12" rx="3" />
      <rect className="logo-lit" x="17" y="17" width="12" height="12" rx="3" />
    </svg>
  );
}
