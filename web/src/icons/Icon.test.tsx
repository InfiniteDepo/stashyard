// SPDX-License-Identifier: Apache-2.0
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Icon } from "./Icon";
import { lucide } from "./lucide";

describe("Icon", () => {
  it("is hidden from assistive technology unless labelled", () => {
    const { container } = render(<Icon name="search" />);
    const svg = container.querySelector("svg");
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg?.querySelectorAll("path, circle").length).toBeGreaterThan(0);
  });

  it("has a role and a name when labelled", () => {
    render(<Icon name="sev-critical" label="critical" size={20} />);
    const img = screen.getByRole("img", { name: "critical" });
    expect(img).toHaveAttribute("width", "20");
  });

  it("vendors only plain shapes", () => {
    for (const nodes of Object.values(lucide)) {
      for (const [tag] of nodes)
        expect(["path", "circle", "rect", "line", "polyline", "polygon", "ellipse"]).toContain(tag);
    }
  });
});
