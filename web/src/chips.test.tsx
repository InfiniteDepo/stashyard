// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  Badge,
  FormatChip,
  KindChip,
  SeverityChip,
  StateChip,
  StatusDot,
  severities,
  severityOf,
} from "./chips";

const css = readFileSync(join(import.meta.dirname, "styles", "components.css"), "utf8");

describe("Badge", () => {
  it("is plain text to assistive technology, with its icon hidden", () => {
    const { container } = render(
      <Badge tone="accent" icon="shield">
        admin
      </Badge>,
    );
    const badge = container.querySelector(".badge");
    expect(badge).toHaveClass("badge-accent");
    expect(badge).toHaveTextContent(/^admin$/);
    expect(badge?.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });

  it("has a style for every tone", () => {
    for (const tone of ["accent", "info", "success", "warning", "danger", "violet", ...severities]) {
      expect(css, tone).toContain(`.badge-${tone} {`);
    }
  });
});

describe("SeverityChip", () => {
  it.each(severities)("shows %s with its own shape and tone", (s) => {
    const { container } = render(<SeverityChip severity={s.toUpperCase()} />);
    const chip = container.querySelector(".badge");
    expect(chip).toHaveClass(`badge-${s}`);
    expect(chip).toHaveTextContent(s);
    expect(chip?.querySelector("svg polygon, svg circle")).not.toBeNull();
  });

  it("treats a missing or unrecognised severity as unknown", () => {
    expect(severityOf(undefined)).toBe("unknown");
    expect(severityOf("moderate")).toBe("unknown");
    expect(severityOf("High")).toBe("high");
  });

  it("gives each level a different shape", () => {
    const shapes = severities.map((s) => {
      const { container } = render(<SeverityChip severity={s} />);
      return container.querySelector("svg")?.innerHTML;
    });
    expect(new Set(shapes).size).toBe(severities.length);
  });
});

describe("KindChip", () => {
  it.each([
    ["local", "badge-accent"],
    ["remote", "badge-info"],
    ["virtual", "badge-violet"],
    ["something-new", "badge-neutral"],
  ])("gives %s its identity tone", (kind, cls) => {
    render(<KindChip kind={kind} />);
    const chip = screen.getByText(kind);
    expect(chip).toHaveClass(cls);
    expect(chip.querySelector("svg")).not.toBeNull();
  });
});

describe("FormatChip", () => {
  it("is set in monospace", () => {
    render(<FormatChip format="npm" />);
    expect(screen.getByText("npm")).toHaveClass("badge-mono");
  });
});

describe("StateChip", () => {
  it.each([
    ["succeeded", "badge-success"],
    ["clean", "badge-success"],
    ["approved", "badge-success"],
    ["failed", "badge-danger"],
    ["rejected", "badge-danger"],
    ["blocked", "badge-danger"],
    ["pending", "badge-warning"],
    ["reported", "badge-warning"],
    ["excepted", "badge-info"],
    ["running", "badge-info"],
    ["queued", "badge-neutral"],
  ])("maps %s to %s with an icon", (state, cls) => {
    render(<StateChip state={state} />);
    const chip = screen.getByText(state);
    expect(chip).toHaveClass(cls);
    expect(chip.querySelector("svg")).not.toBeNull();
  });

  it("shows an unknown state as neutral text", () => {
    render(<StateChip state="paused" />);
    const chip = screen.getByText("paused");
    expect(chip).toHaveClass("badge-neutral");
    expect(chip.querySelector("svg")).toBeNull();
  });
});

describe("StatusDot", () => {
  it("pairs a decorative dot with a text label", () => {
    const { container } = render(<StatusDot tone="danger">not responding</StatusDot>);
    expect(container.firstChild).toHaveClass("status-dot", "status-danger");
    expect(container.firstChild).toHaveTextContent(/^not responding$/);
    expect(container.querySelector(".dot")).toHaveAttribute("aria-hidden", "true");
  });
});
