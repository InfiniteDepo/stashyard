// SPDX-License-Identifier: Apache-2.0
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ExpiryBanner, daysLeft } from "./ExpiryBanner";
import type { Token } from "./types";

const now = Date.parse("2027-01-01T12:00:00Z");
const token = (name: string, expiresAt: string | null): Token => ({
  id: 1,
  owner: "alice",
  name,
  hint: "sy_abcdef…",
  repositories: [],
  readOnly: false,
  origin: "api",
  expiresAt,
  createdAt: "2026-01-01T12:00:00Z",
});

describe("ExpiryBanner", () => {
  it("counts days up", () => {
    expect(daysLeft("2027-01-08T12:00:00Z", now)).toBe(7);
    expect(daysLeft("2027-01-08T11:00:00Z", now)).toBe(7);
    expect(daysLeft("2027-01-01T13:00:00Z", now)).toBe(1);
  });
  it("shows nothing without expiring keys", () => {
    const { container } = render(<ExpiryBanner tokens={[]} now={now} />);
    expect(container).toBeEmptyDOMElement();
  });
  it("names one key, as a status 30 days ahead", () => {
    render(<ExpiryBanner tokens={[token("ci-deploy", "2027-01-25T12:00:00Z")]} now={now} />);
    expect(screen.getByRole("status")).toHaveTextContent("Your API key “ci-deploy” expires on");
    expect(screen.getByRole("status")).toHaveTextContent("in 24 days");
    expect(screen.getByRole("link")).toHaveAttribute("href", "/ui/tokens");
  });
  it("counts several keys and alerts within 7 days", () => {
    render(
      <ExpiryBanner
        tokens={[
          token("later", "2027-01-20T12:00:00Z"),
          token("soon", "2027-01-04T12:00:00Z"),
          token("never", null),
        ]}
        now={now}
      />,
    );
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("2 of your API keys expire within 30 days; the first, “soon”");
    expect(alert).toHaveTextContent("in 3 days");
  });
});
