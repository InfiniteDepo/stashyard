// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import {
  BlockedChart,
  BlockedDownloads,
  BlockedTrend,
  dailySeries,
  since,
  trendSummary,
  yTicks,
  type Day,
} from "./BlockedChart";

const now = Date.parse("2026-12-13T15:30:00Z");

const week: Day[] = [
  { day: "2026-12-07", blocked: 0 },
  { day: "2026-12-08", blocked: 2 },
  { day: "2026-12-09", blocked: 0 },
  { day: "2026-12-10", blocked: 1 },
  { day: "2026-12-11", blocked: 5 },
  { day: "2026-12-12", blocked: 3 },
  { day: "2026-12-13", blocked: 4 },
];

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("data shaping", () => {
  it("starts the period at UTC midnight", () => {
    expect(since(7, now)).toBe("2026-12-07T00:00:00.000Z");
    expect(since(1, now)).toBe("2026-12-13T00:00:00.000Z");
  });

  it("fills the days the server left out with zero, oldest first", () => {
    const s = dailySeries(
      [
        { start: "2026-12-08T00:00:00Z", blocked: 2, reported: 9 },
        { start: "2026-12-11T00:00:00Z", blocked: 5, reported: 0 },
        { start: "2026-12-13T00:00:00Z", blocked: 4, reported: 1 },
      ],
      7,
      now,
    );
    expect(s.map((d) => d.day)).toEqual(week.map((d) => d.day));
    expect(s.map((d) => d.blocked)).toEqual([0, 2, 0, 0, 5, 0, 4]);
  });

  it("places each UTC-day bucket on its day, whatever offset it is written with, and drops the rest", () => {
    const s = dailySeries(
      [
        { start: "2026-12-11T13:00:00+13:00", blocked: 3, reported: 0 }, // UTC midnight on the 11th
        { start: "2026-12-11T19:00:00-05:00", blocked: 1, reported: 0 }, // UTC midnight on the 12th
        { start: "2026-12-06T00:00:00Z", blocked: 7, reported: 0 },
        { start: "2026-12-14T00:00:00Z", blocked: 7, reported: 0 },
      ],
      7,
      now,
    );
    expect(s.map((d) => d.blocked)).toEqual([0, 0, 0, 0, 3, 1, 0]);
  });

  it("picks clean y-axis ticks", () => {
    expect(yTicks(0)).toEqual([0]);
    expect(yTicks(1)).toEqual([0, 1]);
    expect(yTicks(5)).toEqual([0, 2, 4, 6]);
    expect(yTicks(9)).toEqual([0, 5, 10]);
    expect(yTicks(37)).toEqual([0, 10, 20, 30, 40]);
    expect(yTicks(1234)).toEqual([0, 500, 1000, 1500]);
  });

  it("summarises the trend in words", () => {
    const s = trendSummary(week);
    expect(s).toMatch(/^15 downloads blocked in the last 7 days, at most 5 on /);
    expect(s).toContain("More in the last 3 days than in the 4 before (12 against 3).");
    expect(trendSummary(week.map((d) => ({ ...d, blocked: 0 })))).toBe(
      "No downloads were blocked in the last 7 days.",
    );
    expect(trendSummary([...week].reverse())).toContain("Fewer in the last 3 days");
  });
});

describe("BlockedChart", () => {
  it("draws one column per day with blocked downloads, as an image named by its summary", () => {
    const { container } = render(<BlockedChart series={week} />);
    const img = screen.getByRole("img", { name: "Blocked downloads per day, last 7 days" });
    // The summary is shown once and describes the image; there is no second copy in the SVG.
    expect(img).toHaveAccessibleDescription(trendSummary(week));
    expect(screen.getAllByText(trendSummary(week))).toHaveLength(1);
    expect(container.querySelector("desc")).toBeNull();
    const cols = container.querySelectorAll(".chart-bars path");
    expect([...cols].map((c) => c.getAttribute("data-day"))).toEqual([
      "2026-12-08",
      "2026-12-10",
      "2026-12-11",
      "2026-12-12",
      "2026-12-13",
    ]);
    // Taller for more: the peak day's column starts highest.
    const top = (day: string) =>
      Number(/V([\d.]+)/.exec(container.querySelector(`[data-day="${day}"]`)?.getAttribute("d") ?? "")?.[1]);
    expect(top("2026-12-11")).toBeLessThan(top("2026-12-13"));
    expect(top("2026-12-13")).toBeLessThan(top("2026-12-10"));
    // The peak is labelled, once.
    expect(container.querySelector(".chart-peak")).toHaveTextContent("5");
  });

  it("draws a small count at least 2px tall", () => {
    const { container } = render(
      <BlockedChart
        series={[
          { day: "2026-12-12", blocked: 1 },
          { day: "2026-12-13", blocked: 1000 },
        ]}
      />,
    );
    const d = container.querySelector('[data-day="2026-12-12"]')?.getAttribute("d") ?? "";
    // M x,baseline V … Q x,top …: the column runs from the baseline up to its data end.
    const bottom = Number(/^M[\d.]+,([\d.]+)/.exec(d)?.[1]);
    const top = Number(/Q[\d.]+,([\d.]+)/.exec(d)?.[1]);
    expect(bottom - top).toBeGreaterThanOrEqual(2);
  });

  it("drops the readout when the series gets shorter than the day it was on", () => {
    const { rerender } = render(<BlockedChart series={week} />);
    const slider = screen.getByRole("slider", { name: "Day" });
    act(() => slider.focus());
    expect(slider).toHaveAttribute("aria-valuenow", "6");
    rerender(<BlockedChart series={week.slice(0, 3)} />);
    expect(screen.getByRole("slider", { name: "Day" })).toHaveAttribute("aria-valuenow", "2");
    expect(screen.getByRole("slider", { name: "Day" })).toHaveAttribute(
      "aria-valuetext",
      expect.stringMatching(/: 0 downloads blocked$/),
    );
  });

  it("reads each day with the arrow keys", () => {
    const { container } = render(<BlockedChart series={week} />);
    const day = screen.getByRole("slider", { name: "Day" });
    const tip = () => container.querySelector(".chart-tip")?.textContent ?? "";
    expect(tip()).toBe("");
    act(() => day.focus());
    expect(day).toHaveAttribute("aria-valuetext", expect.stringMatching(/: 4 downloads blocked$/));
    expect(tip()).toMatch(/^4 downloads/);
    fireEvent.keyDown(day, { key: "ArrowLeft" });
    expect(day).toHaveAttribute("aria-valuenow", "5");
    expect(day).toHaveAttribute("aria-valuetext", expect.stringMatching(/: 3 downloads blocked$/));
    fireEvent.keyDown(day, { key: "Home" });
    expect(day).toHaveAttribute("aria-valuetext", expect.stringMatching(/: 0 downloads blocked$/));
    fireEvent.keyDown(day, { key: "ArrowLeft" });
    fireEvent.keyDown(day, { key: "ArrowRight" });
    expect(day).toHaveAttribute("aria-valuetext", expect.stringMatching(/: 2 downloads blocked$/));
    expect(container.querySelector(".chart-bars path.active")).toHaveAttribute("data-day", "2026-12-08");
    fireEvent.keyDown(day, { key: "End" });
    expect(day).toHaveAttribute("aria-valuenow", "6");
    act(() => day.blur());
    expect(tip()).toBe("");
  });
});

describe("BlockedTrend", () => {
  it("lists the same numbers in a table, newest first", () => {
    render(<BlockedTrend series={week} />);
    const table = screen.getByRole("table", { name: "Blocked downloads per day" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(7);
    expect(rows.map((r) => within(r).getAllByRole("cell")[1]?.textContent)).toEqual([
      "4",
      "3",
      "5",
      "1",
      "0",
      "2",
      "0",
    ]);
  });

  it("shows an empty state instead of a chart when nothing was blocked", () => {
    render(<BlockedTrend series={week.map((d) => ({ ...d, blocked: 0 }))} />);
    expect(screen.getByText("No downloads were blocked in the last 7 days.")).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});

describe("BlockedDownloads", () => {
  it("asks for daily buckets since the period's start, and asks again for another period", async () => {
    const get = vi.spyOn(api, "get").mockResolvedValue({
      interval: "day",
      buckets: [{ start: "2026-12-12T00:00:00Z", blocked: 3, reported: 0 }],
    });
    render(<BlockedDownloads now={now} />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading…");
    expect(await screen.findByRole("img", { name: /last 30 days/ })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(
      "/vulnerabilities/events/summary?interval=day&since=2026-11-14T00%3A00%3A00.000Z",
    );
    fireEvent.click(screen.getByRole("radio", { name: "Last 7 days" }));
    expect(await screen.findByRole("img", { name: /last 7 days/ })).toBeInTheDocument();
    expect(get).toHaveBeenLastCalledWith(
      "/vulnerabilities/events/summary?interval=day&since=2026-12-07T00%3A00%3A00.000Z",
    );
  });

  it("lays out the days with the same clock reading it asked with, even when the answer comes after midnight", async () => {
    // The clock passes midnight while the request is in flight.
    let clock = Date.parse("2026-12-13T23:59:59.900Z");
    vi.spyOn(Date, "now").mockImplementation(() => clock);
    const get = vi.spyOn(api, "get").mockImplementation(() => {
      clock = Date.parse("2026-12-14T00:00:00.100Z");
      return Promise.resolve({
        interval: "day",
        buckets: [{ start: "2026-12-13T00:00:00Z", blocked: 3, reported: 0 }],
      });
    });
    render(<BlockedDownloads />);
    const table = await screen.findByRole("table", { name: "Blocked downloads per day" });
    expect(get).toHaveBeenCalledWith(expect.stringContaining("since=2026-11-14T00%3A00%3A00.000Z"));
    // The newest row is the 13th, the last day asked for, with its count.
    const first = within(table).getAllByRole("row")[1];
    expect(first?.textContent).toMatch(/13.*3$/);
  });

  it("fetches again when the UTC day rolls over", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    try {
      vi.setSystemTime(Date.parse("2026-12-13T23:59:00Z"));
      const get = vi.spyOn(api, "get").mockResolvedValue({ interval: "day", buckets: [] });
      render(<BlockedDownloads />);
      await act(async () => {});
      expect(get).toHaveBeenCalledTimes(1);
      expect(get).toHaveBeenLastCalledWith(expect.stringContaining("since=2026-11-14"));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(62_000);
      });
      expect(get).toHaveBeenCalledTimes(2);
      expect(get).toHaveBeenLastCalledWith(expect.stringContaining("since=2026-11-15"));
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows an error with a retry", async () => {
    const get = vi.spyOn(api, "get").mockRejectedValueOnce(new Error("administrator rights needed"));
    get.mockResolvedValue({ interval: "day", buckets: [] });
    render(<BlockedDownloads now={now} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("administrator rights needed");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.getByText("No downloads were blocked in the last 30 days.")).toBeInTheDocument(),
    );
  });
});
