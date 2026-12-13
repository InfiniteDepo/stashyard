// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DataTable, compareValues, sortRows, type Column } from "./DataTable";

interface Row {
  name: string;
  size: number;
  folder?: boolean;
  note?: string;
}

const rows: Row[] = [
  { name: "b-2", size: 20 },
  { name: "a-10", size: 5, folder: true },
  { name: "a-9", size: 100 },
];

const columns: Column<Row>[] = [
  { key: "name", header: "Name", sort: (r) => r.name, cell: (r) => r.name },
  { key: "size", header: "Size", num: true, sort: (r) => r.size, cell: (r) => r.size },
  { key: "note", header: "Note", hideWhenEmpty: true, sort: (r) => r.note, cell: (r) => r.note },
  { key: "actions", header: "Actions", hideHeader: true, cell: () => <button type="button">Open</button> },
];

const names = () =>
  screen
    .getAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("cell")[0]?.textContent);

afterEach(cleanup);

describe("sorting helpers", () => {
  it("compares text naturally and numbers numerically", () => {
    expect(sortRows(rows, (r) => r.name, "ascending").map((r) => r.name)).toEqual(["a-9", "a-10", "b-2"]);
    expect(sortRows(rows, (r) => r.size, "descending").map((r) => r.size)).toEqual([100, 20, 5]);
  });

  it("puts empty values last in both directions", () => {
    expect(compareValues(undefined, "a", "ascending")).toBeGreaterThan(0);
    expect(compareValues(undefined, "a", "descending")).toBeGreaterThan(0);
    expect(compareValues("", null, "ascending")).toBe(0);
  });

  it("keeps groups in order and is stable", () => {
    const sorted = sortRows(
      rows,
      (r) => r.name,
      "descending",
      (r) => (r.folder ? 0 : 1),
    );
    expect(sorted.map((r) => r.name)).toEqual(["a-10", "b-2", "a-9"]);
    const same = sortRows(rows, () => 1, "ascending");
    expect(same).toEqual(rows);
  });
});

describe("DataTable", () => {
  it("is a named, focusable table with a count", () => {
    render(
      <DataTable
        caption="Things"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        noun={["thing", "things"]}
      />,
    );
    expect(screen.getByRole("table", { name: "Things" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Things" })).toHaveAttribute("tabindex", "0");
    expect(screen.getByText("3 things")).toBeInTheDocument();
    // API order until the user sorts
    expect(names()).toEqual(["b-2", "a-10", "a-9"]);
  });

  it("sorts by a header button and reports the direction with aria-sort", async () => {
    const user = userEvent.setup();
    render(<DataTable caption="Things" columns={columns} rows={rows} rowKey={(r) => r.name} />);
    const nameHeader = screen.getByRole("columnheader", { name: /Name/ });
    expect(nameHeader).not.toHaveAttribute("aria-sort");

    await user.click(screen.getByRole("button", { name: /Name/ }));
    expect(nameHeader).toHaveAttribute("aria-sort", "ascending");
    expect(names()).toEqual(["a-9", "a-10", "b-2"]);

    // Keyboard: the header is a real button
    screen.getByRole("button", { name: /Name/ }).focus();
    await user.keyboard("{Enter}");
    expect(nameHeader).toHaveAttribute("aria-sort", "descending");
    expect(names()).toEqual(["b-2", "a-10", "a-9"]);

    await user.click(screen.getByRole("button", { name: /Size/ }));
    expect(nameHeader).not.toHaveAttribute("aria-sort");
    expect(screen.getByRole("columnheader", { name: /Size/ })).toHaveAttribute("aria-sort", "ascending");
    expect(names()).toEqual(["a-10", "b-2", "a-9"]);
  });

  it("honours an initial sort", () => {
    render(
      <DataTable
        caption="Things"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        initialSort={{ key: "size", dir: "descending" }}
      />,
    );
    expect(screen.getByRole("columnheader", { name: /Size/ })).toHaveAttribute("aria-sort", "descending");
    expect(names()).toEqual(["a-9", "b-2", "a-10"]);
  });

  it("drops a column whose values are all empty and keeps a hidden header's name", () => {
    render(<DataTable caption="Things" columns={columns} rows={rows} rowKey={(r) => r.name} />);
    expect(screen.queryByRole("columnheader", { name: /Note/ })).toBeNull();
    expect(screen.getByRole("columnheader", { name: "Actions" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Actions/ })).toBeNull();
  });

  it("aligns numbers and marks optional and mono columns", () => {
    const cols: Column<Row>[] = [
      { key: "name", header: "Name", mono: true, cell: (r) => r.name },
      { key: "size", header: "Size", num: true, optional: true, cell: (r) => r.size },
    ];
    render(<DataTable caption="Things" columns={cols} rows={rows} rowKey={(r) => r.name} />);
    const cells = within(screen.getAllByRole("row")[1] as HTMLElement).getAllByRole("cell");
    expect(cells[0]).toHaveClass("mono");
    expect(cells[1]).toHaveClass("num", "col-optional");
  });

  it("shows skeleton rows and a Loading status while rows are undefined", () => {
    render(<DataTable caption="Things" columns={columns} rows={undefined} rowKey={(r) => r.name} />);
    expect(screen.getByRole("region", { name: "Things" })).toHaveAttribute("aria-busy", "true");
    expect(screen.getByRole("status")).toHaveTextContent("Loading…");
    expect(screen.queryByRole("button", { name: /Name/ })).toBeNull();
  });

  it("sorts date columns by time, whatever the fractional seconds", async () => {
    interface Ev {
      at: string;
    }
    const evs: Ev[] = [
      { at: "2026-12-13T08:00:47.5Z" },
      { at: "2026-12-13T08:00:47Z" },
      { at: "2026-12-13T08:00:47.123Z" },
      { at: "2026-12-13T09:00:47+02:00" },
    ];
    render(
      <DataTable
        caption="Events"
        rows={evs}
        rowKey={(e) => e.at}
        columns={[{ key: "at", header: "When", date: true, sort: (e) => e.at, cell: (e) => e.at }]}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: /When/ }));
    expect(names()).toEqual([
      "2026-12-13T09:00:47+02:00",
      "2026-12-13T08:00:47Z",
      "2026-12-13T08:00:47.123Z",
      "2026-12-13T08:00:47.5Z",
    ]);
  });

  it("keeps one status region from loading to empty, so the change is announced", () => {
    const { rerender } = render(
      <DataTable
        caption="Things"
        columns={columns}
        rows={undefined}
        rowKey={(r) => r.name}
        empty="Nothing here."
      />,
    );
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent("Loading…");
    rerender(
      <DataTable caption="Things" columns={columns} rows={[]} rowKey={(r) => r.name} empty="Nothing here." />,
    );
    expect(screen.getByRole("status")).toBe(status);
    expect(status).toHaveTextContent("Nothing here.");
    expect(status).toHaveClass("empty");
    rerender(
      <DataTable
        caption="Things"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        empty="Nothing here."
      />,
    );
    expect(screen.getByRole("status")).toBe(status);
    expect(status).toHaveTextContent("3 items");
  });

  it("shows the empty message instead of a table", () => {
    render(
      <DataTable caption="Things" columns={columns} rows={[]} rowKey={(r) => r.name} empty="Nothing here." />,
    );
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByText("Nothing here.")).toBeInTheDocument();
  });

  it("shows an error with a retry button", async () => {
    const retry = vi.fn();
    render(
      <DataTable
        caption="Things"
        columns={columns}
        rows={undefined}
        rowKey={(r) => r.name}
        error={new Error("boom")}
        onRetry={retry}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
  });

  it("notes a truncated list next to the count", () => {
    render(
      <DataTable
        caption="Things"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        truncated="the first 3"
      />,
    );
    expect(screen.getByText(/3 items · the first 3/)).toBeInTheDocument();
  });
});
