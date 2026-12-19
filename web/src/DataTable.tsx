// SPDX-License-Identifier: Apache-2.0
// DataTable: the list-page table. A sticky header inside its own scroll region, sortable columns (aria-sort on the
// sorted header, a button in each sortable one), numbers right-aligned in tabular figures, monospace for
// identifiers, columns that drop out on narrow screens, and one place for the loading, error and empty states.

import { useState, type ReactNode } from "react";
import { Notice } from "./components";
import { Icon } from "./icons/Icon";

export type SortValue = string | number | null | undefined;
export type SortDir = "ascending" | "descending";

export interface Column<T> {
  key: string;
  header: string;
  /** Hide the header text visually (a checkbox or actions column); it stays the column's accessible name. */
  hideHeader?: boolean;
  cell: (row: T) => ReactNode;
  /** The value to sort by. Columns without one are not sortable. */
  sort?: (row: T) => SortValue;
  /** Right-aligned, tabular figures. */
  num?: boolean;
  /** Monospace, for digests, versions and other identifiers. */
  mono?: boolean;
  /** The sort value is a timestamp: sort by time, not text (fractional seconds vary in length). */
  date?: boolean;
  /** Long values (paths) wrap anywhere rather than widening the table. */
  wrap?: boolean;
  /** Dropped below 640px, for secondary columns such as Updated and Size. */
  optional?: boolean;
  /** Left out when every row's sort value is empty (Groups when nobody has any). Needs sort. */
  hideWhenEmpty?: boolean;
}

const isEmpty = (v: SortValue) => v === null || v === undefined || v === "" || Number.isNaN(v);

/** The sort function of a column, with timestamps turned into milliseconds. */
function sorter<T>(c: Column<T>): ((row: T) => SortValue) | undefined {
  const by = c.sort;
  if (!by || !c.date) return by;
  return (row) => {
    const v = by(row);
    return isEmpty(v) ? undefined : typeof v === "number" ? v : Date.parse(v as string);
  };
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** Compares two sort values; empty values sort last in either direction. */
export function compareValues(a: SortValue, b: SortValue, dir: SortDir): number {
  const ea = isEmpty(a);
  const eb = isEmpty(b);
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  const c = typeof a === "number" && typeof b === "number" ? a - b : collator.compare(String(a), String(b));
  return dir === "ascending" ? c : -c;
}

/** A stable sort of rows by one column. Rows in a lower group (folders before files) stay first either way. */
export function sortRows<T>(
  rows: readonly T[],
  by: (row: T) => SortValue,
  dir: SortDir,
  group?: (row: T) => number,
): T[] {
  return rows
    .map((row, i) => ({ row, i, g: group?.(row) ?? 0, v: by(row) }))
    .sort((x, y) => x.g - y.g || compareValues(x.v, y.v, dir) || x.i - y.i)
    .map((x) => x.row);
}

export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  error,
  onRetry,
  empty,
  initialSort,
  group,
  noun = ["item", "items"],
  truncated,
  density,
  skeletonRows = 5,
}: {
  /** The table's accessible name (a visually hidden caption). */
  caption: string;
  columns: Column<T>[];
  /** Undefined while loading. */
  rows: readonly T[] | undefined;
  rowKey: (row: T) => string | number;
  error?: Error | string;
  onRetry?: () => void;
  /** Shown instead of the table when there are no rows. */
  empty?: ReactNode;
  initialSort?: { key: string; dir?: SortDir };
  /** Keeps rows in groups whatever the sort, lowest first (folders before files). */
  group?: (row: T) => number;
  /** Singular and plural for the count under the table. */
  noun?: [string, string];
  /** A note that the list is cut short (shown next to the count). */
  truncated?: ReactNode;
  /** Defaults to the page-wide density (data-density on <html>). */
  density?: "comfortable" | "compact";
  skeletonRows?: number;
}) {
  const [sort, setSort] = useState<{ key: string; dir: SortDir } | undefined>(
    initialSort && { key: initialSort.key, dir: initialSort.dir ?? "ascending" },
  );

  const failed = error !== undefined && error !== "";
  const loading = !failed && rows === undefined;
  const none = !failed && rows?.length === 0;
  // One status region for every state, so "Loading…" turning into "No items." or "12 items" is announced.
  const status = failed ? "" : loading ? "Loading…" : none ? (empty ?? `No ${noun[1]}.`) : undefined;

  const cols = columns.filter(
    (c) => !(c.hideWhenEmpty && c.sort && rows && rows.every((r) => isEmpty(c.sort?.(r)))),
  );
  const sortCol = sort && columns.find((c) => c.key === sort.key && c.sort);
  const sortBy = sortCol && sorter(sortCol);
  const shown = rows && sortBy && sort ? sortRows(rows, sortBy, sort.dir, group) : rows;
  const toggle = (key: string) =>
    setSort((s) =>
      s?.key === key
        ? { key, dir: s.dir === "ascending" ? "descending" : "ascending" }
        : { key, dir: "ascending" },
    );
  const cls = (c: Column<T>) =>
    [c.num && "num", c.mono && "mono", c.wrap && "path", c.optional && "col-optional"]
      .filter(Boolean)
      .join(" ") || undefined;
  // Once per column, not once per cell: a folder listing has a thousand rows.
  const colClass = cols.map(cls);

  return (
    <>
      {failed && (
        <Notice kind="error">
          {typeof error === "string" ? error : error.message}
          {onRetry && (
            <>
              {" "}
              <button type="button" onClick={onRetry}>
                Retry
              </button>
            </>
          )}
        </Notice>
      )}
      {!failed && !none && (
        <div
          className={`table-wrap data-table${density ? ` density-${density}` : ""}`}
          // The region scrolls both ways; it is focusable so keyboard users can scroll it.
          // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
          tabIndex={0}
          role="region"
          aria-label={caption}
          aria-busy={loading || undefined}
        >
          <table>
            <caption className="visually-hidden">{caption}</caption>
            <thead>
              <tr>
                {cols.map((c, i) => {
                  const active = sort?.key === c.key && !!c.sort;
                  const label = c.hideHeader ? <span className="visually-hidden">{c.header}</span> : c.header;
                  return (
                    <th
                      key={c.key}
                      scope="col"
                      className={colClass[i]}
                      aria-sort={active ? sort?.dir : undefined}
                    >
                      {c.sort && !loading ? (
                        <button type="button" className="sort" onClick={() => toggle(c.key)}>
                          {label}
                          <Icon
                            name={active ? "chevron-down" : "arrow-up-down"}
                            size={12}
                            className={active && sort?.dir === "ascending" ? "sort-asc" : undefined}
                          />
                        </button>
                      ) : (
                        label
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {loading
                ? Array.from({ length: skeletonRows }, (_, i) => (
                    <tr key={i} className="skeleton-row" aria-hidden="true">
                      {cols.map((c, i) => (
                        <td key={c.key} className={colClass[i]}>
                          <span className="skeleton" />
                        </td>
                      ))}
                    </tr>
                  ))
                : shown?.map((row) => (
                    <tr key={rowKey(row)}>
                      {cols.map((c, i) => (
                        <td key={c.key} className={colClass[i]}>
                          {c.cell(row)}
                        </td>
                      ))}
                    </tr>
                  ))}
            </tbody>
          </table>
        </div>
      )}
      <p className={status === undefined ? "table-foot" : none ? "empty" : "visually-hidden"} role="status">
        {status ?? (
          <>
            {rows?.length.toLocaleString()} {rows?.length === 1 ? noun[0] : noun[1]}
            {truncated && <> · {truncated}</>}
          </>
        )}
      </p>
    </>
  );
}
