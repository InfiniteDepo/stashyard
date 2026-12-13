// SPDX-License-Identifier: Apache-2.0
// Blocked downloads per day, for the Security overview: a small hand-drawn SVG column chart with its numbers also
// in a data table. Colours come from the design tokens (CSS classes), so the chart follows the light and dark
// themes. The chart is one image with a summary as its accessible name; a reader steps through the days with the
// arrow keys, and the hover readout is announced the same way. Nothing is told by colour alone.

import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
} from "react";
import { api, qs } from "./api";
import { Notice } from "./components";
import { DataTable } from "./DataTable";
import { useAsync } from "./hooks";

/** One bucket of GET /api/v1/vulnerabilities/events/summary. */
export interface EventBucket {
  start: string;
  blocked: number;
  reported: number;
}

/** Blocked downloads on one day (a UTC day, yyyy-mm-dd). */
export interface Day {
  day: string;
  blocked: number;
}

/** The periods the chart offers, in days. Events are kept for 90 days. */
export const ranges = [7, 30, 90] as const;
export type Range = (typeof ranges)[number];

const dayMs = 86_400_000;

/** The first day of a period of the given length ending today (UTC), as a day number since the epoch. */
function firstDay(days: number, now: number): number {
  return Math.floor(now / dayMs) - days + 1;
}

/** The start of a period of the given length ending today, for the summary's since parameter. */
export function since(days: number, now = Date.now()): string {
  return new Date(firstDay(days, now) * dayMs).toISOString();
}

/**
 * dailySeries turns the summary's buckets into one entry per day of the period, oldest first, with zero for the
 * days the server left out (it only returns days with events). The server's buckets are UTC days, so each lands on
 * the UTC day its start falls in, whatever offset the timestamp is written with.
 */
export function dailySeries(buckets: readonly EventBucket[], days: number, now = Date.now()): Day[] {
  const first = firstDay(days, now);
  const counts = new Array<number>(days).fill(0);
  for (const b of buckets) {
    const i = Math.floor(Date.parse(b.start) / dayMs) - first;
    if (i >= 0 && i < days) counts[i] = (counts[i] ?? 0) + b.blocked;
  }
  return counts.map((blocked, i) => ({
    day: new Date((first + i) * dayMs).toISOString().slice(0, 10),
    blocked,
  }));
}

/** Clean y-axis ticks from zero to at least max: steps of 1, 2 or 5 times a power of ten, about four of them. */
export function yTicks(max: number): number[] {
  if (max <= 0) return [0];
  const raw = Math.max(1, max / 4);
  const pow = 10 ** Math.floor(Math.log10(raw));
  const step = ([1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw) ?? 10 * pow) as number;
  const top = Math.ceil(max / step) * step;
  return Array.from({ length: top / step + 1 }, (_, i) => i * step);
}

const dayFormat = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
const longFormat = new Intl.DateTimeFormat(undefined, {
  weekday: "short",
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** "3 Dec" (in the reader's locale). */
export function dayLabel(day: string): string {
  return dayFormat.format(new Date(day + "T00:00:00Z"));
}

function longLabel(day: string): string {
  return longFormat.format(new Date(day + "T00:00:00Z"));
}

const plural = (n: number) => `${n.toLocaleString()} ${n === 1 ? "download" : "downloads"}`;

/**
 * trendSummary describes the series in a sentence or two: the total, the busiest day and whether the second half of
 * the period had more or fewer than the first. It is the chart's accessible description.
 */
export function trendSummary(series: readonly Day[]): string {
  const total = series.reduce((s, d) => s + d.blocked, 0);
  const days = series.length;
  if (total === 0) return `No downloads were blocked in the last ${days} days.`;
  const peak = series.reduce((p, d) => (d.blocked > p.blocked ? d : p));
  const half = Math.floor(days / 2);
  const before = series.slice(0, days - half).reduce((s, d) => s + d.blocked, 0);
  const after = series.slice(days - half).reduce((s, d) => s + d.blocked, 0);
  const trend =
    after > before
      ? `More in the last ${half} days than in the ${days - half} before (${after} against ${before}).`
      : after < before
        ? `Fewer in the last ${half} days than in the ${days - half} before (${after} against ${before}).`
        : `As many in the last ${half} days as in the ${days - half} before (${after} each).`;
  return `${plural(total)} blocked in the last ${days} days, at most ${peak.blocked} on ${dayLabel(peak.day)}. ${trend}`;
}

/** The shortest column drawn for a day with any blocked download, so a small count never vanishes. */
const minBar = 2;

// Geometry, in CSS pixels. The plot keeps a band for the y labels on the left and the x labels underneath.
const height = 200;
const pad = { top: 20, right: 24, bottom: 28, left: 40 };
const plotH = height - pad.top - pad.bottom;

/** The path of a column: square at the baseline, rounded at the data end (4px, less on thin columns). */
function column(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

/** Tracks an element's width, for laying the chart out at its real size (so text is never scaled). */
function useWidth(fallback: number) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(fallback);
  // Measured before the first paint, so the chart never shows at the fallback width first.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (el.clientWidth) setWidth(el.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => {
      const w = e?.contentRect.width;
      if (w) setWidth(Math.round(w));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

/** The column chart. Zero days draw no column; the table under it carries every number. */
export function BlockedChart({ series }: { series: readonly Day[] }) {
  const id = useId();
  const [ref, width] = useWidth(720);
  const [hovered, setActive] = useState<number>();

  const n = series.length;
  // A shorter series (another period) leaves no readout past its end.
  const active = hovered !== undefined && hovered < n ? hovered : undefined;
  const max = Math.max(0, ...series.map((d) => d.blocked));
  const ticks = yTicks(max);
  const top = ticks[ticks.length - 1] || 1;
  const plotW = Math.max(1, width - pad.left - pad.right);
  const band = plotW / Math.max(1, n);
  const barW = Math.max(1, Math.min(24, band - 2));
  const x = (i: number) => pad.left + i * band + (band - barW) / 2;
  const y = (v: number) => pad.top + plotH - (v / top) * plotH;
  const barH = (v: number) => Math.max(minBar, y(0) - y(v));
  // About six date labels, always including the last day.
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(plotW / 72))));
  const peak = series.reduce((p, d, i) => (d.blocked > (series[p]?.blocked ?? 0) ? i : p), 0);
  const shown = active === undefined ? undefined : series[active];
  const current = active ?? n - 1;
  const readout = (d: Day | undefined) => (d ? `${longLabel(d.day)}: ${plural(d.blocked)} blocked` : "");

  const onKey = (e: KeyboardEvent) => {
    const keys: Record<string, number> = {
      ArrowLeft: current - 1,
      ArrowDown: current - 1,
      ArrowRight: current + 1,
      ArrowUp: current + 1,
      PageDown: current - 7,
      PageUp: current + 7,
      Home: 0,
      End: n - 1,
    };
    const to = keys[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setActive(Math.max(0, Math.min(n - 1, to)));
  };
  const onPointer = (e: PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const i = Math.floor((e.clientX - box.left - pad.left) / band);
    setActive(i >= 0 && i < n ? i : undefined);
  };

  // The readout sits above its column, kept inside the chart.
  const tipLeft = active === undefined ? 0 : Math.min(Math.max(x(active) + barW / 2, 80), width - 80);

  return (
    <>
      {/* The trend in words: shown above the chart and its accessible description (said once, not twice). */}
      <p className="hint" id={`${id}-desc`}>
        {trendSummary(series)}
      </p>
      <div ref={ref} className="chart">
        <svg
          role="img"
          aria-labelledby={`${id}-title`}
          aria-describedby={`${id}-desc`}
          width={width}
          height={height}
          viewBox={`0 0 ${width} ${height}`}
        >
          <title id={`${id}-title`}>Blocked downloads per day, last {n} days</title>
          <g className="chart-grid" aria-hidden="true">
            {ticks.map((t) => (
              <g key={t}>
                <line x1={pad.left} x2={width - pad.right} y1={y(t)} y2={y(t)} />
                <text x={pad.left - 8} y={y(t)} dy="0.32em" textAnchor="end">
                  {t.toLocaleString()}
                </text>
              </g>
            ))}
          </g>
          {active !== undefined && (
            <rect
              className="chart-hover"
              x={pad.left + active * band}
              y={pad.top}
              width={band}
              height={plotH}
              aria-hidden="true"
            />
          )}
          <g className="chart-bars" aria-hidden="true">
            {series.map((d, i) =>
              d.blocked > 0 ? (
                <path
                  key={d.day}
                  data-day={d.day}
                  className={i === active ? "active" : undefined}
                  d={column(x(i), y(0) - barH(d.blocked), barW, barH(d.blocked))}
                />
              ) : null,
            )}
          </g>
          <g className="chart-axis" aria-hidden="true">
            <line x1={pad.left} x2={width - pad.right} y1={y(0)} y2={y(0)} />
            {series.map((d, i) =>
              (n - 1 - i) % every === 0 ? (
                <text key={d.day} x={x(i) + barW / 2} y={height - 8} textAnchor="middle">
                  {dayLabel(d.day)}
                </text>
              ) : null,
            )}
            {max > 0 && (
              <text className="chart-peak" x={x(peak) + barW / 2} y={y(max) - 6} textAnchor="middle">
                {max.toLocaleString()}
              </text>
            )}
          </g>
        </svg>
        {/* The readout control: one tab stop over the chart, a slider across the days. The pointer moves it too; the
          arrow keys (and Page Up/Down by a week, Home and End) step it, and its value is the day's readout. */}
        <div
          className="chart-cursor"
          role="slider"
          tabIndex={0}
          aria-label="Day"
          aria-orientation="horizontal"
          aria-valuemin={0}
          aria-valuemax={Math.max(0, n - 1)}
          aria-valuenow={current}
          aria-valuetext={readout(series[current])}
          onKeyDown={onKey}
          onFocus={() => setActive((a) => a ?? n - 1)}
          onBlur={() => setActive(undefined)}
          onPointerMove={onPointer}
          onPointerLeave={(e) => e.currentTarget !== document.activeElement && setActive(undefined)}
        />
        {shown && (
          <div className="chart-tip" style={{ left: tipLeft }} aria-hidden="true">
            <strong>{plural(shown.blocked)}</strong>
            <span>{longLabel(shown.day)}</span>
          </div>
        )}
      </div>
    </>
  );
}

/** The chart and its table, or the empty state. */
export function BlockedTrend({ series, busy }: { series: readonly Day[]; busy?: boolean }) {
  if (series.every((d) => d.blocked === 0)) {
    return <p className="empty">No downloads were blocked in the last {series.length} days.</p>;
  }
  return (
    <div className={busy ? "chart-stale" : undefined} aria-busy={busy || undefined}>
      <BlockedChart series={series} />
      <DataTable
        caption="Blocked downloads per day"
        rows={series}
        rowKey={(d) => d.day}
        noun={["day", "days"]}
        density="compact"
        initialSort={{ key: "day", dir: "descending" }}
        columns={[
          { key: "day", header: "Day", sort: (d) => d.day, cell: (d) => longLabel(d.day) },
          { key: "blocked", header: "Blocked", num: true, sort: (d) => d.blocked, cell: (d) => d.blocked },
        ]}
      />
    </div>
  );
}

/** The current UTC day number, updated at UTC midnight while the page stays open (when live), to fetch again. */
function useUTCDay(live: boolean): number {
  const [day, setDay] = useState(() => Math.floor(Date.now() / dayMs));
  useEffect(() => {
    if (!live) return;
    // A second past midnight, so the new day has begun on the server's clock too.
    const wait = (day + 1) * dayMs - Date.now() + 1000;
    const timer = setTimeout(
      () => setDay(Math.max(day + 1, Math.floor(Date.now() / dayMs))),
      Math.max(1000, wait),
    );
    return () => clearTimeout(timer);
  }, [day, live]);
  return day;
}

/** The Security overview's section: the period, then the chart and table, with loading and error states. */
export function BlockedDownloads({ now }: { now?: number }) {
  const [days, setDays] = useState<Range>(30);
  const name = useId();
  const today = useUTCDay(now === undefined);
  const state = useAsync(async () => {
    // One clock reading per fetch: the period asked for and the days laid out are the same, even when the answer
    // arrives after midnight.
    const t = now ?? Date.now();
    const r = await api.get<{ buckets: EventBucket[] }>(
      "/vulnerabilities/events/summary" + qs({ interval: "day", since: since(days, t) }),
    );
    return { days, series: dailySeries(r.buckets, days, t) };
  }, [days, now, today]);
  return (
    <>
      <fieldset className="segmented">
        <legend>Period</legend>
        {ranges.map((r) => (
          <label key={r}>
            <input type="radio" name={name} value={r} checked={days === r} onChange={() => setDays(r)} />
            Last {r} days
          </label>
        ))}
      </fieldset>
      {state.error ? (
        <Notice kind="error">
          {state.error.message}{" "}
          <button type="button" onClick={state.reload}>
            Retry
          </button>
        </Notice>
      ) : state.data === undefined ? (
        <p className="muted" role="status">
          Loading…
        </p>
      ) : (
        <BlockedTrend series={state.data.series} busy={state.data.days !== days} />
      )}
    </>
  );
}
