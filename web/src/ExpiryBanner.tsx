// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Notice } from "./components";
import { date } from "./format";
import { Link } from "./router";
import type { Token } from "./types";

const day = 24 * 60 * 60 * 1000;

/** Days until an expiry, rounded up: "in 1 day" until the last moment. */
export function daysLeft(expiresAt: string, now = Date.now()): number {
  return Math.max(1, Math.ceil((new Date(expiresAt).getTime() - now) / day));
}

/**
 * The API key expiry reminder shown on every page (requirements §7.2): the signed-in user's keys that expire
 * within 30 days, soonest first, with a link to rotate them.
 */
export function ExpiryBanner({ tokens, now }: { tokens?: Token[]; now?: number }) {
  // The time the page was shown, taken once: rendering must not read the clock.
  const [shown] = useState(() => Date.now());
  const expiring = (tokens ?? [])
    .filter((t): t is Token & { expiresAt: string } => !!t.expiresAt)
    .sort((a, b) => a.expiresAt.localeCompare(b.expiresAt));
  const first = expiring[0];
  if (!first) return null;
  const days = daysLeft(first.expiresAt, now ?? shown);
  const when = `${date(first.expiresAt)} (${days === 1 ? "within a day" : `in ${days} days`})`;
  return (
    <div className="expiry-banner">
      <Notice kind={days <= 7 ? "error" : "info"}>
        {expiring.length === 1 ? (
          <>
            Your API key “{first.name}” expires on {when}.
          </>
        ) : (
          <>
            {expiring.length} of your API keys expire within 30 days; the first, “{first.name}”, on {when}.
          </>
        )}{" "}
        <Link to="/tokens">
          Rotate or replace {expiring.length === 1 ? "it" : "them"} on the API keys page
        </Link>
        .
      </Notice>
    </div>
  );
}
