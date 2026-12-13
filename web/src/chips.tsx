// SPDX-License-Identifier: Apache-2.0
// The status vocabulary: badges, chips and dots. Each one pairs its colour with text and, where the colour carries
// meaning, a shape (an icon or a dot), so nothing relies on colour alone. Colours come from the tokens only.

import type { ReactNode } from "react";
import { Icon, type IconName } from "./icons/Icon";

export const severities = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof severities)[number];

export type Tone = "neutral" | "accent" | "info" | "success" | "warning" | "danger" | "violet" | Severity;

/** A small labelled pill. The label is the content; the icon or dot is decoration. */
export function Badge({
  tone = "neutral",
  icon,
  dot,
  mono,
  title,
  children,
}: {
  tone?: Tone;
  icon?: IconName;
  /** A leading dot, for states that need a shape without an icon. */
  dot?: boolean;
  /** Monospace, for identifiers such as formats. */
  mono?: boolean;
  title?: string;
  children: ReactNode;
}) {
  const cls = ["badge", `badge-${tone}`, mono && "badge-mono"].filter(Boolean).join(" ");
  return (
    <span className={cls} title={title}>
      {dot && <span className="badge-dot" aria-hidden="true" />}
      {icon && <Icon name={icon} size={12} />}
      {children}
    </span>
  );
}

/** Normalises a severity from the API (any case, possibly empty) to one of the five levels. */
export function severityOf(s: string | undefined | null): Severity {
  const v = (s ?? "").toLowerCase();
  return (severities as readonly string[]).includes(v) ? (v as Severity) : "unknown";
}

/** A vulnerability severity: its own ordered scale, distinct from danger, with a shape per level. */
export function SeverityChip({ severity }: { severity: string | undefined | null }) {
  const s = severityOf(severity);
  return (
    <Badge tone={s} icon={`sev-${s}`}>
      {s}
    </Badge>
  );
}

const kinds: Record<string, [Tone, IconName]> = {
  local: ["accent", "hard-drive"],
  remote: ["info", "cloud"],
  virtual: ["violet", "layers"],
};

/** A repository kind. Identity, not status: local, remote (a cache of an upstream) or virtual (a group). */
export function KindChip({ kind }: { kind: string }) {
  const [tone, icon] = kinds[kind] ?? ["neutral", "boxes"];
  return (
    <Badge tone={tone} icon={icon}>
      {kind}
    </Badge>
  );
}

/** A package format, in monospace like other identifiers. */
export function FormatChip({ format }: { format: string }) {
  return <Badge mono>{format}</Badge>;
}

const states: Record<string, [Tone, IconName]> = {
  // Finished well
  succeeded: ["success", "circle-check"],
  clean: ["success", "circle-check"],
  approved: ["success", "circle-check"],
  // Finished badly, or refused
  failed: ["danger", "circle-x"],
  rejected: ["danger", "circle-x"],
  blocked: ["danger", "circle-x"],
  // Needs attention or a decision
  pending: ["warning", "clock"],
  reported: ["warning", "triangle-exclamation-point"],
  // Accepted through an exception
  excepted: ["info", "shield-check"],
  // In flight
  queued: ["neutral", "clock"],
  running: ["info", "play"],
};

/** The state of a job, scan, exception request or gate decision, as the API names it. */
export function StateChip({ state }: { state: string }) {
  const [tone, icon] = states[state] ?? ["neutral", undefined];
  return (
    <Badge tone={tone} icon={icon}>
      {state}
    </Badge>
  );
}

/** A health or on/off indicator: a dot and a label, lighter than a chip for columns of repeated values. */
export function StatusDot({
  tone,
  children,
}: {
  tone: "neutral" | "success" | "warning" | "danger" | "info";
  children: ReactNode;
}) {
  return (
    <span className={`status-dot status-${tone}`}>
      <span className="dot" aria-hidden="true" />
      {children}
    </span>
  );
}
