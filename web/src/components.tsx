// SPDX-License-Identifier: Apache-2.0
// Shared building blocks. Every control has a visible label, errors are announced, and focus stays visible.

import { useId, type ReactNode, type InputHTMLAttributes, type SelectHTMLAttributes } from "react";
import { useFieldError } from "./form";
import type { Async } from "./hooks";
import { Link } from "./router";

export function Page({
  title,
  actions,
  children,
}: {
  title: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <>
      <div className="page-head">
        <h1>{title}</h1>
        {actions && <div className="actions">{actions}</div>}
      </div>
      {children}
    </>
  );
}

export function Notice({
  kind = "info",
  children,
}: {
  kind?: "info" | "error" | "success";
  children: ReactNode;
}) {
  if (!children) return null;
  return (
    <div className={`notice notice-${kind}`} role={kind === "error" ? "alert" : "status"}>
      {children}
    </div>
  );
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <p className="muted" role="status" aria-live="polite">
      {label}
    </p>
  );
}

/** Renders loading, error or the data of an async call. */
export function Await<T>({ state, children }: { state: Async<T>; children: (data: T) => ReactNode }) {
  if (state.error) return <Notice kind="error">{state.error.message}</Notice>;
  if (state.data === undefined) return <Loading />;
  return <>{children(state.data)}</>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

type FieldProps = {
  label: string;
  hint?: ReactNode;
  /** An error to show; inside a Form, the form's error for this control shows without it. */
  error?: string;
  /** The control's name, for errors that validate() or the server key by name. */
  name?: string;
  children: (props: {
    id: string;
    name?: string;
    "aria-describedby"?: string;
    "aria-invalid"?: boolean;
  }) => ReactNode;
};

/** A labelled control with an optional hint and error, wired up with ids. In a Form (form.tsx), the form's
 * validation error for the control shows here. */
export function Field({ label, hint, error, name, children }: FieldProps) {
  const id = useId();
  const formError = useFieldError(id);
  const shown = error ?? formError;
  const hintId = hint ? id + "-hint" : undefined;
  const errId = shown ? id + "-err" : undefined;
  const describedBy = [errId, hintId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={shown ? "field field-invalid" : "field"}>
      <label htmlFor={id}>{label}</label>
      {children({ id, name, "aria-describedby": describedBy, "aria-invalid": shown ? true : undefined })}
      {shown && (
        <small id={errId} className="field-error">
          {shown}
        </small>
      )}
      {hint && (
        <small id={hintId} className="hint">
          {hint}
        </small>
      )}
    </div>
  );
}

export function TextField({
  label,
  hint,
  error,
  requiredMessage,
  invalidMessage,
  validate,
  ...input
}: {
  label: string;
  hint?: ReactNode;
  error?: string;
  /** The message when it is required and empty, such as "Upstream URL is required for a remote repository." */
  requiredMessage?: string;
  /** The message when it does not match its pattern, type or range. */
  invalidMessage?: string;
  /** A check of form.tsx's validators: "duration", "age", "size" or "http-url". */
  validate?: "duration" | "age" | "size" | "http-url";
} & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <Field label={label} hint={hint} error={error} name={input.name}>
      {(p) => (
        <input
          {...p}
          {...input}
          data-required-message={requiredMessage}
          data-invalid-message={invalidMessage}
          data-validate={validate}
        />
      )}
    </Field>
  );
}

export function SelectField({
  label,
  hint,
  error,
  requiredMessage,
  options,
  ...select
}: {
  label: string;
  hint?: ReactNode;
  error?: string;
  requiredMessage?: string;
  options: (string | [string, string])[];
} & SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <Field label={label} hint={hint} error={error} name={select.name}>
      {(p) => (
        <select {...p} {...select} data-required-message={requiredMessage}>
          {options.map((o) => {
            const [value, text] = typeof o === "string" ? [o, o] : o;
            return (
              <option key={value} value={value}>
                {text}
              </option>
            );
          })}
        </select>
      )}
    </Field>
  );
}

export function Check({
  label,
  hint,
  ...input
}: { label: ReactNode; hint?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  const error = useFieldError(id);
  const describedBy = [error && id + "-err", hint && id + "-hint"].filter(Boolean).join(" ") || undefined;
  return (
    <div className="check">
      <input
        type="checkbox"
        id={id}
        aria-describedby={describedBy}
        aria-invalid={error ? true : undefined}
        {...input}
      />
      <label htmlFor={id}>{label}</label>
      {error && (
        <small id={id + "-err"} className="field-error">
          {error}
        </small>
      )}
      {hint && (
        <small id={id + "-hint"} className="hint">
          {hint}
        </small>
      )}
    </div>
  );
}

/** Route-backed tabs: each tab is a link, the current one marked with aria-current. */
export function Tabs({
  label,
  tabs,
  current,
}: {
  label: string;
  tabs: [string, string, string][];
  current: string;
}) {
  return (
    <nav className="tabs" aria-label={label}>
      <ul>
        {tabs.map(([key, text, to]) => (
          <li key={key}>
            <Link to={to} aria-current={key === current ? "page" : undefined}>
              {text}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** A table that scrolls sideways on narrow screens instead of breaking the layout. */
export function Table({ caption, children }: { caption: string; children: ReactNode }) {
  return (
    // The wrapper scrolls; it is focusable so keyboard users can scroll it too.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
    <div className="table-wrap" tabIndex={0} role="region" aria-label={caption}>
      <table>
        <caption className="visually-hidden">{caption}</caption>
        {children}
      </table>
    </div>
  );
}

/** Asks for confirmation before a destructive action. */
export function confirmed(message: string): boolean {
  return window.confirm(message);
}

/** One figure in a summary list (use inside <dl className="stats">). */
export function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="stat">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}
