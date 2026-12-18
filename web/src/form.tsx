// SPDX-License-Identifier: Apache-2.0
// The one way the portal's forms validate and report errors (CONTRIBUTING.md, "Portal forms"). Every <form> is a
// <Form>, and every submit button a <Submit>; a test (form.test.tsx) fails on a form or submit button anywhere else.
//
// On submit, <Form> checks every control in JavaScript, never with the browser's own bubbles (noValidate), whose
// display is unreliable on phones:
//
//   - the constraints on the control: required, type="url" and type="email", pattern, min and max, minLength and
//     maxLength, and data-validate (see validators below);
//   - then the form's own validate(), for rules across fields.
//
// Each problem shows under its field (red border, aria-invalid, the message linked with aria-describedby), and in a
// summary at the top of the form that links to each field; the first field in error gets focus and scrolls into
// view. An error clears as soon as the field is fixed. Only a form without problems calls onSubmit, with the
// submit button disabled and showing "Saving…" until it settles. A failed request always shows: next to the field
// the server names (the error body's "field"), else in the summary and next to the submit button.

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type FormEvent,
  type FormHTMLAttributes,
  type ReactNode,
} from "react";
import { ApiError } from "./api";
import { useTimeout } from "./hooks";

/** Errors keyed by a control's name or id; the key "" is the form's general error. */
export type FormErrors = Record<string, string | undefined>;

/** Thrown from onSubmit to show errors on fields (keyed by name or id), for checks that need the server. */
export class FormError extends Error {
  constructor(readonly errors: FormErrors) {
    super(Object.values(errors).find(Boolean) ?? "invalid input");
    this.name = "FormError";
  }
}

/** A Go duration (time.ParseDuration): 30s, 1.5h, 1h30m, and a bare 0. */
const goDuration = /^(0|(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+)$/;

/** Checks for data-validate="…", on a control's non-empty value; each returns a problem or undefined. */
export const validators: Record<string, (value: string, label: string) => string | undefined> = {
  /** A duration as the server parses it (Go): 30s, 10m, 1h, 1h30m. */
  duration: (v, label) =>
    goDuration.test(v.trim()) ? undefined : `${label} must be a duration such as 30s, 10m or 1h.`,
  /** A whole number of days (30d), or a duration as above (12h): the server's lifetimes and ages. */
  age: (v, label) =>
    /^\d+d$/.test(v.trim()) || goDuration.test(v.trim())
      ? undefined
      : `${label} must be a number of days such as 30d, or a duration such as 12h.`,
  /** A size in bytes, or with a unit: 500MB, 10GiB. */
  size: (v, label) =>
    /^\d+(\.\d+)?\s*(KiB|MiB|GiB|TiB|KB|MB|GB|TB|B)?$/.test(v.trim())
      ? undefined
      : `${label} must be a size such as 500MB or 10GiB.`,
  /** An absolute http:// or https:// URL. */
  "http-url": (v, label) => {
    try {
      const u = new URL(v.trim());
      if ((u.protocol === "http:" || u.protocol === "https:") && u.host) return undefined;
    } catch {
      // not a URL at all
    }
    return `${label} must be a full URL starting with http:// or https://, such as https://example.org.`;
  },
};

type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

function isControl(el: Element): el is Control {
  return (
    el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement
  );
}

/** The label a message names a control by: its <label>, else its aria-label, else its name. */
export function labelOf(el: Control): string {
  const text = el.labels?.[0]?.textContent ?? el.getAttribute("aria-label") ?? el.name ?? "This field";
  return text.replace(/\s+/g, " ").trim() || "This field";
}

/** The problem with one control, or undefined. Disabled, read-only and hidden controls are not checked. */
export function problemOf(el: Control): string | undefined {
  if (el.disabled || (el instanceof HTMLInputElement && (el.type === "hidden" || el.readOnly)))
    return undefined;
  if (el instanceof HTMLInputElement && (el.type === "submit" || el.type === "button" || el.type === "reset"))
    return undefined;
  const label = labelOf(el);
  const v = el.validity;
  const value = el.value;
  if (
    v.valueMissing ||
    (el.required && value.trim() === "" && !(el instanceof HTMLInputElement && isCheck(el)))
  )
    return el.dataset.requiredMessage ?? `${label} is required.`;
  if (v.badInput) return `${label} must be a number.`;
  if (v.typeMismatch) {
    if (el.type === "email") return el.dataset.invalidMessage ?? `${label} must be an email address.`;
    return el.dataset.invalidMessage ?? `${label} must be a full URL, such as https://example.org.`;
  }
  if (v.patternMismatch) return el.dataset.invalidMessage ?? `${label} is not in the expected form.`;
  // Browsers flag tooShort only after typing, so the lengths are checked here.
  if (!(el instanceof HTMLSelectElement)) {
    if (el.minLength > 0 && value !== "" && value.length < el.minLength)
      return `${label} must be at least ${el.minLength} characters.`;
    if (el.maxLength >= 0 && value.length > el.maxLength)
      return `${label} must be at most ${el.maxLength} characters.`;
  }
  if (el instanceof HTMLInputElement) {
    const min = el.getAttribute("min");
    const max = el.getAttribute("max");
    const range =
      min !== null && max !== null
        ? `${label} must be from ${min} to ${max}.`
        : min !== null
          ? `${label} must be at least ${min}.`
          : `${label} must be at most ${max}.`;
    if (v.rangeUnderflow || v.rangeOverflow) return el.dataset.invalidMessage ?? range;
    if (v.stepMismatch) return el.dataset.invalidMessage ?? `${label} must be a whole number.`;
  }
  const kind = el.dataset.validate;
  if (kind && value.trim() !== "") {
    const check = validators[kind];
    if (!check) throw new Error(`unknown data-validate ${kind}`);
    const msg = check(value, label);
    if (msg) return el.dataset.invalidMessage ?? msg;
  }
  return undefined;
}

function isCheck(el: HTMLInputElement) {
  return el.type === "checkbox" || el.type === "radio";
}

/** The control a key names in form: by name first (what servers and validate() use), then by id. */
function controlOf(form: HTMLFormElement, key: string): Control | undefined {
  if (!key) return undefined;
  for (const el of Array.from(form.elements)) {
    if (isControl(el) && el.name === key) return el;
  }
  const el = form.ownerDocument.getElementById(key);
  return el && isControl(el) && form.contains(el) ? el : undefined;
}

/** A control's key for its error: its id (every control in a Field has one), else its name. */
function keyOf(el: Control): string {
  return el.id || el.name;
}

/**
 * Moves errors keyed by a name (from validate(), a FormError or the server) to the id of the control they name, so
 * the control's Field shows them; errors that name no control become part of the general error.
 */
export function placeErrors(form: HTMLFormElement, errors: FormErrors): FormErrors {
  const out: FormErrors = {};
  const general: string[] = [];
  for (const [key, msg] of Object.entries(errors)) {
    if (!msg) continue;
    const el = controlOf(form, key);
    if (el && keyOf(el)) out[keyOf(el)] = msg;
    else general.push(msg);
  }
  if (general.length) out[""] = general.join(" ");
  return out;
}

/** Every control's problem, keyed by control. */
export function checkControls(form: HTMLFormElement): FormErrors {
  const out: FormErrors = {};
  for (const el of Array.from(form.elements)) {
    if (!isControl(el)) continue;
    const key = keyOf(el);
    if (!key || out[key]) continue;
    const msg = problemOf(el);
    if (msg) out[key] = msg;
  }
  return out;
}

/** fetch() rejects with a TypeError when the request never reached the server: "Failed to fetch" (Chrome),
 * "NetworkError when attempting to fetch resource." (Firefox), "Load failed" (Safari). */
function isNetworkFailure(err: unknown): boolean {
  return err instanceof TypeError && /failed to fetch|networkerror|load failed/i.test(err.message);
}

/** A failed submit's errors: a FormError's, the field the server names (ApiError.field), else a general one. The
 * server's message is shown as it is. */
function errorsOfRequest(err: unknown): FormErrors {
  if (err instanceof FormError) return err.errors;
  if ((err instanceof ApiError && err.status === 0) || isNetworkFailure(err))
    return { "": "Cannot reach the server. Check the connection and try again." };
  const msg = (err instanceof Error ? err.message : String(err)) || "The request failed.";
  if (err instanceof ApiError && err.field) return { [err.field]: msg };
  return { "": msg };
}

interface FormState {
  errors: FormErrors;
  busy: boolean;
  /** The value of the Submit that started the running submit, for forms with several. */
  active?: string;
  /** The id of the general error's text next to the submit button. */
  generalId: string;
}

const FormContext = createContext<FormState | undefined>(undefined);

/** The error a control (by its id) shows, if it is in a Form. */
export function useFieldError(id: string): string | undefined {
  return useContext(FormContext)?.errors[id];
}

/** Whether the enclosing Form is submitting. */
export function useFormBusy(): boolean {
  return useContext(FormContext)?.busy ?? false;
}

type Source = "check" | "server";

export type FormProps = Omit<FormHTMLAttributes<HTMLFormElement>, "onSubmit" | "noValidate"> & {
  /** Runs when every control is valid, with the value of the Submit pressed (forms with several). A rejection shows
   * as an error: on the field it names (ApiError.field, a FormError), else in the summary and next to the submit
   * button. */
  onSubmit: (action?: string) => unknown;
  /** Rules across fields, keyed by a control's name or id; run after each control's own checks. */
  validate?: () => FormErrors;
  /** Maps a failed request to field errors, for servers that name the field only in the message. */
  errorsOf?: (err: unknown) => FormErrors | undefined;
  /** Search forms and one-field toolbars do not list their one error twice. */
  summary?: boolean;
  children: ReactNode;
};

interface Entry {
  key: string;
  msg: string;
  source: Source;
}

export function Form({ onSubmit, validate, errorsOf, summary = true, children, ...rest }: FormProps) {
  const ref = useRef<HTMLFormElement | null>(null);
  // The errors shown, in the order of their fields (the general error first).
  const [entries, setEntries] = useState<Entry[]>([]);
  const [busy, setBusy] = useState(false);
  const [active, setActive] = useState<string>();
  const busyRef = useRef(false);
  const later = useTimeout();
  const generalId = useId() + "-general";
  const summaryRef = useRef<HTMLDivElement>(null);
  // Counts submits with errors, so the same errors twice still move focus.
  const [attempt, setAttempt] = useState(0);
  // The latest validate(), for checks that run after the parent has re-rendered with an edited value.
  const latest = useRef(validate);
  useLayoutEffect(() => {
    latest.current = validate;
  });

  const checkAll = useCallback((): FormErrors => {
    const form = ref.current;
    if (!form) return {};
    const found = checkControls(form);
    const custom = placeErrors(form, latest.current?.() ?? {});
    // validate() knows more than a control's constraints, so its message wins for the same control.
    return { ...found, ...custom };
  }, []);

  // After a submit with errors, focus the first field in error (or bring the general error into view).
  useEffect(() => {
    if (!attempt) return;
    const form = ref.current;
    const first = entries.find((e) => e.key);
    const el = form && first ? controlOf(form, first.key) : undefined;
    if (el) {
      el.focus({ preventScroll: true });
      el.scrollIntoView?.({ block: "center" });
      return;
    }
    if (entries.length) {
      const near = form?.ownerDocument.getElementById(generalId);
      (near ?? summaryRef.current)?.scrollIntoView?.({ block: "center" });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt]);

  const show = (found: FormErrors, source: Source) => {
    const form = ref.current;
    const els = form ? Array.from(form.elements) : [];
    const at = (key: string) => {
      if (!key) return -1;
      const i = els.findIndex((el) => isControl(el) && keyOf(el) === key);
      return i < 0 ? els.length : i;
    };
    const list = Object.entries(found)
      .filter((x): x is [string, string] => !!x[1])
      .map(([key, msg]) => ({ key, msg, source }))
      .sort((x, y) => at(x.key) - at(y.key));
    setEntries(list);
    if (list.length) setAttempt((n) => n + 1);
  };

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (busyRef.current) return;
    const submitter = (e.nativeEvent as SubmitEvent).submitter;
    const action = submitter instanceof HTMLButtonElement && submitter.value ? submitter.value : undefined;
    const found = checkAll();
    if (Object.values(found).some(Boolean)) {
      show(found, "check");
      return;
    }
    setEntries([]);
    busyRef.current = true;
    setBusy(true);
    setActive(action);
    try {
      await onSubmit(action);
    } catch (err) {
      const form = ref.current;
      const mapped = (err instanceof FormError ? undefined : errorsOf?.(err)) ?? errorsOfRequest(err);
      show(form ? placeErrors(form, mapped) : { "": String(err) }, "server");
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  // After a submit with errors, any edit checks the form again once the parent has its new value, and keeps only the
  // problems still true: an error clears as soon as it is fixed, also by another field (a password typed again, an
  // action ticked). A server's error on a field clears when that field changes; its general error stays until the
  // next submit. Problems not yet submitted are not shown early.
  const onEdit = (e: FormEvent<HTMLFormElement>) => {
    const el = e.target as Element;
    if (!isControl(el)) return;
    const key = keyOf(el);
    later(() => {
      setEntries((list) => {
        if (!list.length) return list;
        const now = checkAll();
        const next = list.flatMap((x): Entry[] => {
          if (x.source === "server") return x.key && x.key === key ? [] : [x];
          const msg = now[x.key];
          return msg ? [{ ...x, msg }] : [];
        });
        return next.length === list.length && next.every((x, i) => x.msg === list[i]?.msg) ? list : next;
      });
    }, 0);
  };

  const errors = useMemo(() => Object.fromEntries(entries.map((x) => [x.key, x.msg])), [entries]);
  const state = useMemo(() => ({ errors, busy, active, generalId }), [errors, busy, active, generalId]);

  return (
    <FormContext.Provider value={state}>
      <form
        ref={ref}
        {...rest}
        noValidate
        onSubmit={(e) => void submit(e)}
        onChange={onEdit}
        onInput={onEdit}
      >
        {summary && entries.length > 0 && (
          <div className="error-summary" role="alert" ref={summaryRef} tabIndex={-1}>
            <p className="error-summary-title">
              {entries.length === 1 ? "There is a problem:" : `There are ${entries.length} problems:`}
            </p>
            <ul>
              {entries.map(({ key, msg }) => (
                <li key={key || "general"}>
                  {key ? (
                    <a
                      href={`#${key}`}
                      onClick={(e) => {
                        e.preventDefault();
                        const el = ref.current && controlOf(ref.current, key);
                        el?.focus({ preventScroll: true });
                        el?.scrollIntoView?.({ block: "center" });
                      }}
                    >
                      {msg}
                    </a>
                  ) : (
                    msg
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
        {children}
      </form>
    </FormContext.Provider>
  );
}

/**
 * A form's submit button: disabled while the form submits, with busyLabel ("Saving…") as its text, and the form's
 * general error (a failed request) right before it, where the person is looking.
 */
export function Submit({
  busyLabel = "Saving…",
  className = "primary",
  children,
  disabled,
  value,
  showError = true,
  ...rest
}: {
  busyLabel?: string;
  /** Names the action in a form with several Submits; onSubmit gets it. */
  value?: string;
  /** The general error shows before one Submit only: in a form with several, before the first. */
  showError?: boolean;
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, "type" | "value">) {
  const ctx = useContext(FormContext);
  const busy = ctx?.busy ?? false;
  const general = showError ? ctx?.errors[""] : undefined;
  return (
    <>
      {general && (
        <p id={ctx?.generalId} className="field-error submit-error">
          {general}
        </p>
      )}
      <button
        {...rest}
        type="submit"
        value={value}
        className={className}
        disabled={disabled || busy}
        aria-describedby={general ? ctx?.generalId : rest["aria-describedby"]}
      >
        {busy && ctx?.active === value ? busyLabel : children}
      </button>
    </>
  );
}

/**
 * What a submit did, next to its button, where the person is looking (a page that navigates away needs none). The
 * live region is always there, so screen readers announce the message when it appears.
 */
export function SubmitStatus({ children }: { children?: ReactNode }) {
  return (
    <p role="status" className="submit-status">
      {children}
    </p>
  );
}

/** A failed action outside a form (a delete button), next to its button. */
export function ActionError({ children }: { children?: ReactNode }) {
  if (!children) return null;
  return (
    <p role="alert" className="field-error submit-error">
      {children}
    </p>
  );
}

/** The error of a control that is not in a Field (a group of checkboxes), by the control's name or id. */
export function InlineError({ name, id }: { name: string; id?: string }) {
  const error = useFieldError(name);
  if (!error) return null;
  return (
    <small id={id} className="field-error">
      {error}
    </small>
  );
}
