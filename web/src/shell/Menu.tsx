// SPDX-License-Identifier: Apache-2.0
// A menu button (WAI-ARIA menu pattern): the button opens a list of menu items, arrow keys move between them,
// Escape or choosing an item closes it and returns focus to the button, and a click outside or Tab closes it.

import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

const itemSelector = '[role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"]';

export function Menu({
  label,
  button,
  buttonClassName,
  align = "end",
  children,
}: {
  /** The button's accessible name. */
  label: string;
  /** What the button shows (an icon, initials), hidden from assistive technology: the label names it. */
  button: ReactNode;
  buttonClassName?: string;
  align?: "start" | "end";
  /** The menu items (role menuitem, menuitemradio or menuitemcheckbox); choosing one closes the menu. */
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const wrap = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);

  const items = () => Array.from(list.current?.querySelectorAll<HTMLElement>(itemSelector) ?? []);
  const close = (refocus = true) => {
    setOpen(false);
    if (refocus) btn.current?.focus();
  };

  useEffect(() => {
    if (!open) return;
    const checked = list.current?.querySelector<HTMLElement>('[aria-checked="true"]');
    (checked ?? items()[0])?.focus();
    const outside = (e: PointerEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const all = items();
    const at = all.indexOf(document.activeElement as HTMLElement);
    const move = (i: number) => all[(i + all.length) % all.length]?.focus();
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        move(at + 1);
        break;
      case "ArrowUp":
        e.preventDefault();
        move(at - 1);
        break;
      case "Home":
        e.preventDefault();
        move(0);
        break;
      case "End":
        e.preventDefault();
        move(all.length - 1);
        break;
      case "Escape":
        e.preventDefault();
        close();
        break;
      case "Tab":
        close(false);
        break;
    }
  };

  return (
    <div className="menu" ref={wrap}>
      <button
        ref={btn}
        type="button"
        className={buttonClassName}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen(!open)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && !open) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        <span aria-hidden="true" className="menu-button-face">
          {button}
        </span>
        <span className="visually-hidden">{label}</span>
      </button>
      {open && (
        // The menu role makes this container interactive; the keys move focus between its items.
        // eslint-disable-next-line jsx-a11y/interactive-supports-focus
        <div
          id={id}
          ref={list}
          role="menu"
          aria-label={label}
          className={`menu-list menu-${align}`}
          onKeyDown={onKeyDown}
          onClick={(e) => {
            if ((e.target as HTMLElement).closest(itemSelector)) close();
          }}
        >
          {children}
        </div>
      )}
    </div>
  );
}
