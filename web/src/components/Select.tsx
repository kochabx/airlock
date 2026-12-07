import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { Icon, icons } from "./Icon.tsx";

export interface Option {
  value: string;
  label: string;
}

// Select is a styled listbox; native <select> popups cannot be styled. It
// follows the listbox keyboard pattern: arrows (or Home/End) move between
// options, Enter or Space picks one, Escape and Tab close the list and
// return focus to the trigger.
export function Select({
  value,
  options,
  onChange,
  label: aria,
  disabled,
}: {
  value: string;
  options: Option[];
  onChange: (v: string) => void;
  label: string;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const listID = useId();
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  // Opening moves focus to the selected option (else the first).
  useEffect(() => {
    if (!open) return;
    const items = menu.current?.querySelectorAll<HTMLElement>("[role=option]");
    const selected = menu.current?.querySelector<HTMLElement>("[aria-selected=true]");
    (selected ?? items?.[0])?.focus();
  }, [open]);

  const close = () => {
    setOpen(false);
    trigger.current?.focus();
  };
  const pick = (v: string) => {
    close();
    if (v !== value) onChange(v);
  };
  const onMenuKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const items = [...(menu.current?.querySelectorAll<HTMLElement>("[role=option]") ?? [])];
    const at = items.indexOf(document.activeElement as HTMLElement);
    const focus = (i: number) => items[(i + items.length) % items.length]?.focus();
    switch (e.key) {
      case "ArrowDown":
        focus(at + 1);
        break;
      case "ArrowUp":
        focus(at - 1);
        break;
      case "Home":
        focus(0);
        break;
      case "End":
        focus(items.length - 1);
        break;
      case "Escape":
        close();
        break;
      case "Tab":
        setOpen(false);
        return; // let focus move on
      default:
        return;
    }
    e.preventDefault();
    e.stopPropagation();
  };
  const current = options.find((o) => o.value === value);
  return (
    <div ref={wrap} className={"select" + (open ? " open" : "")}>
      <button
        ref={trigger}
        type="button"
        className="select-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listID}
        aria-label={aria}
        disabled={disabled}
        onClick={() => setOpen(!open)}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        <span className="select-value">{current?.label ?? ""}</span>
        <Icon d={icons.chevronDown} />
      </button>
      {open && (
        <div ref={menu} id={listID} className="select-menu" role="listbox" aria-label={aria} tabIndex={-1} onKeyDown={onMenuKey}>
          {options.map((o) => (
            <button
              key={o.value}
              type="button"
              role="option"
              tabIndex={-1}
              aria-selected={o.value === value}
              className={"select-item" + (o.value === value ? " on" : "")}
              onClick={() => pick(o.value)}
            >
              <span>{o.label}</span>
              <Icon d={icons.check} />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// Choices is a group of toggle chips (multi-select).
export function Choices({
  options,
  selected,
  onChange,
  label: aria,
  disabled,
}: {
  options: string[];
  selected: string[];
  onChange: (v: string[]) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    // biome-ignore lint/a11y/useSemanticElements: a fieldset's legend and border do not fit the chip row
    <div className="choices" role="group" aria-label={aria}>
      {options.map((o) => (
        <label key={o} className="choice">
          <input
            type="checkbox"
            checked={selected.includes(o)}
            disabled={disabled}
            onChange={(e) => onChange(e.target.checked ? [...selected, o] : selected.filter((v) => v !== o))}
          />
          <span>{o}</span>
        </label>
      ))}
    </div>
  );
}
