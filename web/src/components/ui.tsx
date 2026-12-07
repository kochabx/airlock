import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { avatarSlot, initials, label, staffRoleMeta, tone, type Tone } from "../lib/format.ts";

// Tooltip renders a dark, edge-aware floating hint via a portal so it is
// never clipped by scrollable tables or cards.
export function Tooltip({ content, children, className }: { content?: ReactNode; children: ReactNode; className?: string }) {
  const anchor = useRef<HTMLSpanElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const [pos, setPos] = useState<{ x: number; y: number; placement: "top" | "bottom" } | null>(null);

  const open = () => {
    const el = anchor.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const placement = rect.top < 64 ? "bottom" : "top";
    const x = Math.min(Math.max(rect.left + rect.width / 2, 16), window.innerWidth - 16);
    const y = placement === "top" ? rect.top - 8 : rect.bottom + 8;
    setPos({ x, y, placement });
  };

  const scheduleOpen = () => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(open, 150);
  };

  const close = () => {
    window.clearTimeout(timer.current);
    setPos(null);
  };

  useEffect(() => () => window.clearTimeout(timer.current), []);

  useEffect(() => {
    if (!pos) return;
    const onScroll = () => setPos(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPos(null);
    };
    window.addEventListener("scroll", onScroll, true);
    document.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("scroll", onScroll, true);
      document.removeEventListener("keydown", onKey);
    };
  }, [pos]);

  if (!content) return <>{children}</>;

  return (
    <>
      <span
        ref={anchor}
        className={"tooltip-anchor" + (className ? " " + className : "")}
        onMouseEnter={scheduleOpen}
        onMouseLeave={close}
        onFocus={open}
        onBlur={close}
      >
        {children}
      </span>
      {pos &&
        createPortal(
          <div role="tooltip" className={"tooltip tooltip-" + pos.placement} style={{ left: pos.x, top: pos.y }}>
            {content}
          </div>,
          document.body,
        )}
    </>
  );
}

export function Icon({ d, className }: { d: string; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className}>
      <path d={d} />
    </svg>
  );
}

export const icons = {
  check: "m5 12 5 5 9-10",
  close: "M6 6l12 12M18 6 6 18",
  chevronDown: "m6 9 6 6 6-6",
  chevronRight: "m9 6 6 6-6 6",
  refresh: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
  search: "m21 21-4.3-4.3M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z",
  ok: "M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
  alert: "M12 7v6M12 17h0",
  bolt: "M13 2 4 14h7l-1 8 9-12h-7l1-8Z",
};

// Badge shows a status value: localized where a label exists, with the raw
// value kept in a dark tooltip.
export function Badge({ value, tone: forced, children }: { value?: string; tone?: Tone; children?: ReactNode }) {
  const text = value ?? "";
  const name = text ? label(text) : "";
  const badge = <span className={"badge badge-" + (forced ?? tone(text))}>{children ?? (name || text)}</span>;
  return name ? <Tooltip content={text}>{badge}</Tooltip> : badge;
}

export function Avatar({ name, empty }: { name: string; empty?: boolean }) {
  if (empty) return <span className="avatar empty">?</span>;
  return (
    <Tooltip content={name}>
      <span className={"avatar av-" + avatarSlot(name)}>{initials(name)}</span>
    </Tooltip>
  );
}

export function Tags({ values }: { values?: string[] }) {
  if (!values?.length) return <span className="dim">—</span>;
  return (
    <span>
      {values.map((v) => (
        <span key={v} className="tag">
          {v}
        </span>
      ))}
    </span>
  );
}

export function RoleTags({ roles }: { roles?: string[] }) {
  if (!roles?.length) return <span className="dim">—</span>;
  return (
    <span className="role-tags">
      {roles.map((r) => {
        const meta = staffRoleMeta[r];
        if (meta) {
          return (
            <Tooltip
              key={r}
              content={
                <>
                  <div className="tip-title">{meta.label}</div>
                  <div className="tip-desc">{meta.desc}</div>
                </>
              }
            >
              <span className={"role-pill badge-" + meta.tone + " mono"}>{r}</span>
            </Tooltip>
          );
        }
        return (
          <Tooltip
            key={r}
            content={
              <>
                <div className="tip-title">工具角色</div>
                <div className="tip-desc">策略控制可调用的 MCP 工具</div>
              </>
            }
          >
            <span className="tag mono">{r}</span>
          </Tooltip>
        );
      })}
    </span>
  );
}

// Scope shows an environment or namespace limit; an empty list (or "*")
// places no limit.
export function Scope({ values }: { values?: string[] }) {
  if (!values?.length || values.includes("*")) {
    return (
      <Tooltip content="未限制，可用全部">
        <span className="dim">不限</span>
      </Tooltip>
    );
  }
  return <span>{values.join(", ")}</span>;
}

export function EmptyRow({ cols, text }: { cols: number; text: string }) {
  return (
    <tr>
      <td className="empty" colSpan={cols}>
        {text}
      </td>
    </tr>
  );
}

const skelWidths = ["72%", "54%", "84%", "62%", "48%"];

export function SkeletonRows({ cols, rows = 4 }: { cols: number; rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }, (_, r) => (
        <tr key={r} className="skel-row" aria-hidden="true">
          {Array.from({ length: cols }, (_, c) => (
            <td key={c}>
              <span className="skel" style={{ width: skelWidths[(r + c) % skelWidths.length] }} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

export interface Option {
  value: string;
  label: string;
}

// Select is a styled listbox; native <select> popups cannot be styled.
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
  const listID = useId();
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);
  const current = options.find((o) => o.value === value);
  return (
    <div ref={wrap} className={"select" + (open ? " open" : "")}>
      <button
        type="button"
        className="select-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listID}
        aria-label={aria}
        disabled={disabled}
        onClick={() => setOpen(!open)}
      >
        <span className="select-value">{current?.label ?? ""}</span>
        <Icon d={icons.chevronDown} />
      </button>
      {open && (
        <div id={listID} className="select-menu" role="listbox">
          {options.map((o) => (
            <button
              key={o.value}
              type="button"
              role="option"
              aria-selected={o.value === value}
              className={"select-item" + (o.value === value ? " on" : "")}
              onClick={() => {
                setOpen(false);
                if (o.value !== value) onChange(o.value);
              }}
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

// OTPInput is six one-digit boxes: typing advances, Backspace steps back,
// arrows move, and pasting a whole code fills from the focused box. It owns
// its digits; a parent clears it by changing its key. onChange reports the
// digits typed so far (complete when six long).
export function OTPInput({
  onChange,
  onComplete,
  onEnter,
  disabled,
  autoFocus,
  className,
}: {
  onChange: (code: string) => void;
  onComplete?: (code: string) => void;
  onEnter?: () => void;
  disabled?: boolean;
  autoFocus?: boolean;
  className?: string;
}) {
  const boxes = useRef<(HTMLInputElement | null)[]>([]);
  const [digits, setDigits] = useState<string[]>(["", "", "", "", "", ""]);
  useEffect(() => {
    if (autoFocus && !disabled) boxes.current[0]?.focus();
  }, [autoFocus, disabled]);
  const update = (next: string[], focus: number) => {
    setDigits(next);
    const code = next.join("");
    onChange(code);
    boxes.current[focus]?.focus();
    if (code.length === 6 && next.every(Boolean)) onComplete?.(code);
  };
  const fill = (from: number, input: string) => {
    const next = digits.slice();
    let i = from;
    for (const d of input) {
      if (i >= 6) break;
      next[i++] = d;
    }
    update(next, Math.min(i, 5));
  };
  return (
    <div className={"otp-boxes" + (className ? " " + className : "")} role="group" aria-label="6 位 TOTP">
      {digits.map((d, i) => (
        <Fragment key={i}>
          {i === 3 && (
            <span className="otp-sep" aria-hidden="true">
              –
            </span>
          )}
          <input
            ref={(el) => {
              boxes.current[i] = el;
            }}
            inputMode="numeric"
            maxLength={1}
            autoComplete={i === 0 ? "one-time-code" : "off"}
            aria-label={"第 " + (i + 1) + " 位"}
            className={d ? "filled" : ""}
            value={d}
            disabled={disabled}
            onFocus={(e) => e.target.select()}
            onChange={(e) => {
              const typed = e.target.value.replace(/\D/g, "");
              if (typed) fill(i, typed);
              else {
                const next = digits.slice();
                next[i] = "";
                update(next, i);
              }
            }}
            onKeyDown={(e) => {
              if (e.key === "Backspace" && !d && i > 0) {
                const next = digits.slice();
                next[i - 1] = "";
                update(next, i - 1);
                e.preventDefault();
              } else if (e.key === "ArrowLeft" && i > 0) boxes.current[i - 1]?.focus();
              else if (e.key === "ArrowRight" && i < 5) boxes.current[i + 1]?.focus();
              else if (e.key === "Enter" && digits.every(Boolean)) {
                e.preventDefault();
                onEnter?.();
              }
            }}
            onPaste={(e) => {
              const pasted = (e.clipboardData.getData("text") || "").replace(/\D/g, "");
              if (!pasted) return;
              e.preventDefault();
              fill(i, pasted);
            }}
          />
        </Fragment>
      ))}
    </div>
  );
}

// useShake replays the shake animation on an element each time it is
// called, e.g. after a rejected code.
export function useShake(): [string, () => void] {
  const [n, setN] = useState(0);
  const [on, setOn] = useState(false);
  useEffect(() => {
    if (!n) return;
    setOn(false);
    const id = requestAnimationFrame(() => setOn(true));
    return () => cancelAnimationFrame(id);
  }, [n]);
  return [on ? " shake" : "", () => setN((v) => v + 1)];
}

// Secret shows a value that is displayed only once (a new token or a
// temporary password) with a copy button.
export function Secret({ title, note, value, onCopy }: { title?: string; note: string; value: string; onCopy: (v: string) => void }) {
  return (
    <div className="secret">
      {title && (
        <div className="secret-head">
          <b>{title}</b>
        </div>
      )}
      <p className="secret-note">{note}</p>
      <div className="secret-row">
        <code>{value}</code>
        <button type="button" className="secondary" onClick={() => onCopy(value)}>
          复制
        </button>
      </div>
    </div>
  );
}

export function PageHead({ title, description, children }: { title: string; description?: string; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {children && <div className="toolbar">{children}</div>}
    </div>
  );
}

export function RefreshButton({ onClick, busy, label: text = "刷新" }: { onClick: () => void; busy?: boolean; label?: string }) {
  return (
    <button type="button" className={"secondary" + (busy ? " busy" : "")} onClick={onClick} disabled={busy}>
      {text}
    </button>
  );
}
