import { Fragment, useEffect, useRef, useState, } from "react";

// OTPInput is six one-digit boxes: typing advances, Backspace steps back,
// arrows move, and pasting a whole code fills from the focused box. It owns
// its digits; a parent clears it by changing its key. onChange reports the
// digits typed so far (complete when six long).
const otpSlots = ["d0", "d1", "d2", "d3", "d4", "d5"] as const;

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
    <fieldset className={"otp-boxes" + (className ? " " + className : "")} aria-label="6 位 TOTP">
      {otpSlots.map((slot, i) => {
        const d = digits[i] ?? "";
        return (
          <Fragment key={slot}>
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
        );
      })}
    </fieldset>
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
