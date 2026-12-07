import { cloneElement, isValidElement, useEffect, useId, useLayoutEffect, useRef, useState, type ReactElement, type ReactNode } from "react";
import { createPortal } from "react-dom";

// viewportMargin keeps a tooltip this far from the window edges.
const viewportMargin = 8;

// Tooltip renders a dark, edge-aware floating hint via a portal so it is
// never clipped by scrollable tables or cards. While it shows, the wrapped
// element is described by it (aria-describedby), so a screen reader reads
// the hint with the focused control. It is kept inside the viewport and
// flips below its anchor when there is no room above.
export function Tooltip({ content, children, className }: { content?: ReactNode; children: ReactNode; className?: string }) {
  const anchor = useRef<HTMLSpanElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const id = useId();
  const [pos, setPos] = useState<{ x: number; y: number; placement: "top" | "bottom"; shift: number } | null>(null);

  const open = () => {
    const el = anchor.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const placement = rect.top < 64 ? "bottom" : "top";
    const x = Math.min(Math.max(rect.left + rect.width / 2, 16), window.innerWidth - 16);
    const y = placement === "top" ? rect.top - 8 : rect.bottom + 8;
    setPos({ x, y, placement, shift: 0 });
  };

  // Once rendered, shift the tooltip horizontally into the viewport and
  // flip it when it overflows the top or bottom edge.
  useLayoutEffect(() => {
    const el = tip.current;
    const a = anchor.current;
    if (!pos || !el || !a) return;
    const box = el.getBoundingClientRect();
    let shift = 0;
    if (box.left < viewportMargin) shift = viewportMargin - box.left;
    else if (box.right > window.innerWidth - viewportMargin) shift = window.innerWidth - viewportMargin - box.right;
    let { placement, y } = pos;
    const rect = a.getBoundingClientRect();
    if (placement === "top" && box.top < viewportMargin) {
      placement = "bottom";
      y = rect.bottom + 8;
    } else if (placement === "bottom" && box.bottom > window.innerHeight - viewportMargin && rect.top > box.height + 16) {
      placement = "top";
      y = rect.top - 8;
    }
    if (shift !== pos.shift || placement !== pos.placement || y !== pos.y) setPos({ ...pos, placement, y, shift: pos.shift + shift });
  }, [pos]);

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

  // The described element is the wrapped one when it is a single element
  // (the control that takes focus); otherwise the wrapper.
  const single = isValidElement(children);
  const described = single ? cloneElement(children as ReactElement<{ "aria-describedby"?: string }>, { "aria-describedby": pos ? id : undefined }) : children;
  return (
    <>
      {/* biome-ignore lint/a11y/noStaticElementInteractions: hover and focus only show a hint; the wrapped control keeps its own role */}
      <span
        ref={anchor}
        className={"tooltip-anchor" + (className ? " " + className : "")}
        aria-describedby={!single && pos ? id : undefined}
        onMouseEnter={scheduleOpen}
        onMouseLeave={close}
        onFocus={open}
        onBlur={close}
      >
        {described}
      </span>
      {pos &&
        createPortal(
          <div
            ref={tip}
            id={id}
            role="tooltip"
            className={"tooltip tooltip-" + pos.placement}
            style={{ left: pos.x, top: pos.y, translate: pos.shift ? `${pos.shift}px 0` : undefined }}
          >
            {content}
          </div>,
          document.body,
        )}
    </>
  );
}
