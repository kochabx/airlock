
// ui.tsx re-exports the split-out controls so callers import from one place.
export { OTPInput, useShake } from "./OTPInput.tsx";
export { Choices, type Option, Select } from "./Select.tsx";
export { Tooltip } from "./Tooltip.tsx";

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
