import type { ReactNode } from "react";
import { Tooltip } from "./Tooltip.tsx";

export interface SegmentOption<T extends string> {
	value: T;
	label: ReactNode;
	// badge is a count shown beside the label (hidden when 0).
	badge?: number | string;
	badgeTitle?: string;
	showZeroBadge?: boolean;
}

// SegmentedSwitch is a tab list of mutually exclusive views. Arrow keys
// move between segments, as for any ARIA tab list.
export function SegmentedSwitch<T extends string>({
	label,
	value,
	options,
	onChange,
	className = "segmented account-switch config-switch",
}: {
	label: string;
	value: T;
	options: SegmentOption<T>[];
	onChange: (value: T) => void;
	className?: string;
}) {
	const move = (button: HTMLElement, from: number, step: number) => {
		const to = (from + step + options.length) % options.length;
		onChange(options[to].value);
		(button.parentElement?.children[to] as HTMLElement | undefined)?.focus();
	};
	return (
		<div className={className} role="tablist" aria-label={label}>
			{options.map((o, i) => (
				<button
					key={o.value}
					type="button"
					role="tab"
					aria-selected={value === o.value}
					data-state={o.value}
					tabIndex={value === o.value ? 0 : -1}
					className={value === o.value ? "on" : ""}
					onClick={() => onChange(o.value)}
					onKeyDown={(e) => {
						if (e.key === "ArrowRight" || e.key === "ArrowDown") {
							e.preventDefault();
							move(e.currentTarget, i, 1);
						} else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
							e.preventDefault();
							move(e.currentTarget, i, -1);
						}
					}}
				>
					{o.label}
					{o.badge || (o.showZeroBadge && o.badge === 0) ? (
						o.badgeTitle ? (
							<Tooltip content={o.badgeTitle}>
								<span className="nav-count" aria-label={o.badgeTitle}>
									{o.badge}
								</span>
							</Tooltip>
						) : (
							<em>{o.badge}</em>
						)
					) : null}
				</button>
			))}
		</div>
	);
}
