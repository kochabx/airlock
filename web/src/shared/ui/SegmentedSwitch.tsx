import {
	type ReactNode,
	useCallback,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { Tooltip } from "@/shared/ui/Tooltip.tsx";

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
	onHover,
	className = "segmented account-switch config-switch",
}: {
	label: string;
	value: T;
	options: SegmentOption<T>[];
	onChange: (value: T) => void;
	onHover?: (value: T) => void;
	className?: string;
}) {
	const listRef = useRef<HTMLDivElement>(null);
	const mountedRef = useRef(false);
	const [thumb, setThumb] = useState<{ left: number; width: number } | null>(
		null,
	);
	const [animate, setAnimate] = useState(false);

	const measure = useCallback(() => {
		const list = listRef.current;
		if (!list) return;
		const active = list.querySelector<HTMLButtonElement>(
			'button[aria-selected="true"]',
		);
		if (!active || active.offsetWidth === 0) return;
		setThumb({ left: active.offsetLeft, width: active.offsetWidth });
	}, []);

	useLayoutEffect(() => {
		void value;
		void options;
		measure();
		if (mountedRef.current) {
			setAnimate(true);
		} else {
			mountedRef.current = true;
		}
	}, [value, options, measure]);

	useLayoutEffect(() => {
		const list = listRef.current;
		if (!list || typeof ResizeObserver === "undefined") return;
		const ro = new ResizeObserver(measure);
		ro.observe(list);
		return () => ro.disconnect();
	}, [measure]);

	const move = (from: number, step: number) => {
		const to = (from + step + options.length) % options.length;
		onChange(options[to].value);
		const buttons = listRef.current?.querySelectorAll("button");
		(buttons?.[to] as HTMLElement | undefined)?.focus();
	};
	const rootClass = [
		className,
		thumb ? "has-thumb" : "",
		animate ? "thumb-animate" : "",
	]
		.filter(Boolean)
		.join(" ");

	return (
		<div ref={listRef} className={rootClass} role="tablist" aria-label={label}>
			{thumb && (
				<span
					className="segmented-thumb"
					aria-hidden="true"
					style={{
						width: thumb.width,
						transform: `translateX(${thumb.left}px)`,
					}}
				/>
			)}
			{options.map((o, i) => (
				<button
					key={o.value}
					type="button"
					role="tab"
					aria-selected={value === o.value}
					data-state={o.value}
					tabIndex={value === o.value ? 0 : -1}
					className={value === o.value ? "on" : ""}
					onPointerEnter={() => onHover?.(o.value)}
					onFocus={() => onHover?.(o.value)}
					onClick={() => onChange(o.value)}
					onKeyDown={(e) => {
						if (e.key === "ArrowRight" || e.key === "ArrowDown") {
							e.preventDefault();
							move(i, 1);
						} else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
							e.preventDefault();
							move(i, -1);
						}
					}}
				>
					{o.label}
					{o.badge || (o.showZeroBadge && o.badge === 0) ? (
						o.badgeTitle ? (
							<Tooltip content={o.badgeTitle}>
								<span
									className="nav-count"
									role="status"
									aria-label={o.badgeTitle}
								>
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
