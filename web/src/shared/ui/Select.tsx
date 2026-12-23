import {
	type KeyboardEvent,
	useCallback,
	useEffect,
	useId,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { createPortal } from "react-dom";
import { Icon, icons } from "@/shared/ui/Icon.tsx";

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
	const [pos, setPos] = useState<{
		top?: number;
		bottom?: number;
		left: number;
		minWidth: number;
	} | null>(null);
	const wrap = useRef<HTMLDivElement>(null);
	const trigger = useRef<HTMLButtonElement>(null);
	const menu = useRef<HTMLDivElement>(null);
	const listID = useId();

	const updatePos = useCallback(() => {
		const el = trigger.current;
		if (!el) return;
		const rect = el.getBoundingClientRect();
		const minWidth = rect.width;
		const estHeight = Math.min(options.length * 36 + 12, 300);
		const spaceBelow = window.innerHeight - rect.bottom - 8;
		const spaceAbove = rect.top - 8;
		const placeBelow = spaceBelow >= estHeight || spaceBelow >= spaceAbove;
		const left = Math.max(
			8,
			Math.min(rect.left, window.innerWidth - Math.max(minWidth, 160) - 8),
		);
		setPos(
			placeBelow
				? { top: rect.bottom + 6, left, minWidth }
				: { bottom: window.innerHeight - rect.top + 6, left, minWidth },
		);
	}, [options.length]);

	useLayoutEffect(() => {
		if (!open) {
			setPos(null);
			return;
		}
		updatePos();
		const onScroll = (e: Event) => {
			if (menu.current?.contains(e.target as Node)) return;
			updatePos();
		};
		window.addEventListener("resize", updatePos);
		window.addEventListener("scroll", onScroll, true);
		return () => {
			window.removeEventListener("resize", updatePos);
			window.removeEventListener("scroll", onScroll, true);
		};
	}, [open, updatePos]);

	useEffect(() => {
		if (!open) return;
		const close = (e: MouseEvent) => {
			const target = e.target as Node;
			if (!wrap.current?.contains(target) && !menu.current?.contains(target))
				setOpen(false);
		};
		document.addEventListener("mousedown", close);
		return () => document.removeEventListener("mousedown", close);
	}, [open]);
	// Opening moves focus to the selected option (else the first).
	useEffect(() => {
		if (!open || !pos) return;
		const items = menu.current?.querySelectorAll<HTMLElement>("[role=option]");
		const selected = menu.current?.querySelector<HTMLElement>(
			"[aria-selected=true]",
		);
		(selected ?? items?.[0])?.focus();
	}, [open, pos]);

	const close = () => {
		setOpen(false);
		trigger.current?.focus();
	};
	const pick = (v: string) => {
		close();
		if (v !== value) onChange(v);
	};
	const onMenuKey = (e: KeyboardEvent<HTMLDivElement>) => {
		const items = [
			...(menu.current?.querySelectorAll<HTMLElement>("[role=option]") ?? []),
		];
		const at = items.indexOf(document.activeElement as HTMLElement);
		const focus = (i: number) =>
			items[(i + items.length) % items.length]?.focus();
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
			{open &&
				pos &&
				createPortal(
					<div
						ref={menu}
						id={listID}
						className="select-menu"
						style={pos}
						role="listbox"
						aria-label={aria}
						tabIndex={-1}
						onKeyDown={onMenuKey}
					>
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
					</div>,
					// A modal dialog is in the browser top layer. Keep its menu inside it.
					trigger.current?.closest("dialog[open]") ?? document.body,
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
						onChange={(e) =>
							onChange(
								e.target.checked
									? [...selected, o]
									: selected.filter((v) => v !== o),
							)
						}
					/>
					<span>{o}</span>
				</label>
			))}
		</div>
	);
}
