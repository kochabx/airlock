import { useEffect, useId, useMemo, useRef, useState } from "react";

export interface SuggestOption {
	value: string;
	hint?: string;
}

export function SuggestInput({
	id,
	value,
	onChange,
	suggestions,
	placeholder,
	maxLength = 128,
	ariaLabel,
}: {
	id?: string;
	value: string;
	onChange: (next: string) => void;
	suggestions: SuggestOption[];
	placeholder?: string;
	maxLength?: number;
	ariaLabel?: string;
}) {
	const [open, setOpen] = useState(false);
	const [active, setActive] = useState(-1);
	const rootRef = useRef<HTMLDivElement>(null);
	const listID = useId();

	const matches = useMemo(() => {
		const needle = value.trim().toLowerCase();
		const filtered = needle
			? suggestions.filter(
					(s) =>
						s.value.toLowerCase().includes(needle) ||
						(s.hint?.toLowerCase().includes(needle) ?? false),
				)
			: suggestions;
		return filtered.slice(0, 12);
	}, [suggestions, value]);

	useEffect(() => {
		if (!open) return;
		const onDocMouseDown = (e: MouseEvent) => {
			if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
				setOpen(false);
				setActive(-1);
			}
		};
		document.addEventListener("mousedown", onDocMouseDown);
		return () => document.removeEventListener("mousedown", onDocMouseDown);
	}, [open]);

	const pick = (val: string) => {
		onChange(val);
		setOpen(false);
		setActive(-1);
	};

	const showMenu =
		open &&
		matches.length > 0 &&
		!(matches.length === 1 && matches[0].value === value);

	return (
		<div className="suggest" ref={rootRef}>
			<input
				id={id}
				role="combobox"
				value={value}
				maxLength={maxLength}
				placeholder={placeholder}
				aria-label={ariaLabel}
				aria-expanded={showMenu}
				aria-controls={showMenu ? listID : undefined}
				aria-autocomplete="list"
				autoComplete="off"
				onFocus={() => setOpen(true)}
				onBlur={() => {
					setOpen(false);
					setActive(-1);
				}}
				onChange={(e) => {
					onChange(e.target.value);
					setOpen(true);
					setActive(-1);
				}}
				onKeyDown={(e) => {
					if (!showMenu) return;
					if (e.key === "ArrowDown") {
						e.preventDefault();
						setActive((i) => (i + 1) % matches.length);
					} else if (e.key === "ArrowUp") {
						e.preventDefault();
						setActive((i) => (i <= 0 ? matches.length - 1 : i - 1));
					} else if (e.key === "Enter" && active >= 0 && matches[active]) {
						e.preventDefault();
						pick(matches[active].value);
					} else if (e.key === "Escape") {
						setOpen(false);
						setActive(-1);
					}
				}}
			/>
			{showMenu && (
				<div className="suggest-menu" id={listID} role="listbox">
					{matches.map((item, i) => (
						<button
							key={item.value}
							type="button"
							role="option"
							aria-selected={i === active}
							className={
								i === active ? "suggest-option active" : "suggest-option"
							}
							onMouseDown={(e) => {
								e.preventDefault();
								pick(item.value);
							}}
						>
							<span className="mono">{item.value}</span>
							{item.hint && <span className="suggest-hint">{item.hint}</span>}
						</button>
					))}
				</div>
			)}
		</div>
	);
}
