import { useRef, useState } from "react";

export function TagInput({
	values,
	onChange,
	placeholder = "输入后按回车添加…",
	mono = false,
	disabled = false,
	ariaLabel,
}: {
	values: string[];
	onChange: (next: string[]) => void;
	placeholder?: string;
	mono?: boolean;
	disabled?: boolean;
	ariaLabel?: string;
}) {
	const [draft, setDraft] = useState("");
	const inputRef = useRef<HTMLInputElement>(null);

	const addItems = (raw: string) => {
		const parts = raw
			.split(/[\n,]+/)
			.map((s) => s.trim())
			.filter(Boolean);
		if (!parts.length) return;
		const seen = new Set(values);
		const next = [...values];
		for (const p of parts) {
			if (!seen.has(p)) {
				seen.add(p);
				next.push(p);
			}
		}
		onChange(next);
	};

	const commitDraft = () => {
		if (!draft.trim()) {
			setDraft("");
			return;
		}
		addItems(draft);
		setDraft("");
	};

	const removeAt = (idx: number) => {
		const next = [...values];
		next.splice(idx, 1);
		onChange(next);
	};

	return (
		<div className={disabled ? "tag-input disabled" : "tag-input"}>
			{values.map((v, i) => (
				<span key={v} className={mono ? "tag-chip mono" : "tag-chip"}>
					<span>{v}</span>
					{!disabled && (
						<button
							type="button"
							className="tag-chip-del"
							aria-label={`移除 ${v}`}
							onClick={(e) => {
								e.stopPropagation();
								removeAt(i);
							}}
						>
							×
						</button>
					)}
				</span>
			))}
			<input
				ref={inputRef}
				type="text"
				className={mono ? "tag-input-field mono" : "tag-input-field"}
				aria-label={ariaLabel}
				disabled={disabled}
				placeholder={values.length === 0 ? placeholder : ""}
				value={draft}
				onChange={(e) => {
					const val = e.target.value;
					if (val.includes(",")) {
						addItems(val);
						setDraft("");
					} else {
						setDraft(val);
					}
				}}
				onPaste={(e) => {
					const pasted = e.clipboardData.getData("text");
					if (pasted && /[\n,]/.test(pasted)) {
						e.preventDefault();
						addItems(pasted);
					}
				}}
				onKeyDown={(e) => {
					if (e.key === "Enter") {
						e.preventDefault();
						commitDraft();
					} else if (e.key === "Backspace" && !draft && values.length > 0) {
						e.preventDefault();
						removeAt(values.length - 1);
					}
				}}
				onBlur={commitDraft}
			/>
		</div>
	);
}
