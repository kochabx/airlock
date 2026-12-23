import { useEffect, useRef, useState } from "react";

export function ExamplePopover({
	title,
	fields,
	code,
	tip,
	onCopy,
	onApply,
}: {
	title: string;
	fields: { name: string; desc: string }[];
	code: string;
	tip?: string;
	onCopy: () => void;
	onApply?: () => void;
}) {
	const [open, setOpen] = useState(false);
	const rootRef = useRef<HTMLDivElement>(null);

	useEffect(() => {
		if (!open) return;
		const onDocClick = (e: MouseEvent) => {
			if (rootRef.current && !rootRef.current.contains(e.target as Node))
				setOpen(false);
		};
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setOpen(false);
		};
		document.addEventListener("mousedown", onDocClick);
		window.addEventListener("keydown", onKey);
		return () => {
			document.removeEventListener("mousedown", onDocClick);
			window.removeEventListener("keydown", onKey);
		};
	}, [open]);

	return (
		<div className="example-popover" ref={rootRef}>
			<button
				type="button"
				className="ghost example-trigger"
				title={title}
				aria-label={title}
				aria-expanded={open}
				onClick={() => setOpen((v) => !v)}
			>
				<svg
					viewBox="0 0 24 24"
					width="16"
					height="16"
					fill="none"
					stroke="currentColor"
					strokeWidth="1.8"
					aria-hidden="true"
				>
					<path
						d="M9 9a3 3 0 1 1 4 2.83c-.64.28-1 .77-1 1.42V15"
						strokeLinecap="round"
						strokeLinejoin="round"
					/>
					<circle cx="12" cy="18.5" r="0.8" fill="currentColor" stroke="none" />
					<circle cx="12" cy="12" r="9.5" />
				</svg>
			</button>
			{open && (
				<div className="example-panel" role="dialog" aria-label={title}>
					<div className="example-panel-head">
						<span>{title}</span>
						<div className="example-panel-actions">
							{onApply && (
								<button
									type="button"
									className="secondary small"
									onClick={() => {
										onApply();
										setOpen(false);
									}}
								>
									填入示例
								</button>
							)}
						</div>
					</div>
					{fields.length > 0 && (
						<div className="example-fields">
							{fields.map((f) => (
								<div className="example-field" key={f.name}>
									<code>{f.name}</code>
									<span>{f.desc}</span>
								</div>
							))}
						</div>
					)}
					<div className="code-wrap">
						<button type="button" className="code-copy-btn" onClick={onCopy}>
							复制
						</button>
						<pre className="code">{code}</pre>
					</div>
					{tip && <p className="example-tip">{tip}</p>}
				</div>
			)}
		</div>
	);
}
