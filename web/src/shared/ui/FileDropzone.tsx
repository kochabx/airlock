import { type ReactNode, useId, useRef, useState } from "react";

export function FileDropzone({
	label,
	accept,
	buttonLabel,
	status,
	disabled,
	className,
	dragClassName,
	onFile,
	children,
}: {
	label: string;
	accept: string;
	buttonLabel: string;
	status: string;
	disabled?: boolean;
	className: string;
	dragClassName: string;
	onFile: (file: File) => void;
	children?: ReactNode;
}) {
	const picker = useRef<HTMLInputElement>(null);
	const statusID = useId();
	const [dragging, setDragging] = useState(false);
	return (
		<section
			aria-label={label}
			className={dragging ? `${className} ${dragClassName}` : className}
			onDragOver={(event) => {
				event.preventDefault();
				if (!disabled) setDragging(true);
			}}
			onDragLeave={() => setDragging(false)}
			onDrop={(event) => {
				event.preventDefault();
				setDragging(false);
				const file = event.dataTransfer.files[0];
				if (!disabled && file) onFile(file);
			}}
		>
			<button
				type="button"
				className="secondary small"
				aria-describedby={statusID}
				disabled={disabled}
				onClick={() => picker.current?.click()}
			>
				{buttonLabel}
			</button>
			<span id={statusID} className="spec-import-status" role="status">
				{status}
			</span>
			{children}
			<input
				ref={picker}
				hidden
				type="file"
				accept={accept}
				onChange={(event) => {
					const file = event.currentTarget.files?.[0];
					event.currentTarget.value = "";
					if (!disabled && file) onFile(file);
				}}
			/>
		</section>
	);
}
