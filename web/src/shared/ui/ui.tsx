import { type ReactNode, useEffect, useRef } from "react";
import {
	avatarSlot,
	initials,
	label,
	systemRoleMeta,
	type Tone,
	tone,
} from "@/shared/lib/format.ts";
import { Tooltip } from "@/shared/ui/Tooltip.tsx";

// Shared presentational components. The larger controls live in their own
// files and are re-exported here, so callers import from one place.
export { Icon, icons } from "@/shared/ui/Icon.tsx";
export { OTPInput, useShake } from "@/shared/ui/OTPInput.tsx";
export { Choices, type Option, Select } from "@/shared/ui/Select.tsx";
export { Tooltip } from "@/shared/ui/Tooltip.tsx";

// Badge shows a status value: localized where a label exists, with the raw
// value kept in a dark tooltip.
export function Badge({
	value,
	tone: forced,
	children,
}: {
	value?: string;
	tone?: Tone;
	children?: ReactNode;
}) {
	const text = value ?? "";
	const name = text ? label(text) : "";
	const badge = (
		<span className={"badge badge-" + (forced ?? tone(text))}>
			{children ?? (name || text)}
		</span>
	);
	return name ? <Tooltip content={text}>{badge}</Tooltip> : badge;
}

export function Avatar({ name, empty }: { name: string; empty?: boolean }) {
	if (empty) return <span className="avatar empty">?</span>;
	return (
		<Tooltip content={name}>
			<span className={"avatar av-" + avatarSlot(name)}>{initials(name)}</span>
		</Tooltip>
	);
}

export function Tags({ values }: { values?: string[] }) {
	if (!values?.length) return <span className="dim">—</span>;
	return (
		<span>
			{values.map((v) => (
				<span key={v} className="tag">
					{v}
				</span>
			))}
		</span>
	);
}

export function RoleTags({ roles }: { roles?: string[] }) {
	if (!roles?.length) return <span className="dim">—</span>;
	return (
		<span className="role-tags">
			{roles.map((r) => {
				const meta = systemRoleMeta[r];
				if (meta) {
					return (
						<Tooltip
							key={r}
							content={
								<>
									<div className="tip-title">{meta.label}</div>
									<div className="tip-desc">{meta.desc}</div>
								</>
							}
						>
							<span className={"role-pill badge-" + meta.tone + " mono"}>
								{r}
							</span>
						</Tooltip>
					);
				}
				return (
					<Tooltip
						key={r}
						content={
							<>
								<div className="tip-title">工具角色</div>
								<div className="tip-desc">策略控制可调用的 MCP 工具</div>
							</>
						}
					>
						<span className="tag mono">{r}</span>
					</Tooltip>
				);
			})}
		</span>
	);
}

// Scope shows a resource scope limit; an empty list (or "*")
// places no limit.
export function Scope({ values }: { values?: string[] }) {
	if (!values?.length || values.includes("*")) {
		return (
			<Tooltip content="未限制，可用全部">
				<span className="dim">不限</span>
			</Tooltip>
		);
	}
	return <span>{values.join(", ")}</span>;
}

export function EmptyRow({ cols, text }: { cols: number; text: string }) {
	return (
		<tr>
			<td className="empty" colSpan={cols}>
				{text}
			</td>
		</tr>
	);
}

const skelWidths = ["72%", "54%", "84%", "62%", "48%"];

export function SkeletonRows({
	cols,
	rows = 4,
}: {
	cols: number;
	rows?: number;
}) {
	const rowKeys = Array.from({ length: rows }, (_, r) => `skel-r-${r}`);
	const colKeys = Array.from({ length: cols }, (_, c) => `skel-c-${c}`);
	return (
		<>
			{rowKeys.map((rowKey, r) => (
				<tr key={rowKey} className="skel-row">
					{colKeys.map((colKey, c) => (
						<td key={colKey}>
							<span
								className="skel"
								style={{ width: skelWidths[(r + c) % skelWidths.length] }}
							/>
						</td>
					))}
				</tr>
			))}
		</>
	);
}

// Secret shows a value that is displayed only once (a new token or a
// temporary password) with a copy button.
export function Secret({
	title,
	note,
	value,
	onCopy,
}: {
	title?: string;
	note: string;
	value: string;
	onCopy: (v: string) => void;
}) {
	return (
		<div className="secret">
			{title && (
				<div className="secret-head">
					<b>{title}</b>
				</div>
			)}
			<p className="secret-note">{note}</p>
			<div className="secret-row">
				<code>{value}</code>
				<button
					type="button"
					className="secondary"
					onClick={() => onCopy(value)}
				>
					复制
				</button>
			</div>
		</div>
	);
}

export function PageHead({
	title,
	description,
	children,
}: {
	title: string;
	description?: string;
	children?: ReactNode;
}) {
	return (
		<div className="page-head">
			<div>
				<h1>{title}</h1>
				{description && <p>{description}</p>}
			</div>
			{children && <div className="toolbar">{children}</div>}
		</div>
	);
}

export function RefreshButton({
	onClick,
	busy,
	label: text = "刷新",
}: {
	onClick: () => void;
	busy?: boolean;
	label?: string;
}) {
	return (
		<button
			type="button"
			className={"secondary" + (busy ? " busy" : "")}
			onClick={onClick}
			disabled={busy}
			aria-busy={busy}
		>
			{text}
		</button>
	);
}

export function Modal({
	open,
	title,
	onClose,
	raw = false,
	wide = false,
	children,
}: {
	open: boolean;
	title: string;
	onClose: () => void;
	raw?: boolean;
	wide?: boolean;
	children: ReactNode;
}) {
	const ref = useRef<HTMLDialogElement>(null);
	useEffect(() => {
		const dialog = ref.current;
		if (!dialog) return;
		const opener = open ? document.activeElement : null;
		if (open && !dialog.open) dialog.showModal();
		return () => {
			if (dialog.open) dialog.close();
			if (opener instanceof HTMLElement && opener.isConnected)
				opener.focus({ preventScroll: true });
		};
	}, [open]);
	if (!open) return null;
	return (
		<dialog
			ref={ref}
			className={
				wide ? "modal card modal-wide native-modal" : "modal card native-modal"
			}
			aria-modal="true"
			aria-label={title}
			onCancel={(e) => {
				e.preventDefault();
				onClose();
			}}
			onPointerDown={(e) => {
				if (e.target === e.currentTarget && e.button === 0) onClose();
			}}
		>
			<div className="modal-head">
				<h2>{title}</h2>
				<button
					type="button"
					className="ghost icon-only"
					onClick={onClose}
					aria-label="关闭"
				>
					×
				</button>
			</div>
			{raw ? children : <div className="modal-body">{children}</div>}
		</dialog>
	);
}
