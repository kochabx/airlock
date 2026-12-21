import { type ReactNode, useEffect, useEffectEvent, useRef } from "react";

export function Drawer({
	children,
	label,
	labelledBy,
	onClose,
	wide,
}: {
	children: ReactNode;
	label?: string;
	labelledBy?: string;
	onClose: () => void;
	wide?: boolean;
}) {
	const ref = useRef<HTMLElement>(null);
	const close = useEffectEvent(onClose);
	useEffect(() => {
		const opener = document.activeElement;
		document.body.classList.add("drawer-open");
		ref.current?.focus({ preventScroll: true });
		const onKey = (event: KeyboardEvent) => {
			if (event.key === "Escape" && !document.querySelector("dialog[open]"))
				close();
		};
		document.addEventListener("keydown", onKey);
		return () => {
			document.body.classList.remove("drawer-open");
			document.removeEventListener("keydown", onKey);
			if (opener instanceof HTMLElement && opener.isConnected)
				opener.focus({ preventScroll: true });
		};
	}, []);
	return (
		<>
			<button
				type="button"
				className="scrim"
				aria-label="关闭抽屉"
				tabIndex={-1}
				onClick={onClose}
			/>
			<aside
				ref={ref}
				tabIndex={-1}
				className={wide ? "drawer drawer-wide" : "drawer"}
				role="dialog"
				aria-modal="true"
				aria-label={label}
				aria-labelledby={labelledBy}
			>
				{children}
			</aside>
		</>
	);
}
