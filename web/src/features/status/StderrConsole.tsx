import { memo, useLayoutEffect, useRef } from "react";
import type { LogItem } from "@/features/status/useStatusStream.ts";
import { clock, fmtTime } from "@/shared/lib/format.ts";
import { Tooltip } from "@/shared/ui/ui.tsx";

const StderrRow = memo(function StderrRow({ item }: { item: LogItem }) {
	if (item.gap) {
		return (
			<span className="log-line log-gap">
				<span className={"log-src src-" + item.hue}>{item.src}</span>
				{"… 期间有 " + item.gap + " 行已滚出缓冲区"}
			</span>
		);
	}
	return (
		<span className={"log-line" + (item.fresh ? " fresh" : "")}>
			<Tooltip content={fmtTime(item.time)}>
				<span className="log-time">{clock(item.time)}</span>
			</Tooltip>
			<span className={"log-src src-" + item.hue}>{item.src}</span>
			{item.line}
		</span>
	);
});

export function StderrConsole({ log }: { log: LogItem[] }) {
	const pre = useRef<HTMLPreElement>(null);
	const stick = useRef(true);
	useLayoutEffect(() => {
		const el = pre.current;
		if (el && stick.current && log.length >= 0) el.scrollTop = 0;
	}, [log]);
	const active = log.some((l) => l.fresh);
	return (
		<div className={"card stderr-card" + (active ? " active" : "")}>
			<div className="card-head">
				<h2>
					<span className="stream-dot" />
					stderr
				</h2>
			</div>
			<pre
				ref={pre}
				className="code log"
				onScroll={(e) => {
					const el = e.currentTarget;
					stick.current = el.scrollTop < 24;
				}}
			>
				{log.map((l) => (
					<StderrRow key={l.key} item={l} />
				))}
			</pre>
		</div>
	);
}
