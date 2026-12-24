import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { API } from "@/shared/api/client.ts";
import { eventStream } from "@/shared/lib/eventStream.ts";
import type { GatewayStatus, UpstreamStatus } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";

const maxStderrLines = 500;

export interface LogItem {
	key: string;
	time: string;
	src: string;
	hue: number;
	line?: string;
	gap?: number;
	fresh: boolean;
}

const ms = (t: string) => {
	const v = Date.parse(t);
	return Number.isNaN(v) ? 0 : v;
};

export function useStatusStream(
	status: GatewayStatus | undefined,
	options?: {
		enabled?: boolean;
		onStreamOpen?: () => void;
		onStreamError?: () => void;
	},
) {
	const enabled = options?.enabled ?? true;
	const queryClient = useQueryClient();
	const [log, setLog] = useState<LogItem[]>([]);
	const seen = useRef(new Map<string, number>());
	const onStreamOpenRef = useRef(options?.onStreamOpen);
	onStreamOpenRef.current = options?.onStreamOpen;
	const onStreamErrorRef = useRef(options?.onStreamError);
	onStreamErrorRef.current = options?.onStreamError;

	const merge = useCallback((upstreams: UpstreamStatus[], first: boolean) => {
		const hue = new Map(upstreams.map((u, i) => [u.name, i % 6]));
		const names = new Set(upstreams.map((u) => u.name));
		for (const name of [...seen.current.keys()])
			if (!names.has(name)) seen.current.delete(name);
		const added: LogItem[] = [];
		for (const u of upstreams) {
			const lines = u.stderr?.lines ?? [];
			const last = seen.current.get(u.name) ?? 0;
			const newer = lines.filter(
				(l) => typeof l.seq !== "number" || l.seq > last,
			);
			if (!newer.length) continue;
			const firstSeq = newer[0].seq ?? 0;
			for (let i = newer.length - 1; i >= 0; i--) {
				const l = newer[i];
				added.push({
					key: u.name + "-" + (l.seq ?? (l.time ?? "") + (l.line ?? "")),
					time: l.time ?? "",
					src: u.name,
					hue: hue.get(u.name) ?? 0,
					line: l.line,
					fresh: !first,
				});
			}
			if (last && firstSeq > last + 1 && (u.stderr?.dropped ?? 0) > 0) {
				added.push({
					key: u.name + "-gap-" + firstSeq,
					time: newer[0].time ?? "",
					src: u.name,
					hue: hue.get(u.name) ?? 0,
					gap: firstSeq - last - 1,
					fresh: !first,
				});
			}
			const lastSeq = newer[newer.length - 1].seq;
			if (typeof lastSeq === "number") seen.current.set(u.name, lastSeq);
		}
		added.sort((a, b) => ms(b.time) - ms(a.time));
		setLog((prev) =>
			[
				...added,
				...prev.map((l) => (l.fresh ? { ...l, fresh: false } : l)),
			].slice(0, maxStderrLines),
		);
	}, []);

	useEffect(() => {
		if (!status) return;
		merge(status.upstreams ?? [], seen.current.size === 0);
	}, [status, merge]);

	useEffect(() => {
		if (!enabled) return;
		return eventStream(
			`${API.events}?topics=status`,
			(source) => {
				source.addEventListener("status", (event) => {
					try {
						const data = JSON.parse(
							(event as MessageEvent<string>).data,
						) as GatewayStatus;
						queryClient.setQueryData(queryKeys.status, data);
					} catch {
						// Ignore malformed frames.
					}
				});
			},
			() => onStreamOpenRef.current?.(),
			() => onStreamErrorRef.current?.(),
		);
	}, [queryClient, enabled]);

	return log;
}
