import { ApiError, AUTH, get } from "@/shared/api/client.ts";

export function eventStream(
	url: string,
	configure: (source: EventSource) => void,
	onOpen: () => void,
	onError: () => void,
) {
	if (typeof EventSource === "undefined") return;
	let source: EventSource;
	let timer: number | undefined;
	let delay = 3000;
	const lifetime = new AbortController();

	const connect = () => {
		timer = undefined;
		const current = new EventSource(url, { withCredentials: true });
		source = current;
		configure(current);
		current.onopen = () => {
			delay = 3000;
			onOpen();
		};
		current.onerror = () => {
			onError();
			if (current.readyState !== EventSource.CLOSED || timer !== undefined)
				return;
			timer = window.setTimeout(async () => {
				try {
					await get(AUTH.me, { signal: lifetime.signal });
				} catch (err) {
					if (err instanceof ApiError && [401, 403].includes(err.status))
						return;
				}
				if (!lifetime.signal.aborted) connect();
			}, delay);
			delay = Math.min(delay * 2, 60000);
		};
	};
	connect();
	return () => {
		lifetime.abort();
		window.clearTimeout(timer);
		source.close();
	};
}
