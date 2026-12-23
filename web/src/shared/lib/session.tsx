import { QueryClientContext } from "@tanstack/react-query";
import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
} from "react";
import {
	ApiError,
	AUTH,
	clearCache,
	get,
	post,
	setCacheClearHandler,
	setUnauthorizedHandler,
} from "@/shared/api/client.ts";
import type { Me, SystemRole } from "@/shared/lib/types.ts";

// The console session lives in an encrypted HttpOnly cookie; the page only
// learns who is signed in from /ui/auth/me.

export type SessionState =
	| { status: "loading" }
	| { status: "signed-out"; pending: Me | null }
	| { status: "active"; me: Me };

interface Session {
	state: SessionState;
	refresh: () => Promise<void>;
	hasRole: (...roles: SystemRole[]) => boolean;
}

export async function logout() {
	await post(AUTH.logout).catch(() => undefined);
	clearCache();
	location.reload();
}

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
	const s = useContext(SessionContext);
	if (!s) throw new Error("SessionProvider missing");
	return s;
}

// useMe is the signed-in user; only call it below the sign-in gate.
export function useMe(): Me {
	const { state } = useSession();
	if (state.status !== "active") throw new Error("not signed in");
	return state.me;
}

export function SessionProvider({ children }: { children: ReactNode }) {
	const qc = useContext(QueryClientContext);
	const [state, setState] = useState<SessionState>({ status: "loading" });
	const identity = useRef<string | null>(null);
	useEffect(() => {
		if (!qc) return;
		setCacheClearHandler(() => qc.clear());
		return () => setCacheClearHandler(null);
	}, [qc]);
	const refresh = useCallback(async () => {
		let me: Me | null = null;
		try {
			me = await get<Me>(AUTH.me);
		} catch (err) {
			if (!(err instanceof ApiError && err.status === 401)) throw err;
		}
		const nextIdentity =
			me?.stage === "active"
				? JSON.stringify([
						me.source,
						me.subject,
						[...(me.systemRoles ?? [])].sort(),
					])
				: null;
		if (identity.current !== null && identity.current !== nextIdentity)
			clearCache();
		identity.current = nextIdentity;
		setState(
			me?.stage === "active"
				? { status: "active", me }
				: { status: "signed-out", pending: me },
		);
	}, []);
	useEffect(() => {
		refresh().catch(() => setState({ status: "signed-out", pending: null }));
	}, [refresh]);
	// A 401 from a data call means the session ended (expired, signed out in
	// another tab, reset by an admin): re-check once and show sign-in,
	// instead of every request raising its own error.
	useEffect(() => {
		let checking = false;
		setUnauthorizedHandler(() => {
			if (checking) return;
			checking = true;
			refresh()
				.catch(() => setState({ status: "signed-out", pending: null }))
				.finally(() => {
					checking = false;
				});
		});
		return () => setUnauthorizedHandler(null);
	}, [refresh]);
	const value = useMemo<Session>(
		() => ({
			state,
			refresh,
			hasRole: (...roles) =>
				state.status === "active" &&
				roles.some((r) => state.me.systemRoles?.includes(r)),
		}),
		[state, refresh],
	);
	return (
		<SessionContext.Provider value={value}>{children}</SessionContext.Provider>
	);
}
