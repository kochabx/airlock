import { queryClient, queryKeys } from "./query.ts";

// Shared API endpoints used across prefetch, cache invalidation and pages.
const approvalsPath = "/approvals";
export const approvalsLimit = 200;
const exportsPath = "/exports";

export const API = {
	approvals: approvalsPath,
	recentApprovals: `${approvalsPath}?limit=${approvalsLimit}`,
	pendingApprovals: `${approvalsPath}?state=planned&limit=${approvalsLimit}`,
	exports: exportsPath,
	pendingExports: `${exportsPath}?state=pending`,
	registry: "/registry",
	access: "/access",
	accessOptions: "/access/options",
	grants: "/grants",
	account: "/account",
	accountOAuth: "/account/oauth",
	upstreams: "/admin/upstreams",
	upstreamCapabilities: "/admin/upstreams/capabilities",
	oauthConsent: "/oauth/consent",
	status: "/admin/status",
	statusStream: "/admin/status/stream",
	snapshot: "/admin/snapshot",
	sync: "/admin/sync",
	auditRecent: "/admin/audit?limit=50",
	users: "/admin/users",
 roles: "/admin/roles",
	userOptions: "/admin/users/options",
	tokens: "/admin/tokens",
	accountTokens: "/account/tokens",
	governanceEgress: "/admin/governance/egress",
	governanceLimits: "/admin/governance/limits",
} as const;

// API client for the console's JSON endpoints. Every call goes to this
// gateway's own authenticated routes with the session cookie; no token is
// ever stored in the browser.

// Server errors carry a stable code; the console shows them in Chinese.
const errorText: Record<string, string> = {
	review_changed: "工具版本或审核状态已变化，请刷新列表后重试",
	unauthorized: "登录已失效，请重新登录",
	invalid_credentials: "用户名或密码错误",
	"invalid_credentials:403": "当前密码错误",
	setup_token_invalid: "初始化令牌不正确，请使用网关日志中的 setupToken",
	totp_invalid: "验证码错误或已被使用，请等待下一个验证码",
	totp_unavailable: "无法绑定验证器：网关未配置 secretKey",
	iam_signature_required: "此 IAM 变更需要服务器端签名确认",
	iam_signature_invalid: "IAM 签名无效、已过期或已被使用",
	iam_signature_unavailable: "网关未配置 IAM 签名密钥",
	rate_limited: "请求太频繁，请稍后再试",
	forbidden: "没有权限执行此操作",
	self_delete: "不能删除自己的账户",
	cross_origin_rejected: "请求来源不被允许",
	audit_unavailable: "审计服务不可用，操作未执行",
	sso_unavailable: "身份提供方暂时不可用",
	internal_error: "网关内部错误，请查看网关日志",
	method_not_allowed: "不支持的请求方法",
	sync_rejected: "配置同步失败，请查看网关日志",
	sync_unavailable: "暂时无法调度配置同步，请稍后重试",
	registry_unavailable: "工具目录暂不可用",
	unavailable: "服务或依赖暂不可用",
};
const errorLabel: Record<string, string> = {
	invalid_request: "请求无效",
 invalid_role: "角色配置无效",
 role_conflict: "角色已存在、来自静态配置或版本已变化，请刷新后重试",
 role_not_found: "角色不存在",
	conflict: "操作冲突",
	not_found: "未找到",
	sso_failed: "SSO 登录失败",
	audit_unsearchable: "审计不可检索",
};

interface Problem {
	error?: string;
	message?: string;
 accounts?: string[];
}

export function describeError(
	status: number,
	data: Problem | null,
	fallback: string,
): string {
	const code = data?.error ?? "";
 if (code === "role_referenced") return `请先解除以下账户的角色绑定：${data?.accounts?.join("、") ?? ""}`;
	const text = errorText[code + ":" + status] ?? errorText[code];
	if (text) return text;
	if (errorLabel[code])
		return errorLabel[code] + (data?.message ? "：" + data.message : "");
	return data?.message || code || fallback;
}

export interface IAMSignChallenge {
	changeId: string;
	command: string;
	summary: string;
	expiresAt: string;
}

export class ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly data?: unknown;
	constructor(message: string, status: number, code: string, data?: unknown) {
		super(message);
		this.status = status;
		this.code = code;
		this.data = data;
	}
}

export function iamSignChallenge(err: unknown): IAMSignChallenge | null {
	if (
		!(err instanceof ApiError) ||
		err.status !== 428 ||
		err.code !== "iam_signature_required" ||
		!err.data ||
		typeof err.data !== "object"
	) {
		return null;
	}
	const d = err.data as Record<string, unknown>;
	if (typeof d.changeId !== "string" || typeof d.command !== "string") {
		return null;
	}
	return {
		changeId: d.changeId,
		command: d.command,
		summary: typeof d.summary === "string" ? d.summary : "",
		expiresAt: typeof d.expiresAt === "string" ? d.expiresAt : "",
	};
}

// onUnauthorized is set by the session provider: a 401 from any data call
// re-checks the session once instead of every caller showing an error.
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(f: (() => void) | null) {
	onUnauthorized = f;
}

// In-memory GET response cache so tab switches render previous data at once
// while refreshing in the background. It is bounded (least recently used
// entries go first) and belongs to one session: clearCache starts a new
// generation, and a request begun in an older one never fills the cache.
export const maxCacheEntries = 64;
const cache = new Map<string, unknown>();
const inflight = new Map<string, Promise<unknown>>();
let generation = 0;

function remember(path: string, data: unknown) {
	cache.delete(path);
	cache.set(path, data);
	while (cache.size > maxCacheEntries) {
		const oldest = cache.keys().next().value;
		if (oldest === undefined) break;
		cache.delete(oldest);
	}
}

export function peek<T>(path: string): T | null {
	if (!cache.has(path)) return null;
	const data = cache.get(path) as T;
	remember(path, data); // a read makes it recent
	return data;
}

// clearCache forgets every response, for example when the session ends, so
// the next user never sees the previous one's data.
export function clearCache() {
	generation++;
	queryClient.clear();
	cache.clear();
	inflight.clear();
}

// invalidate drops cached and in-flight GETs under prefix, so the next read
// after a write fetches fresh data.
export function invalidate(prefix: string) {
	const matches = (key: string) =>
		key.split(/[?#]/, 1)[0] === prefix || key.startsWith(prefix + "/");
	for (const key of cache.keys()) if (matches(key)) cache.delete(key);
	for (const key of inflight.keys()) if (matches(key)) inflight.delete(key);
}

// Invalidate the resource changed by a successful write and any derived views.
function invalidateWrite(path: string) {
	if (path === API.roles + "/preview") return;
	const changed = path.split(/[?#]/, 1)[0];
	const affected = [
		[API.approvals, queryKeys.approvals],
		[API.exports, queryKeys.exports],
		[API.exports, queryKeys.registry],
		[API.upstreams, queryKeys.upstreams],
		[API.upstreams, queryKeys.registry],
		[API.roles, queryKeys.roles],
		[API.roles, queryKeys.registry],
		[API.users, queryKeys.users],
		[API.users, queryKeys.roles],
		[API.tokens, queryKeys.users],
		[API.account, queryKeys.account],
		[API.grants, queryKeys.grants],
		[API.access, queryKeys.grants],
		["/admin/governance", queryKeys.governance],
	] as const;
	for (const [prefix, queryKey] of affected) {
		if (changed === prefix || changed.startsWith(prefix + "/")) {
			void queryClient.invalidateQueries({ queryKey, refetchType: "none" });
		}
	}
	if (!changed.startsWith("/ui/auth/")) {
		void queryClient.invalidateQueries({ queryKey: queryKeys.audit, refetchType: "none" });
	}
 if (path === API.roles || path.startsWith(API.roles + "/")) {
 invalidate(API.userOptions);
 invalidate(API.registry);
 }
 const segs = path.split(/[?#]/)[0].split("/").filter(Boolean);
	if (segs[0] === "admin" && segs[1]) {
		if (segs[1] === "governance" && segs[2]) {
			if (
				(segs[2] === "egress" && segs[3] === "preview") ||
				(segs[2] === "notify" && segs[3] === "test")
			)
				return;
			invalidate(
				`/admin/governance/${segs.slice(2, segs[2] === "llm" || segs[2] === "a2a" ? 4 : 3).join("/")}`,
			);
		} else {
			invalidate(`/admin/${segs[1]}`);
		}
		invalidate(API.snapshot);
		invalidate(API.status);
		return;
	}
	if (segs[0] === "exports") {
		invalidate(API.exports);
		invalidate(API.registry);
		invalidate(API.snapshot);
		return;
	}
	invalidate("/" + (segs[0] ?? ""));
}

export type Method = "GET" | "POST" | "PUT" | "DELETE";

export interface RequestOptions {
	signal?: AbortSignal;
	totp?: string;
	iamSignature?: string;
}

export function isAbort(err: unknown): boolean {
	return err instanceof DOMException && err.name === "AbortError";
}

function abortError(): DOMException {
	return new DOMException("The request was aborted", "AbortError");
}

export async function api<T = unknown>(
	method: Method,
	path: string,
	body?: unknown,
	opts: RequestOptions = {},
): Promise<T> {
	const sessionGeneration = generation;
	const headers: Record<string, string> = {};
	if (opts.totp) headers["X-Airlock-TOTP"] = opts.totp;
	if (opts.iamSignature) headers["X-Airlock-IAM-Signature"] = opts.iamSignature;
	const init: RequestInit = {
		method,
		headers,
		credentials: "same-origin",
		cache: "no-store",
		signal: opts.signal,
	};
	if (body !== undefined) {
		headers["Content-Type"] = "application/json";
		init.body = JSON.stringify(body);
	}
	const res = await fetch(path, init);
	if (res.ok && method !== "GET" && sessionGeneration === generation) invalidateWrite(path);
	if (res.status === 204) return null as T;
	const text = await res.text();
	let data: unknown = null;
	try {
		data = text ? JSON.parse(text) : null;
	} catch {
		data = null;
	}
	if (!res.ok) {
		const problem = (data ?? null) as Problem | null;
		if (
			res.status === 401 &&
			sessionGeneration === generation &&
			!path.startsWith("/ui/auth/")
		) {
			clearCache();
			onUnauthorized?.();
		}
		throw new ApiError(
			describeError(res.status, problem, res.status + " " + res.statusText),
			res.status,
			problem?.error ?? "",
			data,
		);
	}
	return data as T;
}

// get reads path through the cache. Concurrent reads of one path share a
// request; a caller's signal abandons only its own wait (the shared request
// still completes and fills the cache for the others).
export function get<T>(path: string, opts: RequestOptions = {}): Promise<T> {
	let req = inflight.get(path) as Promise<T> | undefined;
	if (!req) {
		const started = generation;
		const shared = api<T>("GET", path).then((data) => {
			if (started === generation && inflight.get(path) === shared) {
				remember(path, data);
			}
			return data;
		});
		req = shared;
		inflight.set(path, shared);
		const forget = () => {
			if (inflight.get(path) === shared) inflight.delete(path);
		};
		shared.then(forget, forget);
	}
	const signal = opts.signal;
	if (!signal) return req;
	if (signal.aborted) return Promise.reject(abortError());
	return new Promise<T>((resolve, reject) => {
		const onAbort = () => reject(abortError());
		signal.addEventListener("abort", onAbort, { once: true });
		req.then(
			(data) => {
				signal.removeEventListener("abort", onAbort);
				if (signal.aborted) reject(abortError());
				else resolve(data);
			},
			(err: unknown) => {
				signal.removeEventListener("abort", onAbort);
				reject(err);
			},
		);
	});
}

export function prefetch(path: string) {
	if (!cache.has(path) && !inflight.has(path)) {
		void get(path).catch(() => undefined);
	}
}
export const post = <T>(path: string, body?: unknown, opts?: RequestOptions) =>
	api<T>("POST", path, body ?? {}, opts);
export const put = <T>(path: string, body?: unknown, opts?: RequestOptions) =>
	api<T>("PUT", path, body ?? {}, opts);
export const del = <T>(path: string, opts?: RequestOptions) =>
	api<T>("DELETE", path, undefined, opts);

export function errorMessage(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}
