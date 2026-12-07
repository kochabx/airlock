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
  totp_unavailable: "无法绑定验证器：网关未配置 approval.encryptionKey",
  rate_limited: "请求太频繁，请稍后再试",
  forbidden: "没有权限执行此操作",
  self_delete: "不能删除自己的账户",
  cross_origin_rejected: "请求来源不被允许",
  audit_unavailable: "审计服务不可用，操作未执行",
  sso_unavailable: "身份提供方暂时不可用",
  internal_error: "网关内部错误，请查看网关日志",
  method_not_allowed: "不支持的请求方法",
  reload_rejected: "配置重载被拒绝，请查看网关日志",
  registry_unavailable: "工具目录暂不可用",
};
const errorLabel: Record<string, string> = {
  invalid_request: "请求无效",
  conflict: "操作冲突",
  not_found: "未找到",
  sso_failed: "SSO 登录失败",
  audit_unsearchable: "审计不可检索",
};

interface Problem {
  error?: string;
  message?: string;
}

export function describeError(status: number, data: Problem | null, fallback: string): string {
  const code = data?.error ?? "";
  const text = errorText[code + ":" + status] ?? errorText[code];
  if (text) return text;
  if (errorLabel[code]) return errorLabel[code] + (data?.message ? "：" + data.message : "");
  return data?.message || code || fallback;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// onUnauthorized is set by the session provider: a 401 from any data call
// re-checks the session once instead of every caller showing an error.
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(f: (() => void) | null) {
  onUnauthorized = f;
}

// In-memory GET response cache so tab switches render previous data at once
// while refreshing in the background.
const cache = new Map<string, unknown>();
const inflight = new Map<string, Promise<unknown>>();

export function peek<T>(path: string): T | null {
  return (cache.get(path) as T | undefined) ?? null;
}

export function clearCache() {
  cache.clear();
  inflight.clear();
}

export type Method = "GET" | "POST" | "PUT" | "DELETE";

export async function api<T = unknown>(method: Method, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method, headers: {}, credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    init.headers = { "Content-Type": "application/json" };
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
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
    if (res.status === 401 && !path.startsWith("/ui/auth/")) {
      cache.clear();
      onUnauthorized?.();
    }
    throw new ApiError(describeError(res.status, problem, res.status + " " + res.statusText), res.status, problem?.error ?? "");
  }
  return data as T;
}

export function get<T>(path: string): Promise<T> {
  const existing = inflight.get(path) as Promise<T> | undefined;
  if (existing) return existing;
  const req = api<T>("GET", path)
    .then((data) => {
      cache.set(path, data);
      return data;
    })
    .finally(() => {
      inflight.delete(path);
    });
  inflight.set(path, req);
  return req;
}

export function prefetch(path: string) {
  if (!cache.has(path) && !inflight.has(path)) {
    void get(path).catch(() => undefined);
  }
}
export const post = <T,>(path: string, body?: unknown) => api<T>("POST", path, body ?? {});

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
