import { $, notify } from "./core.js";
import { refreshSSO, sso } from "./auth.js";

// api.js: fetch wrapper for the console's JSON endpoints and the Chinese
// labels for the server's stable error codes.

// Server errors carry a stable code; the console shows them in Chinese.
// Codes whose message varies keep the server detail after the label.
export const errorText = {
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
  method_not_allowed: "不支持的请求方法"
};
export const errorLabel = { invalid_request: "请求无效", conflict: "操作冲突", not_found: "未找到", sso_failed: "SSO 登录失败", audit_unsearchable: "审计不可检索" };

export function describeError(status, data, fallback) {
  const code = data?.error;
  const text = errorText[code + ":" + status] || errorText[code];
  if (text) return text;
  if (errorLabel[code]) return errorLabel[code] + (data.message ? "：" + data.message : "");
  return data?.message || code || fallback;
}

export async function api(role, method, path, body) {
  const init = { method, headers: {}, credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  if (res.status === 204) return null;
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
  if (res.status === 401 && role && sso) {
    await refreshSSO();
  }
  if (!res.ok) {
    const message = describeError(res.status, data, res.status + " " + res.statusText);
    throw Object.assign(new Error(message), { status: res.status, code: data?.error });
  }
  return data;
}

export function guard(fn) {
  return async (...args) => {
    try {
      if ($("notice").classList.contains("error")) notify(""); // a retry clears the last error
      await fn(...args);
    } catch (err) {
      notify(err.message, true);
    }
  };
}
