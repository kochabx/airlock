// Display helpers: labels, tones, times and YAML snippets.

export type Tone =
	| "success"
	| "warning"
	| "danger"
	| "info"
	| "violet"
	| "neutral";

const managementOutcomes: Readonly<
	Record<string, { label: string; tone: Tone }>
> = {
	"role.create": { label: "已创建", tone: "success" },
	"role.update": { label: "已更新", tone: "info" },
	"role.upsert": { label: "已保存角色", tone: "info" },
	"role.delete": { label: "已删除", tone: "danger" },
	"upstream.create": { label: "已安装", tone: "success" },
	"upstream.update": { label: "已更新", tone: "info" },
	"upstream.upsert": { label: "已保存上游", tone: "info" },
	"upstream.upgrade": { label: "已升级", tone: "info" },
	"upstream.rollback": { label: "已回滚", tone: "warning" },
	"upstream.delete": { label: "已删除", tone: "danger" },
	"plan.create": { label: "创建计划", tone: "info" },
	"plan.approve": { label: "批准计划", tone: "success" },
	"plan.reject": { label: "拒绝计划", tone: "danger" },
	"plan.break_glass": { label: "紧急破窗", tone: "danger" },
	"plan.resolve": { label: "核销计划", tone: "info" },
	"grant.request": { label: "申请窗口", tone: "info" },
	"grant.approve": { label: "批准窗口", tone: "success" },
	"grant.revoke": { label: "吊销窗口", tone: "danger" },
};

const tones: Record<string, Tone> = {
	planned: "warning",
	approved: "info",
	executing: "violet",
	unknown: "warning",
	succeeded: "success",
	applied: "success",
	failed: "danger",
	rejected: "danger",
	expired: "neutral",
	pending: "warning",
	active: "success",
	revoked: "neutral",
	superseded: "neutral",
	withdrawn: "neutral",
	read: "success",
	write: "warning",
	closed: "success",
	open: "danger",
	half_open: "warning",
	allow: "success",
	allowed: "success",
	deny: "danger",
	denied: "danger",
	ok: "success",
	success: "success",
	error: "danger",
	blocked: "danger",
	approval_required: "warning",
	planned_for_approval: "warning",
	require_approval: "warning",
	rate_limited: "warning",
	loop_blocked: "danger",
	submitted: "success",
	already_submitted: "neutral",
	launch_failed_or_unknown: "warning",
	downstream_error: "danger",
	schema_paused: "warning",
	circuit_open: "warning",
	injection_withheld: "danger",
	dlp_withheld: "danger",
	hook_rejected: "danger",
	audit_failed: "danger",
	review_intent: "info",
	totp_rejected: "danger",
	first_factor_ok: "info",
	signed_in: "success",
	totp_enrolled: "success",
	password_rejected: "danger",
	setup_token_rejected: "danger",
	sso_rejected: "danger",
	account_disabled: "danger",
};

const labels: Record<string, string> = {
	planned: "待审批",
	approved: "已批准",
	executing: "执行中",
	unknown: "状态未知",
	succeeded: "已成功",
	applied: "已应用",
	failed: "已失败",
	rejected: "已拒绝",
	expired: "已过期",
	pending: "待批准",
	superseded: "已被替代",
	active: "生效中",
	revoked: "已吊销",
	withdrawn: "已撤回",
	closed: "正常",
	open: "已熔断",
	half_open: "半开探测",
	read: "只读",
	write: "写入",
	allow: "允许",
	deny: "拒绝",
	require_approval: "需审批",
	ok: "成功",
	success: "成功",
	error: "网关错误",
	rate_limited: "限流",
	loop_blocked: "循环拦截",
	submitted: "已下发",
	already_submitted: "重复提交",
	launch_failed_or_unknown: "结果未知",
	downstream_error: "下游错误",
	schema_paused: "Schema 变更暂停",
	circuit_open: "熔断中",
	injection_withheld: "注入拦截",
	dlp_withheld: "敏感数据拦截",
	hook_rejected: "Hook 拦截",
	audit_failed: "审计失败",
	review_intent: "审核操作",
	dispatch_intent: "执行意图",
	account_intent: "账户操作",
	grant_intent: "申请窗口",
	password_change_intent: "修改密码",
	recovery_intent: "账户恢复",
	setup_intent: "初始化",
	totp_rejected: "TOTP 未通过",
	first_factor_ok: "密码通过",
	signed_in: "已登录",
	totp_enrolled: "已绑定 TOTP",
	password_rejected: "密码错误",
	setup_token_rejected: "初始化令牌错误",
	sso_rejected: "SSO 拒绝",
	account_disabled: "账户已禁用",
};

export interface RoleMeta {
	label: string;
	desc: string;
	tone: Tone;
}

export const systemRoleMeta: Record<string, RoleMeta> = {
	admin: {
		label: "系统管理员",
		desc: "配置、用户、运行观测与审计",
		tone: "violet",
	},
	approver: {
		label: "审批人",
		desc: "审批变更计划、工具版本与 JIT 窗口",
		tone: "info",
	},
	auditor: {
		label: "审计员",
		desc: "只读查看运行观测、审计检索与配置",
		tone: "neutral",
	},
	"break-glass": {
		label: "紧急破窗",
		desc: "可单人绕过会签放行变更，需填理由并记入高危审计",
		tone: "danger",
	},
};

export const coreSystemRoles = ["admin", "approver", "auditor"] as const;

export const isIntent = (text: string | undefined) =>
	/_intent$/.test(text || "");

export function label(text: string): string {
	if (managementOutcomes[text]) return managementOutcomes[text].label;
	if (labels[text]) return labels[text];
	if (/^grant_\w+_intent$/.test(text)) return "窗口审批";
	if (isIntent(text)) return "操作意图";
	return "";
}

export function tone(text: string): Tone {
	const key = text.toLowerCase();
	return (
		managementOutcomes[key]?.tone ??
		tones[key] ??
		(isIntent(text) ? "info" : "neutral")
	);
}

export function fmtTime(value: string | undefined | null): string {
	if (!value) return "";
	const d = new Date(value);
	return Number.isNaN(d.getTime()) || d.getFullYear() <= 1
		? String(value)
		: d.toLocaleString();
}

export function clock(value: string): string {
	const d = new Date(value);
	return Number.isNaN(d.getTime())
		? ""
		: d.toLocaleTimeString([], { hour12: false });
}

// byNewest returns a shallow copy sorted newest-first; missing or invalid
// timestamps sink to the end while equal timestamps keep their original order.
export function byNewest<T>(
	items: readonly T[],
	time: (item: T) => string | undefined | null,
): T[] {
	const stamp = (item: T) => {
		const raw = time(item);
		if (!raw) return -Infinity;
		const ms = Date.parse(raw);
		return Number.isNaN(ms) ? -Infinity : ms;
	};
	return [...items].sort((a, b) => stamp(b) - stamp(a));
}

export function fmtDuration(ms: number): string {
	const s = Math.max(0, Math.round(ms / 1000));
	if (s < 60) return s + " 秒";
	const m = Math.floor(s / 60);
	if (m < 60) return m + " 分 " + String(s % 60).padStart(2, "0") + " 秒";
	return Math.floor(m / 60) + " 小时 " + (m % 60) + " 分";
}

export function fmtClock(ms: number): string {
	const s = Math.max(0, Math.floor(ms / 1000));
	const m = Math.floor(s / 60);
	return m >= 60
		? Math.floor(m / 60) + "h" + String(m % 60).padStart(2, "0")
		: m + ":" + String(s % 60).padStart(2, "0");
}

// fmtSeconds names a window length: 900 → 15 分钟, 7200 → 2 小时.
export function fmtSeconds(seconds: number): string {
	if (seconds % 3600 === 0) return seconds / 3600 + " 小时";
	if (seconds % 60 === 0) return seconds / 60 + " 分钟";
	return seconds + " 秒";
}

// ttlChoices lists the window lengths up to max (the server's jitMaxSeconds),
// including max itself when it is not one of the presets (e.g. 600 s).
export function ttlChoices(max: number): number[] {
	const presets = [900, 3600, 7200, 14400, 28800, 86400];
	const limit = max > 0 ? max : 14400;
	const out = presets.filter((v) => v <= limit);
	if (!out.includes(limit)) out.push(limit);
	return out.sort((a, b) => a - b);
}

// shortID keeps both ends of a UUID: v7 IDs share their timestamp prefix.
export function shortID(id: string | undefined): string {
	const s = String(id || "");
	return s.length > 16 ? s.slice(0, 8) + "…" + s.slice(-4) : s;
}

export function initials(name: string): string {
	const parts = String(name || "?")
		.split(/[\s._@-]+/)
		.filter(Boolean);
	return (
		(parts[0] || "?")[0] +
		(parts[1] ? parts[1][0] : (parts[0] || "").slice(1, 2))
	).toUpperCase();
}

export function avatarSlot(name: string): number {
	let h = 0;
	for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
	return h % 6;
}

export function list(value: string): string[] {
	return value
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
}

export function yamlScalar(value: string): string {
	const s = String(value);
	if (
		s === "" ||
		/^\s|\s$|[:#{}[\],&*!|>'"%@`]|^(true|false|null|yes|no|on|off|~)$/i.test(
			s,
		) ||
		!Number.isNaN(Number(s))
	) {
		return JSON.stringify(s);
	}
	return s;
}

export const yamlList = (values: string[]) =>
	"[" + values.map(yamlScalar).join(", ") + "]";

export function lockValue(raw: string): string {
	if (/^-?\d+(\.\d+)?$/.test(raw)) return raw;
	if (raw === "true" || raw === "false") return raw;
	return yamlScalar(raw);
}

// copyText puts text on the clipboard. Outside a secure context (plain
// HTTP) navigator.clipboard is missing; a selected off-screen textarea and
// execCommand("copy") still work there.
export async function copyText(text: string): Promise<void> {
	if (window.isSecureContext && navigator.clipboard) {
		await navigator.clipboard.writeText(text);
		return;
	}
	const area = document.createElement("textarea");
	area.value = text;
	area.setAttribute("readonly", "");
	area.className = "copy-buffer";
	document.body.append(area);
	area.select();
	const ok = document.execCommand("copy");
	area.remove();
	if (!ok) throw new Error("浏览器不允许复制，请手动选择文本");
}

export function formatScopes(
	scopes?: Record<string, string[]>,
	upstreams?: string[],
): string[] {
	return [
		...Object.entries(scopes ?? {}).flatMap(([kind, values]) =>
			values.map((value) => `${kind}:${value}`),
		),
		...(upstreams ?? []),
	];
}
