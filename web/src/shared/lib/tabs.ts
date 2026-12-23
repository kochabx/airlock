import { useLocation, useNavigate } from "react-router";
import type { SystemRole } from "@/shared/lib/types.ts";

export type Tab =
	| "approvals"
	| "grants"
	| "registry"
	| "status"
	| "audit"
	| "config"
	| "governance"
	| "exports"
	| "roles"
	| "users"
	| "account";

interface TabSpec {
	title: string;
	// roles that may open the tab; empty means any signed-in user.
	roles: SystemRole[];
}

// Tabs and the roles that may open them; navigation shows only what the
// signed-in user can use, and a hash for any other tab falls back.
export const tabs: Record<Tab, TabSpec> = {
	approvals: { title: "审批中心", roles: ["approver", "break-glass"] },
	grants: { title: "提权审批", roles: ["approver"] },
	registry: { title: "工具目录", roles: [] },
	status: { title: "运行观测", roles: ["admin", "auditor"] },
	audit: { title: "审计检索", roles: ["admin", "auditor"] },
	config: { title: "上游配置", roles: ["admin", "auditor"] },
	governance: { title: "运行治理", roles: ["admin", "auditor"] },
	exports: { title: "工具版本审核", roles: ["approver"] },
	roles: { title: "角色管理", roles: ["admin", "auditor"] },
	users: { title: "账户管理", roles: ["admin"] },
	account: { title: "我的账号", roles: [] },
};

// canOpen reports whether a user holding roles may open tab.
export function canOpen(
	tab: Tab,
	has: (...roles: SystemRole[]) => boolean,
): boolean {
	return tabs[tab].roles.length === 0 || has(...tabs[tab].roles);
}

export function useHashTab(): Tab | "" {
	const name = useLocation().pathname.slice(1);
	return name in tabs ? (name as Tab) : "";
}

export function useTabNavigation() {
	const navigate = useNavigate();
	return (tab: Tab) => void navigate(`/${tab}`);
}
