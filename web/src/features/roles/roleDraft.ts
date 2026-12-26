import { list } from "@/shared/lib/format.ts";
import type {
	RolePermission,
	RolePermissionKind,
	ToolView,
} from "@/shared/lib/types.ts";

export interface PermissionDraft
	extends Omit<RolePermission, "match" | "exclude" | "upstreams"> {
	id: number;
	upstreams: string;
	match: string;
	exclude: string;
}

export const kindLabels: Record<RolePermissionKind, string> = {
	tool: "工具",
	resource: "资源",
	prompt: "提示词",
	llm: "LLM 路由",
	a2a: "A2A 代理",
};

export const kindOptions = Object.entries(kindLabels).map(([value, label]) => ({
	value,
	label,
}));

export const reservedRoleNames = [
	"admin",
	"approver",
	"auditor",
	"break-glass",
];

export const readRoleExample = JSON.stringify(
	{
		name: "read",
		description: "所有工具的只读权限",
		enabled: true,
		permissions: [{ kind: "tool", access: ["read"], match: ["*"] }],
	},
	null,
	2,
);

export function matchGlob(pattern: string, value: string): boolean {
	if (pattern === "*") return true;
	const escaped = pattern
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*/g, ".*")
		.replace(/\?/g, ".");
	return new RegExp(`^${escaped}$`).test(value);
}

export function draftsFromPermissions(
	permissions?: RolePermission[],
): PermissionDraft[] {
	return (permissions ?? []).map((p, id) => ({
		...p,
		id,
		upstreams: p.upstreams?.join(", ") ?? "",
		match: p.match.join(", "),
		exclude: p.exclude?.join(", ") ?? "",
	}));
}

export function permissionsFromDrafts(
	rows: PermissionDraft[],
): RolePermission[] {
	return rows.map((p) => ({
		kind: p.kind,
		access: p.access,
		match: list(p.match),
		exclude: list(p.exclude),
		upstreams: list(p.upstreams),
	}));
}

function isExposedTool(
	t: ToolView,
): t is ToolView & { access: "read" | "write" | "destructive" } {
	const active = t.state ? t.state === "active" : Boolean(t.available);
	return active && t.access !== "" && t.access !== "deny";
}

export function computeToolCandidatesByRow(
	rows: PermissionDraft[],
	tools: ToolView[],
): Map<number, { candidates: string[]; unexposedCount: number }> {
	const map = new Map<
		number,
		{ candidates: string[]; unexposedCount: number }
	>();
	for (const row of rows) {
		if (row.kind !== "tool") continue;
		const ups = list(row.upstreams);
		const acc = row.access ?? [];
		const inScope = tools.filter(
			(t) => !ups.length || ups.some((p) => matchGlob(p, t.upstream)),
		);
		const candidates = inScope
			.filter(
				(t) => isExposedTool(t) && (!acc.length || acc.includes(t.access)),
			)
			.map((t) => t.name);
		const unexposedCount = inScope.filter((t) => !isExposedTool(t)).length;
		map.set(row.id, { candidates, unexposedCount });
	}
	return map;
}
