import type { ToolState, ToolView } from "@/shared/lib/types.ts";

// Registry filtering: free text over the visible fields, plus exact
// protocol, risk, and lifecycle state choices ("" matches anything).

export interface ToolsFilter {
	text: string;
	upstream: string;
	protocol: string;
	risk: string;
	status: string;
	role?: string;
}

export const emptyFilter: ToolsFilter = {
	text: "",
	upstream: "",
	protocol: "",
	risk: "",
	status: "",
};

const has = (fields: (string | undefined)[], text: string) => {
	const needle = text.trim().toLowerCase();
	return !needle || fields.some((f) => f?.toLowerCase().includes(needle));
};

// toolRisk derives a risk level from what a tool can do.
export function toolRisk(
	t: ToolView,
): "low" | "medium" | "high" | "critical" | "" {
	if (!t.access) return "";
	if (t.access === "write" || t.access === "destructive") {
		return t.approval ? "high" : "critical";
	}
	return "low";
}

export function toolStatus(t: ToolView): ToolState {
	if (t.state) return t.state as ToolState;
	return t.available ? "active" : "disabled";
}

export function filterTools(tools: ToolView[], f: ToolsFilter): ToolView[] {
	return tools.filter(
		(t) =>
			(!f.upstream || t.upstream === f.upstream) &&
			(!f.protocol || t.protocol === f.protocol) &&
			(!f.risk || toolRisk(t) === f.risk) &&
			(!f.status || toolStatus(t) === f.status) &&
			(!f.role || t.roles.includes(f.role)) &&
			has(
				[
					t.name,
					t.downstream,
					t.description,
					t.upstream,
					...(t.aliases ?? []),
					...(t.keywords ?? []),
				],
				f.text,
			),
	);
}
