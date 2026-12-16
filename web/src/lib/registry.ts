import type { RegistryTool } from "./types.ts";

// Registry filtering: free text over the visible fields, plus exact
// protocol, category and risk choices ("" matches anything).

export interface RegistryFilter {
	text: string;
	upstream: string;
	protocol: string;
	category: string;
	risk: string;
	status: string;
	role?: string;
}

export const emptyFilter: RegistryFilter = {
	text: "",
	upstream: "",
	protocol: "",
	category: "",
	risk: "",
	status: "",
};

const has = (fields: (string | undefined)[], text: string) => {
	const needle = text.trim().toLowerCase();
	return !needle || fields.some((f) => f?.toLowerCase().includes(needle));
};

// toolRisk derives a risk level from what a tool can do.
export function toolRisk(
	t: RegistryTool,
): "low" | "medium" | "high" | "critical" | "" {
	if (!t.access) return "";
	if (t.access === "write") return t.approval ? "high" : "critical";
	return "low";
}

export function toolStatus(
	t: RegistryTool,
): "available" | "restricted" | "pending" | "rejected" | "unexported" {
	return t.status ?? (t.available ? "available" : "restricted");
}

export function filterTools(
	tools: RegistryTool[],
	f: RegistryFilter,
): RegistryTool[] {
	return tools.filter(
		(t) =>
			(!f.upstream || t.upstream === f.upstream) &&
			(!f.protocol || t.protocol === f.protocol) &&
			(!f.category || t.category === f.category) &&
			(!f.risk || toolRisk(t) === f.risk) &&
			(!f.status || toolStatus(t) === f.status) &&
			(!f.role || t.roles.includes(f.role)) &&
			has([t.name, t.description, t.upstream, t.team, t.category], f.text),
	);
}

// categories lists the distinct categories, sorted.
export function categories(tools: RegistryTool[]): string[] {
	const all = new Set<string>();
	for (const x of tools) if (x.category) all.add(x.category);
	return [...all].sort();
}
