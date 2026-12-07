import type { RegistryTemplate, RegistryTool } from "./types.ts";

// Registry filtering: free text over the visible fields, plus exact
// protocol, category and risk choices ("" matches anything).

export interface RegistryFilter {
  text: string;
  protocol: string;
  category: string;
  risk: string;
}

export const emptyFilter: RegistryFilter = { text: "", protocol: "", category: "", risk: "" };

const has = (fields: (string | undefined)[], text: string) => {
  const needle = text.trim().toLowerCase();
  return !needle || fields.some((f) => f?.toLowerCase().includes(needle));
};

// toolRisk derives a risk level from what a tool can do.
export function toolRisk(t: RegistryTool): RegistryTemplate["risk"] {
  if (t.access === "write") return t.approval ? "high" : "critical";
  return "low";
}

export function filterTools(tools: RegistryTool[], f: RegistryFilter): RegistryTool[] {
  return tools.filter(
    (t) =>
      (!f.protocol || t.protocol === f.protocol) &&
      (!f.category || t.category === f.category) &&
      (!f.risk || toolRisk(t) === f.risk) &&
      has([t.name, t.description, t.upstream, t.team, t.category], f.text),
  );
}

export function filterTemplates(templates: RegistryTemplate[], f: RegistryFilter): RegistryTemplate[] {
  return templates.filter(
    (t) =>
      (!f.protocol || t.protocol === f.protocol) &&
      (!f.category || t.category === f.category) &&
      (!f.risk || t.risk === f.risk) &&
      has([t.id, t.title, t.description, t.team, t.category], f.text),
  );
}

// categories lists the distinct categories, sorted.
export function categories(tools: RegistryTool[], templates: RegistryTemplate[]): string[] {
  const all = new Set<string>();
  for (const x of [...tools, ...templates]) if (x.category) all.add(x.category);
  return [...all].sort();
}
