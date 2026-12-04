import { $, badge, el, emptyRow, row, tags } from "./core.js";
import { api, guard } from "./api.js";

// Read-only configuration.
export const loadConfig = guard(async () => {
  const s = await api("admin", "GET", "/admin/snapshot");
  const ups = $("cfg-upstreams");
  ups.replaceChildren();
  for (const u of s.upstreams || []) ups.append(row([el("span", u.name, "mono"), badge(u.transport, "info"), el("span", u.endpoint || u.command || "", "mono")]));
  if (!ups.children.length) emptyRow(ups, "没有 upstream");
  const tools = $("cfg-tools");
  tools.replaceChildren();
  for (const t of s.exports || []) {
    const locks = t.paramLocks ? Object.entries(t.paramLocks).map(([k, v]) => k + "=" + JSON.stringify(v)).join(", ") + " (" + t.paramLockMode + ")" : "";
    tools.append(row([el("span", t.name, "mono"), t.upstream, badge(t.access), tags(t.roles), locks ? el("span", locks, "mono") : el("span", "—", "dim")]));
  }
  if (!tools.children.length) emptyRow(tools, "没有导出工具");
  const plugins = $("cfg-plugins");
  plugins.replaceChildren();
  for (const p of s.plugins || []) plugins.append(row([el("span", p.name, "mono"), p.kind, badge(p.enabled ? "已启用" : "未启用", p.enabled ? "success" : "neutral")]));
  if (!plugins.children.length) emptyRow(plugins, "未安装插件");
});
