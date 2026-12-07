import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { go } from "../App.tsx";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, EmptyRow, PageHead, RefreshButton, Select, Tags, Tooltip } from "../components/ui.tsx";
import { get } from "../lib/api.ts";
import { categories, emptyFilter, filterTemplates, filterTools, toolRisk, type RegistryFilter } from "../lib/registry.ts";
import type { Tone } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import type { RegistryTemplate, RegistryTool, RegistryView } from "../lib/types.ts";

// Tool catalog. Live tools the caller may see, and onboarding templates.
// Onboarding stays GitOps: a template becomes upstreams.yaml / exports.yaml
// snippets for a pull request, and a tool reserved for other roles is
// reached through a JIT window, never by changing live configuration here.

const protocols = [
  { value: "", label: "全部协议" },
  { value: "http", label: "MCP HTTP" },
  { value: "stdio", label: "进程 stdio" },
  { value: "openapi", label: "OpenAPI" },
];
const protocolLabel = (p: string) => protocols.find((o) => o.value === p)?.label ?? p;

const risks = [
  { value: "", label: "全部风险" },
  { value: "low", label: "低" },
  { value: "medium", label: "中" },
  { value: "high", label: "高" },
  { value: "critical", label: "严重" },
];
const riskTone: Record<string, Tone> = { low: "success", medium: "neutral", high: "warning", critical: "danger" };
function Risk({ value }: { value: string }) {
  return <Badge tone={riskTone[value] ?? "neutral"}>{risks.find((r) => r.value === value)?.label ?? value}</Badge>;
}

type Selection = { kind: "tool"; tool: RegistryTool } | { kind: "template"; template: RegistryTemplate } | null;

export function Registry({ toggle }: { toggle?: ReactNode } = {}) {
  const { guard } = useFeedback();
  const [view, setView] = useState<RegistryView | null>(null);
  const [filter, setFilter] = useState<RegistryFilter>(emptyFilter);
  const [selected, setSelected] = useState<Selection>(null);
  const [loading, run] = useBusy();

  const load = useCallback(
    () =>
      run(() =>
        guard(async () => {
          setView(await get<RegistryView>("/registry"));
        }),
      ),
    [run, guard],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const tools = useMemo(() => filterTools(view?.tools ?? [], filter), [view, filter]);
  const templates = useMemo(() => filterTemplates(view?.templates ?? [], filter), [view, filter]);
  const categoryOptions = useMemo(
    () => [{ value: "", label: "全部分类" }, ...categories(view?.tools ?? [], view?.templates ?? []).map((c) => ({ value: c, label: c }))],
    [view],
  );
  const set = (patch: Partial<RegistryFilter>) => setFilter((f) => ({ ...f, ...patch }));

  return (
    <section className="tab">
      <PageHead title="工具市场">
        {toggle}
        <RefreshButton busy={loading} onClick={() => void load()} />
      </PageHead>
      <div className="card filters">
        <label className="field">
          搜索 <input placeholder="名称、描述、团队…" maxLength={128} value={filter.text} onChange={(e) => set({ text: e.target.value })} />
        </label>
        <Select label="协议" value={filter.protocol} options={protocols} onChange={(protocol) => set({ protocol })} />
        <Select label="分类" value={filter.category} options={categoryOptions} onChange={(category) => set({ category })} />
        <Select label="风险" value={filter.risk} options={risks} onChange={(risk) => set({ risk })} />
      </div>

      <div className="card table-card">
        <div className="card-head">
          <h2>已上线工具</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>工具</th>
              <th>上游</th>
              <th>协议</th>
              <th>权限</th>
              <th>风险</th>
              <th>角色</th>
              <th>团队</th>
              <th>可用</th>
            </tr>
          </thead>
          <tbody>
            {tools.map((t) => (
              <tr key={t.name} className={selected?.kind === "tool" && selected.tool.name === t.name ? "selected" : ""}>
                <td>
                  <Tooltip content={t.description}>
                    <button type="button" className="link mono" onClick={() => setSelected({ kind: "tool", tool: t })}>
                      {t.name}
                    </button>
                  </Tooltip>
                </td>
                <td className="mono">{t.upstream}</td>
                <td>{protocolLabel(t.protocol)}</td>
                <td>
                  <Badge tone={t.access === "write" ? "warning" : "success"}>{t.access === "write" ? "写" : "只读"}</Badge>
                  {t.approval && (
                    <>
                      {" "}
                      <Badge tone="violet">需审批</Badge>
                    </>
                  )}
                </td>
                <td>
                  <Risk value={toolRisk(t)} />
                </td>
                <td>
                  <Tags values={t.roles} />
                </td>
                <td>{t.team || <span className="dim">—</span>}</td>
                <td>
                  {t.available ? (
                    <span className="actions">
                      <Badge tone="success">可调用</Badge>
                      {t.access === "write" && (
                        <button type="button" className="ghost" onClick={() => go("account")}>
                          申请 JIT
                        </button>
                      )}
                    </span>
                  ) : (
                    <Tooltip content="当前账户未分配所需工具角色">
                      <Badge tone="neutral">未授权</Badge>
                    </Tooltip>
                  )}
                </td>
              </tr>
            ))}
            {view !== null && !tools.length && <EmptyRow cols={8} text="没有符合条件的工具" />}
          </tbody>
        </table>
      </div>

      <div className="card table-card">
        <div className="card-head">
          <h2>接入模板</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>模板</th>
              <th>分类</th>
              <th>协议</th>
              <th>风险</th>
              <th>团队</th>
              <th>所需凭据</th>
            </tr>
          </thead>
          <tbody>
            {templates.map((t) => (
              <tr key={t.id} className={selected?.kind === "template" && selected.template.id === t.id ? "selected" : ""}>
                <td>
                  <Tooltip content={t.description}>
                    <button type="button" className="link" onClick={() => setSelected({ kind: "template", template: t })}>
                      {t.title}
                    </button>
                  </Tooltip>
                </td>
                <td>{t.category || <span className="dim">—</span>}</td>
                <td>{protocolLabel(t.protocol)}</td>
                <td>
                  <Risk value={t.risk} />
                </td>
                <td>{t.team || <span className="dim">—</span>}</td>
                <td>
                  <Tags values={t.credentials} />
                </td>
              </tr>
            ))}
            {view !== null && !templates.length && <EmptyRow cols={6} text="没有符合条件的模板" />}
          </tbody>
        </table>
      </div>

      {selected?.kind === "tool" && <ToolDetail tool={selected.tool} />}
      {selected?.kind === "template" && <TemplateDetail template={selected.template} />}
    </section>
  );
}

function ToolDetail({ tool: t }: { tool: RegistryTool }) {
  return (
    <div className="card">
      <div className="card-head">
        <h2 className="mono">{t.name}</h2>
      </div>
      <p className="detail-line">{t.description}</p>
      {t.impact && <p className="detail-line">影响：{t.impact}</p>}
      <p className="detail-line">
        范围：{t.scope === "namespace" ? "按命名空间" : "整个上游"}
        {t.approval ? "；每次调用生成计划，审批通过后执行" : t.access === "write" ? "；写操作经两阶段执行" : ""}
      </p>
      <pre className="code">{JSON.stringify(t.inputSchema ?? {}, null, 2)}</pre>
    </div>
  );
}

function defaultEndpoint(snippet: string): string {
  const match = snippet.match(/^\s*endpoint:\s*(.+)$/m);
  return match ? match[1].trim().replace(/^["']|["']$/g, "") : "";
}

function replaceEndpoint(snippet: string, endpoint: string): string {
  const trimmed = endpoint.trim();
  if (!trimmed) return snippet;
  return snippet.replace(/^(\s*endpoint:\s*)(.+)$/m, `$1${trimmed}`);
}

function TemplateDetail({ template: t }: { template: RegistryTemplate }) {
  const { copy } = useFeedback();
  const initialEndpoint = useMemo(() => defaultEndpoint(t.upstreamSnippet), [t.upstreamSnippet]);
  const [endpoint, setEndpoint] = useState(initialEndpoint);
  useEffect(() => {
    setEndpoint(initialEndpoint);
  }, [t.id, initialEndpoint]);

  const upstreamBody = useMemo(() => replaceEndpoint(t.upstreamSnippet, endpoint), [t.upstreamSnippet, endpoint]);
  const snippet = (title: string, body: string) => (
    <div className="card">
      <div className="card-head">
        <h2 className="mono">{title}</h2>
        <button type="button" className="ghost" onClick={() => void copy(body)}>
          复制
        </button>
      </div>
      <pre className="code">{body}</pre>
    </div>
  );
  return (
    <div className="output-stack static">
      <div className="card">
        <div className="card-head">
          <h2>{t.title}</h2>
          <Risk value={t.risk} />
        </div>
        {t.description && <p className="detail-line">{t.description}</p>}
        {t.docs && (
          <p className="detail-line">
            文档：<span className="mono">{t.docs}</span>
          </p>
        )}
        {initialEndpoint && (
          <label className="field">
            远程地址
            <input
              type="url"
              placeholder={initialEndpoint}
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
            />
          </label>
        )}
        <div className="callout warn">
          <p>
            填写远程 MCP 地址后复制下方配置到 <code>upstreams.yaml</code> / <code>exports.yaml</code>，重载配置并在「版本审核」中批准发现的工具即可使用。
          </p>
          {t.credentials.length > 0 && (
            <p>
              需要在网关环境中设置：<code>{t.credentials.join("、")}</code>
            </p>
          )}
        </div>
      </div>
      {snippet("upstreams.yaml", upstreamBody)}
      {t.exportsSnippet && snippet("exports.yaml", t.exportsSnippet)}
      {t.policy && snippet("policy.rego", t.policy)}
    </div>
  );
}
