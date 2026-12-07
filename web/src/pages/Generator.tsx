import { useState, type ReactNode } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { PageHead, Select } from "../components/ui.tsx";
import { list, lockValue, yamlList, yamlScalar } from "../lib/format.ts";

// YAML generator: builds configuration snippets in the browser only. They
// are copied into the configuration files and applied by a reload.

interface Form {
  name: string;
  transport: string;
  timeout: string;
  target: string;
  secret: string;
  ruleName: string;
  prefix: string;
  match: string;
  access: string;
  scope: string;
  roles: string;
  locks: string;
  lockMode: string;
}

const initial: Form = {
  name: "k8s-prod",
  transport: "http",
  timeout: "30",
  target: "https://k8s-mcp.prod.svc:8443/mcp",
  secret: "",
  ruleName: "k8s-prod-read",
  prefix: "k8s.",
  match: "pods_get, pods_list",
  access: "read",
  scope: "namespace",
  roles: "sre, dev",
  locks: "namespace=production",
  lockMode: "reject",
};

export function upstreamYAML(f: Form): string {
  const name = f.name.trim() || "upstream";
  const lines = ["upstreams:", "  " + yamlScalar(name) + ":", "    transport: " + f.transport];
  if (f.transport === "http") {
    lines.push("    endpoint: " + yamlScalar(f.target.trim()));
    if (f.timeout.trim()) lines.push("    timeoutSeconds: " + Number(f.timeout.trim()));
  } else {
    lines.push("    command: " + yamlScalar(f.target.trim()));
  }
  if (f.secret.trim()) lines.push("    secretRef: " + yamlScalar(f.secret.trim()));
  return lines.join("\n") + "\n";
}

export function exportsYAML(f: Form): string {
  const name = f.name.trim() || "upstream";
  const rule = ["rules:", "  - name: " + yamlScalar(f.ruleName.trim() || name + "-rule")];
  if (f.prefix.trim()) rule.push("    prefix: " + yamlScalar(f.prefix.trim()));
  rule.push("    upstream: " + yamlScalar(name));
  rule.push("    match: " + yamlList(list(f.match)));
  rule.push("    access: " + f.access);
  rule.push("    scope: " + f.scope);
  const locks = list(f.locks)
    .map((pair) => pair.split("="))
    .filter((kv) => kv.length === 2 && kv[0].trim());
  if (locks.length) {
    rule.push("    paramLockMode: " + f.lockMode);
    rule.push("    paramLocks:");
    for (const [k, v] of locks) rule.push("      " + yamlScalar(k.trim()) + ": " + lockValue(v.trim()));
  }
  const roles = list(f.roles);
  if (roles.length) rule.push("    roles: " + yamlList(roles));
  if (f.access === "write") rule.push("    approval: true");
  return rule.join("\n") + "\n";
}

const opts = (...values: string[]) => values.map((v) => ({ value: v, label: v }));

export function Generator({ toggle }: { toggle: ReactNode }) {
  const { copy } = useFeedback();
  const [f, setF] = useState<Form>(initial);
  const field = (key: keyof Form, text: string, props: { type?: string; placeholder?: string } = {}) => (
    <label className="field">
      {text} <input {...props} value={f[key]} onChange={(e) => setF({ ...f, [key]: e.target.value })} />
    </label>
  );
  const select = (key: keyof Form, text: string, values: string[]) => (
    <label className="field">
      {text} <Select label={text} value={f[key]} options={opts(...values)} onChange={(v) => setF({ ...f, [key]: v })} />
    </label>
  );
  const ups = upstreamYAML(f);
  const exps = exportsYAML(f);
  return (
    <section className="tab">
      <PageHead title="YAML 生成" description="在浏览器里生成配置片段，不会改动网关；复制到配置文件、提交评审后重载即可生效。">
        {toggle}
      </PageHead>
      <div className="columns">
        <div className="card">
          <div className="card-head">
            <h2>Upstream</h2>
          </div>
          <div className="form-stack">
            {field("name", "名称")}
            <div className="form-pair">
              {select("transport", "传输", ["http", "stdio"])}
              {field("timeout", "timeoutSeconds", { type: "number" })}
            </div>
            {field("target", "endpoint / command")}
            {field("secret", "secretRef", { placeholder: "env:mcp-token" })}
          </div>
          <div className="card-head spaced">
            <h2>导出规则</h2>
          </div>
          <div className="form-stack">
            <div className="form-pair">
              {field("ruleName", "规则名")}
              {field("prefix", "prefix")}
            </div>
            {field("match", "match（逗号分隔）")}
            <div className="form-pair">
              {select("access", "access", ["read", "write", "deny"])}
              {select("scope", "scope", ["namespace", "upstream"])}
            </div>
            {field("roles", "roles（逗号分隔）")}
            <div className="form-pair">
              {field("locks", "paramLocks（key=value）")}
              {select("lockMode", "paramLockMode", ["reject", "override"])}
            </div>
          </div>
        </div>
        <div className="output-stack">
          <div className="card">
            <div className="card-head">
              <h2 className="mono">upstreams.yaml</h2>
              <button type="button" className="ghost" onClick={() => void copy(ups)}>
                复制
              </button>
            </div>
            <pre className="code">{ups}</pre>
          </div>
          <div className="card">
            <div className="card-head">
              <h2 className="mono">exports.yaml</h2>
              <button type="button" className="ghost" onClick={() => void copy(exps)}>
                复制
              </button>
            </div>
            <pre className="code">{exps}</pre>
          </div>
        </div>
      </div>
    </section>
  );
}
