import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, EmptyRow, PageHead, RefreshButton, SkeletonRows, Tags } from "../components/ui.tsx";
import { get, peek } from "../lib/api.ts";
import { useBusy } from "../lib/hooks.ts";
import type { Snapshot } from "../lib/types.ts";

// Read-only view of the running configuration. Changes go through the
// configuration files (GitOps) and a reload, never through the console.
export function Config({ toggle }: { toggle?: ReactNode }) {
  const { guard } = useFeedback();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(() => peek<Snapshot>("/admin/snapshot"));
  const [busy, run] = useBusy();
  const load = useCallback(() => run(() => guard(async () => setSnapshot(await get<Snapshot>("/admin/snapshot")))), [run, guard]);
  useEffect(() => {
    void load();
  }, [load]);
  const s = snapshot ?? {};
  return (
    <section className="tab">
      <PageHead title="配置概览">
        {toggle}
        <RefreshButton busy={busy} onClick={() => void load()} />
      </PageHead>
      <div className="card table-card">
        <div className="card-head">
          <h2>上游</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>名称</th>
              <th>传输</th>
              <th>地址 / 命令</th>
            </tr>
          </thead>
          <tbody>
            {(s.upstreams ?? []).map((u) => (
              <tr key={u.name}>
                <td>
                  <span className="mono">{u.name}</span>
                </td>
                <td>
                  <Badge tone="info">{u.transport}</Badge>
                </td>
                <td>
                  <span className="mono">{u.endpoint || u.command || ""}</span>
                </td>
              </tr>
            ))}
            {snapshot === null && <SkeletonRows cols={3} rows={3} />}
            {snapshot && !s.upstreams?.length && <EmptyRow cols={3} text="没有 upstream" />}
          </tbody>
        </table>
      </div>
      <div className="card table-card">
        <div className="card-head">
          <h2>导出工具</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>名称</th>
              <th>Upstream</th>
              <th>风险</th>
              <th>角色</th>
              <th>参数锁</th>
            </tr>
          </thead>
          <tbody>
            {(s.exports ?? []).map((t) => {
              const locks = t.paramLocks
                ? Object.entries(t.paramLocks)
                    .map(([k, v]) => k + "=" + JSON.stringify(v))
                    .join(", ") + " (" + t.paramLockMode + ")"
                : "";
              return (
                <tr key={t.name}>
                  <td>
                    <span className="mono">{t.name}</span>
                  </td>
                  <td>{t.upstream}</td>
                  <td>
                    <Badge value={t.access} />
                  </td>
                  <td>
                    <Tags values={t.roles} />
                  </td>
                  <td>{locks ? <span className="mono">{locks}</span> : <span className="dim">—</span>}</td>
                </tr>
              );
            })}
            {snapshot === null && <SkeletonRows cols={5} rows={4} />}
            {snapshot && !s.exports?.length && <EmptyRow cols={5} text="没有导出工具" />}
          </tbody>
        </table>
      </div>
      <div className="card table-card">
        <div className="card-head">
          <h2>插件</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>名称</th>
              <th>类型</th>
              <th>启用</th>
            </tr>
          </thead>
          <tbody>
            {(s.plugins ?? []).map((p) => (
              <tr key={p.name}>
                <td>
                  <span className="mono">{p.name}</span>
                </td>
                <td>{p.kind}</td>
                <td>
                  <Badge tone={p.enabled ? "success" : "neutral"}>{p.enabled ? "已启用" : "未启用"}</Badge>
                </td>
              </tr>
            ))}
            {snapshot && !s.plugins?.length && <EmptyRow cols={3} text="未安装插件" />}
          </tbody>
        </table>
      </div>
    </section>
  );
}
