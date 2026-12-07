import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, Choices, EmptyRow, PageHead, RefreshButton, Select, SkeletonRows, Tags, Tooltip } from "../components/ui.tsx";
import { get, peek, post } from "../lib/api.ts";
import { byNewest, fmtSeconds, fmtTime, list, shortID, ttlChoices } from "../lib/format.ts";
import { useBusy, useLatest, usePending } from "../lib/hooks.ts";
import type { Grant, GrantOptions } from "../lib/types.ts";

// JIT grants split into self-service (MyGrants in Account) and approver
// review (GrantReview in Approvals).

const scope = (g: Grant) => [...(g.namespaces ?? []), ...(g.upstreams ?? [])];

export function MyGrants() {
  const { guard, notify } = useFeedback();
  const [options, setOptions] = useState<GrantOptions | null>(() => peek<GrantOptions>("/access/options"));
  const [mine, setMine] = useState<Grant[] | null>(() => {
    const cached = peek<{ grants?: Grant[] }>("/access");
    return cached ? byNewest(cached.grants ?? [], (g) => g.created) : null;
  });
  const [loading, run] = useLatest();
  const [submitting, submitRun] = useBusy();

  const [environment, setEnvironment] = useState("");
  const [ttl, setTTL] = useState("");
  const [reason, setReason] = useState("");
  const [upstreams, setUpstreams] = useState<string[]>([]);
  const [namespaces, setNamespaces] = useState<string[]>([]);
  const [nsText, setNsText] = useState("");

  const load = useCallback(
    () =>
      run((signal) =>
        guard(async () => {
          const [opts, data] = await Promise.all([
            get<GrantOptions>("/access/options", { signal }),
            get<{ grants?: Grant[] }>("/access", { signal }),
          ]);
          setOptions(opts);
          setMine(byNewest(data.grants ?? [], (g) => g.created));
          setEnvironment((e) => (opts.environments?.includes(e) ? e : (opts.environments?.[0] ?? "")));
          const choices = ttlChoices(opts.maxTtlSeconds);
          setTTL((t) => (choices.includes(Number(t)) ? t : String(choices.includes(3600) ? 3600 : choices[0])));
        }),
      ),
    [run, guard],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const k8s = options?.kubernetes;
  const noWriteTools = !options?.upstreams?.length;
  const noEnvironment = !options?.environments?.length;

  const request = () =>
    submitRun(() =>
      guard(async () => {
        const body = {
          environment,
          namespaces: !k8s ? [] : k8s.open ? list(nsText) : namespaces,
          upstreams,
          ttlSeconds: Number(ttl),
          reason: reason.trim(),
        };
        if (!body.namespaces.length && !body.upstreams.length) throw new Error(k8s ? "至少选择一个 upstream 或命名空间" : "至少选择一个 upstream");
        if (!body.reason) throw new Error("请填写理由");
        await post("/access", body);
        setReason("");
        notify("申请已提交，等待另一名审批人批准");
        await load();
      }),
    );

  const withdraw = (g: Grant) =>
    guard(async () => {
      await post("/access/" + encodeURIComponent(g.id) + "/revoke");
      notify("窗口已撤回");
      await load();
    });

  return (
    <>
      <div className="card">
        <div className="card-head">
          <h2>申请临时提权 (JIT)</h2>
          <RefreshButton busy={loading} onClick={() => void load()} />
        </div>
        {options && (
          <form
            id="grant-form"
            onSubmit={(e) => {
              e.preventDefault();
              void request();
            }}
          >
            <div className="form-grid">
              <div className="field">
                环境 <Select label="环境" value={environment} options={(options.environments ?? []).map((e) => ({ value: e, label: e }))} onChange={setEnvironment} />
              </div>
              <div className="field">
                时长{" "}
                <Select
                  label="时长"
                  value={ttl}
                  options={ttlChoices(options.maxTtlSeconds).map((v) => ({ value: String(v), label: fmtSeconds(v) }))}
                  onChange={setTTL}
                />
              </div>
              <label className="field">
                理由 <input maxLength={500} placeholder="INC-1234 排障" value={reason} onChange={(e) => setReason(e.target.value)} />
              </label>
            </div>
            {!noWriteTools && (
              <div className="field choice-field">
                Upstream <Choices label="Upstream" options={options.upstreams} selected={upstreams} onChange={setUpstreams} />
              </div>
            )}
            {!noWriteTools && k8s && (
              <div className="field choice-field">
                命名空间
                {k8s.open ? (
                  <>
                    <input id="grant-ns-input" list="grant-ns-list" placeholder="orders, payments" value={nsText} onChange={(e) => setNsText(e.target.value)} />
                    <datalist id="grant-ns-list">
                      {k8s.namespaces.map((n) => (
                        <option key={n} value={n} />
                      ))}
                    </datalist>
                  </>
                ) : (
                  <Choices label="命名空间" options={k8s.namespaces} selected={namespaces} onChange={setNamespaces} />
                )}
              </div>
            )}
            <div className="card-foot">
              <span className="foot-status" role="status">
                {noWriteTools ? "当前账号没有可申请 JIT 的写工具。只读查询无需申请。" : noEnvironment ? "当前账号没有可申请 JIT 的环境。" : ""}
              </span>
              <button type="submit" disabled={noWriteTools || noEnvironment || submitting}>
                {submitting ? "提交中…" : "提交申请"}
              </button>
            </div>
          </form>
        )}
      </div>
      <div className="card table-card">
        <div className="card-head">
          <h2>我的提权窗口</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>窗口</th>
              <th>环境</th>
              <th>范围</th>
              <th>时长</th>
              <th>理由</th>
              <th>状态</th>
              <th>到期</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {(mine ?? []).map((g) => (
              <tr key={g.id}>
                <td>
                  <Tooltip content={g.id}>
                    <span className="mono">{shortID(g.id)}</span>
                  </Tooltip>
                </td>
                <td>{g.environment}</td>
                <td>
                  <Tags values={scope(g)} />
                </td>
                <td>{fmtSeconds(g.ttlSeconds)}</td>
                <td>
                  <Tooltip content={g.reason}>
                    <span className="truncate">{g.reason}</span>
                  </Tooltip>
                </td>
                <td>
                  <Badge value={g.state} />
                </td>
                <td>{fmtTime(g.expires)}</td>
                <td>
                  <span className="actions">
                    {(g.state === "pending" || g.state === "active") && (
                      <button type="button" className="danger-outline" onClick={() => void withdraw(g)}>
                        撤回
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
            {mine === null && <SkeletonRows cols={8} rows={3} />}
            {mine !== null && !mine.length && <EmptyRow cols={8} text="还没有申请过窗口" />}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function GrantReview({ toggle, onPending }: { toggle?: ReactNode; onPending?: (grants: Grant[]) => void }) {
  const { guard, notify, askTOTP } = useFeedback();
  const [all, setAll] = useState<Grant[] | null>(() => {
    const cached = peek<{ grants?: Grant[] }>("/grants");
    return cached ? byNewest(cached.grants ?? [], (g) => g.created) : null;
  });
  const [loading, run] = useLatest();

  const load = useCallback(
    () =>
      run((signal) =>
        guard(async () => {
          setAll(byNewest((await get<{ grants?: Grant[] }>("/grants", { signal })).grants ?? [], (g) => g.created));
        }),
      ),
    [run, guard],
  );
  useEffect(() => {
    void load();
  }, [load]);
  usePending("grants", () => void load());
  useEffect(() => {
    if (all) onPending?.(all);
  }, [all, onPending]);

  const act = (g: Grant, kind: "approve" | "revoke") =>
    guard(async () => {
      if (kind === "approve") {
        const done = await askTOTP(
          "批准 JIT 窗口",
          g.subject + " 申请 " + g.environment + " 环境 " + fmtSeconds(g.ttlSeconds) + " 写权限：" + g.reason,
          (totp) => post("/grants/" + encodeURIComponent(g.id) + "/approve", { totp }),
        );
        if (!done) return;
        notify("窗口已批准");
      } else {
        await post("/grants/" + encodeURIComponent(g.id) + "/revoke");
        notify("窗口已吊销");
      }
      await load();
    });

  return (
    <section className="tab">
      <PageHead title="提权审批" description="审批成员提交的限时写权限申请，批准后生效，到期自动收回。">
        {toggle}
        <RefreshButton busy={loading} onClick={() => void load()} />
      </PageHead>
      <div className="card table-card">
        <table>
          <thead>
            <tr>
              <th>窗口</th>
              <th>主体</th>
              <th>环境</th>
              <th>范围</th>
              <th>时长</th>
              <th>理由</th>
              <th>状态</th>
              <th>到期</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {(all ?? []).map((g) => (
              <tr key={g.id}>
                <td>
                  <Tooltip content={g.id}>
                    <span className="mono">{shortID(g.id)}</span>
                  </Tooltip>
                </td>
                <td>{g.subject}</td>
                <td>{g.environment}</td>
                <td>
                  <Tags values={scope(g)} />
                </td>
                <td>{fmtSeconds(g.ttlSeconds)}</td>
                <td>
                  <Tooltip content={g.reason}>
                    <span className="truncate">{g.reason}</span>
                  </Tooltip>
                </td>
                <td>
                  <Badge value={g.state} />
                </td>
                <td>
                  <Tooltip content={g.state === "pending" ? "未批准的申请到期作废" : undefined}>
                    <span>{fmtTime(g.expires)}</span>
                  </Tooltip>
                </td>
                <td>
                  <span className="actions">
                    {g.state === "pending" && (
                      <button type="button" className="success" onClick={() => void act(g, "approve")}>
                        批准
                      </button>
                    )}
                    {(g.state === "pending" || g.state === "active") && (
                      <button type="button" className="danger-outline" onClick={() => void act(g, "revoke")}>
                        吊销
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
            {all === null && <SkeletonRows cols={9} rows={3} />}
            {all !== null && !all.length && <EmptyRow cols={9} text="暂无 JIT 窗口" />}
          </tbody>
        </table>
      </div>
    </section>
  );
}
