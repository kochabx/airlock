import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, EmptyRow, PageHead, RefreshButton, Select, SkeletonRows, Tooltip } from "../components/ui.tsx";
import { get, peek, post } from "../lib/api.ts";
import { diffLines, pretty, summarize, type DiffLine } from "../lib/diff.ts";
import { byNewest, fmtTime, type Tone } from "../lib/format.ts";
import { useLatest, usePending } from "../lib/hooks.ts";
import type { ReviewBatch, ToolReview } from "../lib/types.ts";

// Tool review. Approvers accept the downstream descriptors that exposure
// rules match; the detail panel shows a pending descriptor against the
// version currently approved for the same tool.

const approvable = (r: ToolReview) => r.state === "pending" || r.state === "rejected";
const key = (r: ToolReview) => r.upstream + "/" + r.tool;
const accessLabels: Record<string, [string, Tone]> = { deny: ["永不暴露", "danger"], read: ["只读", "success"], write: ["写", "warning"] };
const accessLabel = (a: string): [string, Tone] => accessLabels[a] ?? [a, "neutral"];

const states = [
  { value: "pending", label: "待审核" },
  { value: "approved", label: "已批准" },
  { value: "rejected", label: "已拒绝" },
  { value: "superseded", label: "已被替代" },
  { value: "", label: "全部" },
];

function RuleCell({ r }: { r: ToolReview }) {
  if (!r.rule) {
    return <Badge tone="neutral">未命中规则</Badge>;
  }
  const [text, t] = accessLabel(r.rule.access);
  const renamed = r.rule.access !== "deny" && r.rule.exposed !== key(r).replace("/", ".");
  return (
    <Tooltip content={renamed ? "暴露为 " + r.rule.exposed : undefined}>
      <span className="rule-cell">
        <span className="mono">{"#" + r.rule.index + (r.rule.name ? " " + r.rule.name : "")}</span> <Badge tone={t}>{text}</Badge>
        {r.rule.approval && (
          <>
            {" "}
            <Badge tone="violet">需审批</Badge>
          </>
        )}
      </span>
    </Tooltip>
  );
}

export function Exports({ onPending, toggle }: { onPending: (n: number) => void; toggle?: ReactNode }) {
  const { guard, notify, fail, askTOTP } = useFeedback();
  const [state, setState] = useState("pending");
  const [reviews, setReviews] = useState<ToolReview[] | null>(() => {
    const cached = peek<{ reviews?: ToolReview[] }>("/exports?state=pending");
    return cached ? byNewest(cached.reviews ?? [], (r) => r.decided || r.discovered) : null;
  });
  const [approved, setApproved] = useState<Map<string, ToolReview>>(new Map());
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [detail, setDetail] = useState<ToolReview | null>(null);
  const [loading, run] = useLatest();

  const load = useCallback(
    () =>
      run((signal) =>
        guard(async () => {
          const [shown, live] = await Promise.all([
            get<{ reviews?: ToolReview[] }>("/exports" + (state ? "?state=" + encodeURIComponent(state) : ""), { signal }),
            get<{ reviews?: ToolReview[] }>("/exports?state=approved", { signal }),
          ]);
          const list = byNewest(shown.reviews ?? [], (r) => r.decided || r.discovered);
          setReviews(list);
          setApproved(new Map((live.reviews ?? []).map((r) => [key(r), r])));
          const present = new Set(list.filter(approvable).map((r) => r.id));
          setSelected((s) => new Set([...s].filter((id) => present.has(id))));
          setDetail((d) => (d && list.some((r) => r.id === d.id) ? d : null));
          if (state === "pending") onPending(list.length);
        }),
      ),
    [guard, run, state, onPending],
  );
  useEffect(() => {
    void load();
  }, [load]);
  usePending("exports", () => void load());

  const list = reviews ?? [];
  const candidates = list.filter(approvable);
  const allChecked = candidates.length > 0 && candidates.every((r) => selected.has(r.id));

  const finish = async (message: string, partial = false) => {
    setDetail(null);
    await load();
    if (partial) fail(new Error(message));
    else notify(message);
  };

  const approveSelected = () =>
    guard(async () => {
      const picked = list.filter((r) => selected.has(r.id));
      if (!picked.length) return;
      const flagged = picked.filter((r) => r.signals?.length);
      let description = "将批准以下 " + picked.length + " 个工具版本：\n" + picked.map(key).join("\n");
      if (flagged.length) description += "\n\n⚠ 以下描述命中注入检测，请先人工核对：\n" + flagged.map((r) => key(r) + "（" + r.signals!.join(", ") + "）").join("\n");
      const res = await askTOTP("批准选中的工具", description, (totp) => post<ReviewBatch>("/exports/approve", { ids: picked.map((r) => r.id), totp }));
      if (!res || res === true) return;
      setSelected(new Set());
      const failed = Object.keys(res.failed ?? {}).length;
      let message = "已批准 " + res.approved.length + " 个工具";
      if (failed) message += "；" + failed + " 个工具版本或审核状态已变化，已跳过";
      if (res.live === false) message += "；本副本重载失败，稍后自动生效";
      await finish(message, failed > 0);
    });

  const act = (r: ToolReview, kind: "approve" | "reject") =>
    guard(async () => {
      const path = "/exports/" + encodeURIComponent(r.id) + "/" + kind;
      let res: { live?: boolean } | true | null;
      if (kind === "approve") {
        const description = r.signals?.length ? "⚠ 该描述命中注入检测（" + r.signals.join(", ") + "），请先人工核对工具描述。" : "批准后该版本会暴露给 Agent。";
        res = await askTOTP("批准 " + key(r), description, (totp) => post<{ live?: boolean }>(path, { totp }));
        if (!res) return;
      } else {
        res = await post<{ live?: boolean }>(path, {});
      }
      const done = kind === "approve" ? "已批准 " + key(r) : "已" + (r.state === "approved" ? "撤回 " : "拒绝 ") + key(r);
      await finish(res !== true && res?.live === false ? done + "；本副本重载失败，稍后自动生效" : done);
    });

  return (
    <section className="tab">
      <PageHead title="工具版本审核" description="上游新增或变更的工具版本，批准后才会提供给 Agent。">
        {toggle}
        <Select label="审核状态" value={state} options={states} onChange={setState} />
        <RefreshButton busy={loading} onClick={() => void load()} />
      </PageHead>
      <div className="card table-card">
        <div className="card-head">
          <h2>工具描述</h2>
          <span className="toolbar">
            <button type="button" className="success" disabled={selected.size === 0} onClick={() => void approveSelected()}>
              {selected.size ? "批准选中（" + selected.size + "）" : "批准选中"}
            </button>
          </span>
        </div>
        <table>
          <thead>
            <tr>
              <th className="check-col">
                <input
                  type="checkbox"
                  aria-label="全选可批准的工具"
                  disabled={!candidates.length}
                  checked={allChecked}
                  ref={(el) => {
                    if (el) el.indeterminate = selected.size > 0 && !allChecked;
                  }}
                  onChange={(e) => setSelected(e.target.checked ? new Set(candidates.map((r) => r.id)) : new Set())}
                />
              </th>
              <th>工具</th>
              <th>命中规则</th>
              <th>指纹</th>
              <th>注入检测</th>
              <th>状态</th>
              <th>发现时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.id} className={detail?.id === r.id ? "selected" : ""}>
                <td>
                  <input
                    type="checkbox"
                    aria-label={"选择 " + key(r)}
                    disabled={!approvable(r)}
                    checked={selected.has(r.id)}
                    onChange={(e) =>
                      setSelected((s) => {
                        const next = new Set(s);
                        if (e.target.checked) next.add(r.id);
                        else next.delete(r.id);
                        return next;
                      })
                    }
                  />
                </td>
                <td>
                  <button type="button" className="link mono" onClick={() => setDetail(r)}>
                    {key(r)}
                  </button>
                </td>
                <td>
                  <RuleCell r={r} />
                </td>
                <td>
                  <span className="mono">{r.sha256.slice(0, 12)}</span>
                </td>
                <td>
                  {r.signals?.length ? (
                    <Tooltip content={r.signals.join(", ")}>
                      <Badge tone="danger">可疑</Badge>
                    </Tooltip>
                  ) : (
                    <span className="dim">—</span>
                  )}
                </td>
                <td>
                  <Badge value={r.state} tone={r.state === "superseded" ? "neutral" : undefined} />
                  {r.state === "pending" && approved.has(key(r)) && (
                    <>
                      {" "}
                      <Badge tone="warning">变更</Badge>
                    </>
                  )}
                </td>
                <td>{fmtTime(r.discovered)}</td>
                <td>
                  <span className="actions">
                    {approvable(r) && (
                      <button type="button" className="success" onClick={() => void act(r, "approve")}>
                        批准
                      </button>
                    )}
                    {(r.state === "pending" || r.state === "approved") && (
                      <button type="button" className="danger-outline" onClick={() => void act(r, "reject")}>
                        {r.state === "approved" ? "撤回" : "拒绝"}
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
            {reviews === null && <SkeletonRows cols={8} rows={4} />}
            {reviews !== null && !list.length && <EmptyRow cols={8} text={state === "pending" ? "没有待审核的工具" : "暂无记录"} />}
          </tbody>
        </table>
      </div>
      {detail && <ReviewDetail review={detail} current={approved.get(key(detail))} />}
    </section>
  );
}

function ReviewDetail({ review: r, current }: { review: ToolReview; current?: ToolReview }) {
  const compare = current && current.id !== r.id ? current : null;
  const lines = useMemo(() => {
    const all: DiffLine[] = compare ? diffLines(pretty(compare.descriptor), pretty(r.descriptor)) : pretty(r.descriptor).map((l) => [" ", l] as DiffLine);
    const summarized = compare ? summarize(all) : summarize(all, Number.MAX_SAFE_INTEGER);
    return summarized.map((line, i) => ({
      key: "skipped" in line ? `hunk-${i}-${line.skipped}` : `diff-${i}-${line[0]}`,
      line,
    }));
  }, [r, compare]);
  const policy = r.rule
    ? "规则 #" + r.rule.index + (r.rule.name ? "（" + r.rule.name + "）" : "") + " · " + accessLabel(r.rule.access)[0] + (r.rule.approval ? " · 需审批" : "") + " · 暴露为 " + r.rule.exposed + " · "
    : "未命中任何规则 · ";
  const hint =
    policy +
    (compare
      ? "对比当前批准版本 " + compare.sha256.slice(0, 12) + " → " + r.sha256.slice(0, 12)
      : "指纹 " + r.sha256.slice(0, 12) + (r.decidedBy ? " · " + r.decidedBy + " 于 " + fmtTime(r.decided) : ""));
  return (
    <div className="card">
      <div className="card-head">
        <h2>{key(r)}</h2>
      </div>
      <p className="detail-line">{hint}</p>
      {r.signals?.length ? <div className="callout warn">描述里有像是给模型下指令的文字（{r.signals.join(", ")}），批准前请逐字核对。</div> : null}
      <pre className="code diff">
        {lines.map(({ key: lineKey, line }) =>
          "skipped" in line ? (
            <span key={lineKey} className="hunk">
              {"… " + line.skipped + " 行未变更"}
            </span>
          ) : (
            <span key={lineKey} className={line[0] === "+" ? "add" : line[0] === "-" ? "del" : ""}>
              {line[0] + " " + line[1]}
            </span>
          ),
        )}
      </pre>
    </div>
  );
}
