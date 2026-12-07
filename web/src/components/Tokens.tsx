import { useFeedback } from "./feedback.tsx";
import { EmptyRow } from "./ui.tsx";
import { api } from "../lib/api.ts";
import { byNewest, fmtTime } from "../lib/format.ts";
import type { APIToken } from "../lib/types.ts";

// TokenTable lists API tokens (the caller's own or, for admins, everyone's)
// with revoke and delete actions.
export function TokenTable({ tokens, admin, onChanged }: { tokens: APIToken[] | null; admin: boolean; onChanged: () => Promise<unknown> }) {
  const { guard, confirm, notify } = useFeedback();
  const base = admin ? "/admin/tokens" : "/account/tokens";
  const now = Date.now();
  const rows = byNewest(tokens ?? [], (t) => t.created);
  const act = (t: APIToken, kind: "revoke" | "delete") =>
    guard(async () => {
      if (kind === "revoke") {
        if (!(await confirm("吊销令牌", "「" + t.name + "」将立即失效。", "吊销"))) return;
        await api("POST", base + "/" + encodeURIComponent(t.id) + "/revoke");
        notify("令牌已吊销");
      } else {
        if (!(await confirm("删除令牌", "「" + t.name + "」将从列表移除，并立即失效。", "删除"))) return;
        await api("DELETE", base + "/" + encodeURIComponent(t.id));
        notify("令牌已删除");
      }
      await onChanged();
    });
  return (
    <table>
      <thead>
        <tr>
          {admin && <th>属主</th>}
          <th>名称</th>
          <th>创建</th>
          <th>到期</th>
          <th>最近使用</th>
          <th>状态</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {rows.map((t) => {
          const expired = Boolean(t.expires && Date.parse(t.expires) <= now);
          const [text, tone] = t.revoked ? ["已吊销", "danger"] : expired ? ["已过期", "warning"] : ["有效", "success"];
          return (
            <tr key={t.id}>
              {admin && <td>{t.owner}</td>}
              <td>{t.name}</td>
              <td>{fmtTime(t.created)}</td>
              <td>{fmtTime(t.expires) || "不过期"}</td>
              <td>{fmtTime(t.lastUsed) || "—"}</td>
              <td>
                <span className={"badge badge-" + tone}>{text}</span>
              </td>
              <td>
                <div className="actions">
                  {!t.revoked && !expired && (
                    <button type="button" className="secondary" onClick={() => void act(t, "revoke")}>
                      吊销
                    </button>
                  )}
                  <button type="button" className="danger-outline" onClick={() => void act(t, "delete")}>
                    删除
                  </button>
                </div>
              </td>
            </tr>
          );
        })}
        {tokens !== null && !tokens.length && <EmptyRow cols={admin ? 7 : 6} text="暂无 API Token" />}
      </tbody>
    </table>
  );
}

export const ttlDayOptions = [
  { value: "30", label: "30 天" },
  { value: "90", label: "90 天" },
  { value: "180", label: "180 天" },
  { value: "366", label: "1 年" },
  { value: "0", label: "不过期" },
];
