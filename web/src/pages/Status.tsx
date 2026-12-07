import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { Badge, EmptyRow, Icon, icons, PageHead, SkeletonRows, Tooltip } from "../components/ui.tsx";
import { get, peek, post } from "../lib/api.ts";
import { clock, fmtTime } from "../lib/format.ts";
import { useBusy, useInterval, useNow } from "../lib/hooks.ts";
import { useSession } from "../lib/session.tsx";
import type { GatewayStatus, UpstreamStatus } from "../lib/types.ts";

// Runtime status. While "实时" is on it polls every 5 s (one request in
// flight at a time, paused while the page is hidden) and prepends only stderr
// lines whose seq is newer than the last one shown (newest first).

const livePeriod = 5000;
const maxStderrLines = 500;

interface LogItem {
  key: string;
  time: string;
  src: string;
  hue: number;
  line?: string;
  gap?: number;
  fresh: boolean;
}

const ms = (t: string) => {
  const v = Date.parse(t);
  return Number.isNaN(v) ? 0 : v;
};

export function Status() {
  const { hasRole } = useSession();
  const isAdmin = hasRole("admin");
  const { guard, notify, fail, confirm, copy } = useFeedback();
  const [status, setStatus] = useState<GatewayStatus | null>(() => peek<GatewayStatus>("/admin/status"));
  const [selected, setSelected] = useState<string | null>(null);
  const [live, setLive] = useState(true);
  const [at, setAt] = useState(0);
  const [log, setLog] = useState<LogItem[]>([]);
  const seen = useRef(new Map<string, number>());
  const inFlight = useRef(false);
  const [reloading, runReload] = useBusy();
  const now = useNow(1000, live && at > 0);

  const merge = useCallback((upstreams: UpstreamStatus[], first: boolean) => {
    const hue = new Map(upstreams.map((u, i) => [u.name, i % 6]));
    const names = new Set(upstreams.map((u) => u.name));
    for (const name of [...seen.current.keys()]) if (!names.has(name)) seen.current.delete(name);
    const added: LogItem[] = [];
    for (const u of upstreams) {
      const lines = u.stderr?.lines ?? [];
      const last = seen.current.get(u.name) ?? 0;
      const newer = lines.filter((l) => typeof l.seq !== "number" || l.seq > last);
      if (!newer.length) continue;
      const firstSeq = newer[0].seq ?? 0;
      for (let i = newer.length - 1; i >= 0; i--) {
        const l = newer[i];
        added.push({ key: u.name + "-" + (l.seq ?? l.time + l.line), time: l.time, src: u.name, hue: hue.get(u.name) ?? 0, line: l.line, fresh: !first });
      }
      if (last && firstSeq > last + 1) {
        added.push({ key: u.name + "-gap-" + firstSeq, time: newer[0].time, src: u.name, hue: hue.get(u.name) ?? 0, gap: firstSeq - last - 1, fresh: !first });
      }
      const lastSeq = newer[newer.length - 1].seq;
      if (typeof lastSeq === "number") seen.current.set(u.name, lastSeq);
    }
    // Compare instants, not strings: RFC 3339 omits trailing zero
    // fractions. The sort is stable, so newer lines stay above any gap marker.
    added.sort((a, b) => ms(b.time) - ms(a.time));
    setLog((prev) => [...added, ...prev.map((l) => (l.fresh ? { ...l, fresh: false } : l))].slice(0, maxStderrLines));
  }, []);

  const fetchStatus = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const s = await get<GatewayStatus>("/admin/status");
      setStatus(s);
      setAt(Date.now());
      merge(s.upstreams ?? [], seen.current.size === 0);
    } finally {
      inFlight.current = false;
    }
  }, [merge]);
  useEffect(() => {
    void guard(fetchStatus);
  }, [guard, fetchStatus]);
  useInterval(
    () =>
      void fetchStatus().catch((err) => {
        setLive(false); // one error, not one every period
        fail(new Error("实时刷新已暂停：" + (err as Error).message));
      }),
    livePeriod,
    live,
  );

  const reload = () =>
    runReload(() =>
      guard(async () => {
        if (!(await confirm("重载配置", "网关将重新读取配置文件、策略与上游；被拒绝时保持当前运行配置不变。", "重载"))) return;
        const res = await post<{ version: string }>("/admin/reload");
        notify("当前配置版本 " + (res.version || "—"), "配置已重载");
        await fetchStatus();
      }),
    );

  const resume = (u: UpstreamStatus) =>
    guard(async () => {
      if (!(await confirm("解除暂停", "确认已审查「" + u.name + "」的描述变更？", "解除暂停"))) return;
      await post("/admin/upstreams/" + encodeURIComponent(u.name) + "/resume");
      notify(u.name + " 已恢复");
      await fetchStatus();
    });

  const ago = at ? Math.round((now - at) / 1000) : 0;
  const ups = status?.upstreams ?? [];
  const detail = ups.find((u) => u.name === selected && !u.healthy);
  return (
    <section className="tab">
      <PageHead title="运行观测">
        <div className="live-group">
          <Tooltip content={live ? "每 5 秒自动刷新，点击暂停" : "点击恢复实时刷新"}>
            <button type="button" className={"live-toggle" + (live ? " on" : "")} aria-pressed={live} onClick={() => setLive(!live)}>
              <i aria-hidden="true" />
              <span>{live ? "实时" : "已暂停"}</span>
              {live && at > 0 && <span id="status-updated">{" · " + (ago < 2 ? "刚刚" : ago + " 秒前")}</span>}
            </button>
          </Tooltip>
          <Tooltip content="立即刷新">
            <button type="button" className="ghost icon-button" aria-label="立即刷新" onClick={() => void guard(fetchStatus)}>
              <Icon d={icons.refresh} />
            </button>
          </Tooltip>
        </div>
        {isAdmin && (
          <button type="button" className="secondary" disabled={reloading} onClick={() => void reload()}>
            {reloading ? "重载中…" : "重载配置"}
          </button>
        )}
      </PageHead>
      <div className="card table-card">
        <table>
          <thead>
            <tr>
              <th>Upstream</th>
              <th>传输</th>
              <th>健康</th>
              <th>熔断</th>
              <th>漂移</th>
              <th>指纹</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {ups.map((u) => (
              <tr key={u.name}>
                <td>
                  <span className="mono">{u.name}</span>
                </td>
                <td>{u.transport}</td>
                <td>
                  {u.healthy ? (
                    <Badge tone="success">正常</Badge>
                  ) : (
                    <Tooltip content="点击查看异常详情">
                      <button
                        type="button"
                        className="health-btn"
                        onClick={() => setSelected(selected === u.name ? null : u.name)}
                      >
                        <Badge tone="danger">异常</Badge>
                      </button>
                    </Tooltip>
                  )}
                </td>
                <td>
                  <Badge value={u.circuit || "closed"} />
                </td>
                <td>{u.driftPaused ? <Badge tone="danger">已暂停</Badge> : <span className="dim">—</span>}</td>
                <td>{u.pins ?? ""}</td>
                <td>
                  <span className="actions">
                    {!u.healthy && (
                      <button type="button" className="ghost" onClick={() => setSelected(selected === u.name ? null : u.name)}>
                        {selected === u.name ? "收起详情" : "查看原因"}
                      </button>
                    )}
                    {isAdmin && u.driftPaused && (
                      <button type="button" className="secondary" onClick={() => void resume(u)}>
                        解除暂停
                      </button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
            {status === null && <SkeletonRows cols={7} rows={3} />}
            {status && !ups.length && <EmptyRow cols={7} text="没有配置 upstream" />}
          </tbody>
        </table>
      </div>
      {detail && (
        <div className="card">
          <div className="card-head">
            <h2>
              <span className="mono">{detail.name}</span> 异常详情
            </h2>
            <div className="actions">
              {detail.error && <Badge tone="danger">{detail.error}</Badge>}
              <button type="button" className="ghost" onClick={() => void copy(detail.detail || detail.error || "unreachable")}>
                复制
              </button>
              <button type="button" className="ghost" onClick={() => setSelected(null)}>
                关闭
              </button>
            </div>
          </div>
          <pre className="code">{detail.detail || detail.error || "unreachable"}</pre>
        </div>
      )}
      {log.length > 0 && <Stderr log={log} upstreams={ups} />}
    </section>
  );
}

function Stderr({ log, upstreams }: { log: LogItem[]; upstreams: UpstreamStatus[] }) {
  const pre = useRef<HTMLPreElement>(null);
  const stick = useRef(true);
  useLayoutEffect(() => {
    const el = pre.current;
    if (el && stick.current && log.length >= 0) el.scrollTop = 0;
  }, [log]);
  let kept = 0;
  let dropped = 0;
  let truncated = 0;
  let sources = 0;
  for (const u of upstreams) {
    const n = u.stderr?.lines?.length ?? 0;
    kept += n;
    dropped += u.stderr?.dropped ?? 0;
    truncated += u.stderr?.truncated ?? 0;
    if (n) sources++;
  }
  const active = log.some((l) => l.fresh);
  return (
    <div className={"card stderr-card" + (active ? " active" : "")}>
      <div className="card-head">
        <Tooltip content={"已脱敏 · " + sources + " 个上游 · 保留 " + kept + " 行" + (dropped ? " · 丢弃 " + dropped : "") + (truncated ? " · 截断 " + truncated : "")}>
          <h2>
            <span className="stream-dot" />
            stderr
          </h2>
        </Tooltip>
      </div>
      <pre
        ref={pre}
        className="code log"
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollTop < 24;
        }}
      >
        {log.map((l) =>
          l.gap ? (
            <span key={l.key} className="log-line log-gap">
              <span className={"log-src src-" + l.hue}>{l.src}</span>
              {"… 期间有 " + l.gap + " 行已滚出缓冲区"}
            </span>
          ) : (
            <span key={l.key} className={"log-line" + (l.fresh ? " fresh" : "")}>
              <Tooltip content={fmtTime(l.time)}>
                <span className="log-time">{clock(l.time)}</span>
              </Tooltip>
              <span className={"log-src src-" + l.hue}>{l.src}</span>
              {l.line}
            </span>
          ),
        )}
      </pre>
    </div>
  );
}
