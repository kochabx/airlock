import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	Choices,
	EmptyRow,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../components/ui.tsx";
import { API, get, peek, post } from "../lib/api.ts";
import {
	byNewest,
	fmtSeconds,
	fmtTime,
	list,
	shortID,
	ttlChoices,
} from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";
import type { Grant, GrantOptions } from "../lib/types.ts";

// JIT grants split into self-service (MyGrants in Account) and approver
// review (GrantReview in Approvals).

const scope = (g: Grant) => [
	...Object.entries(g.scopes ?? {}).flatMap(([k, vs]) =>
		vs.map((v) => `${k}:${v}`),
	),
	...(g.upstreams ?? []),
];

export function MyGrants() {
	const { guard, notify } = useFeedback();
	const [submitting, submitRun] = useBusy();

	const [environment, setEnvironment] = useState("");
	const [ttl, setTTL] = useState("");
	const [reason, setReason] = useState("");
	const [upstreams, setUpstreams] = useState<string[]>([]);
	const [scopeSelected, setScopeSelected] = useState<Record<string, string[]>>(
		{},
	);
	const [scopeText, setScopeText] = useState<Record<string, string>>({});

	const { data, isFetching: loading, isError, refetch: load } = useConsoleQuery({
		queryKey: [...queryKeys.grants, "mine"],
		initialData: () => {
			const options = peek<GrantOptions>(API.accessOptions);
			const mine = peek<{ grants?: Grant[] }>(API.access);
			return options && mine ? { options, mine: mine.grants ?? [] } : undefined;
		},
		queryFn: async ({ signal }) => {
			const [options, mine] = await Promise.all([
				get<GrantOptions>(API.accessOptions, { signal }),
				get<{ grants?: Grant[] }>(API.access, { signal }),
			]);
			return { options, mine: mine.grants ?? [] };
		},
	});
	const options = data?.options;
	const mine = data ? byNewest(data.mine, (g) => g.created) : null;
	useEffect(() => {
		if (!options) return;
		setEnvironment((e) =>
			options.environments?.includes(e) ? e : (options.environments?.[0] ?? ""),
		);
		const choices = ttlChoices(options.maxTtlSeconds);
		setTTL((t) => choices.includes(Number(t)) ? t : String(choices.includes(3600) ? 3600 : choices[0]));
	}, [options]);

	const scopeOpts = options?.scopes ?? {};
	const scopeEntries = Object.entries(scopeOpts);
	const noWriteTools = !options?.upstreams?.length;
	const noEnvironment = !options?.environments?.length;

	const request = () =>
		submitRun(() =>
			guard(async () => {
				const reqScopes: Record<string, string[]> = {};
				for (const [key, opt] of scopeEntries) {
					const vals = opt.open
						? list(scopeText[key] ?? "")
						: (scopeSelected[key] ?? []);
					if (vals.length) reqScopes[key] = vals;
				}
				const body = {
					environment,
					scopes: reqScopes,
					upstreams,
					ttlSeconds: Number(ttl),
					reason: reason.trim(),
				};
				if (!Object.keys(reqScopes).length && !body.upstreams.length)
					throw new Error(
						scopeEntries.length
							? "至少选择一个 upstream 或作用域"
							: "至少选择一个 upstream",
					);
				if (!body.reason) throw new Error("请填写理由");
				await post(API.access, body);
				setReason("");
				notify("申请已提交，等待另一名审批人批准");
				await load();
			}),
		);

	const withdraw = (g: Grant) =>
		guard(async () => {
			await post(API.access + "/" + encodeURIComponent(g.id) + "/revoke");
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
						noValidate
						onSubmit={(e) => {
							e.preventDefault();
							void request();
						}}
					>
						<div className="form-grid">
							<div className="field">
								环境{" "}
								<Select
									label="环境"
									value={environment}
									options={(options.environments ?? []).map((e) => ({
										value: e,
										label: e,
									}))}
									onChange={setEnvironment}
								/>
							</div>
							<div className="field">
								时长{" "}
								<Select
									label="时长"
									value={ttl}
									options={ttlChoices(options.maxTtlSeconds).map((v) => ({
										value: String(v),
										label: fmtSeconds(v),
									}))}
									onChange={setTTL}
								/>
							</div>
							<label className="field">
								理由{" "}
								<input
									maxLength={500}
									placeholder="INC-1234 排障"
									value={reason}
									onChange={(e) => setReason(e.target.value)}
								/>
							</label>
						</div>
						{!noWriteTools && (
							<div className="field choice-field">
								Upstream{" "}
								<Choices
									label="Upstream"
									options={options.upstreams}
									selected={upstreams}
									onChange={setUpstreams}
								/>
							</div>
						)}
						{!noWriteTools &&
							scopeEntries.map(([key, opt]) => (
								<div key={key} className="field choice-field">
									作用域：{key}
									{opt.open ? (
										<>
											<input
												id={`grant-scope-${key}`}
												list={`grant-scope-list-${key}`}
												placeholder="用逗号分隔，如 orders, payments"
												value={scopeText[key] ?? ""}
												onChange={(e) =>
													setScopeText({ ...scopeText, [key]: e.target.value })
												}
											/>
											<datalist id={`grant-scope-list-${key}`}>
												{opt.values.map((v) => (
													<option key={v} value={v} />
												))}
											</datalist>
										</>
									) : (
										<Choices
											label={key}
											options={opt.values}
											selected={scopeSelected[key] ?? []}
											onChange={(next) =>
												setScopeSelected({ ...scopeSelected, [key]: next })
											}
										/>
									)}
								</div>
							))}
						<div className="card-foot">
							<span className="foot-status" role="status">
								{noWriteTools
									? "当前账号没有可申请 JIT 的写工具。只读查询无需申请。"
									: noEnvironment
										? "当前账号没有可申请 JIT 的环境。"
										: ""}
							</span>
							<button
								type="submit"
								disabled={noWriteTools || noEnvironment || submitting}
							>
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
											<button
												type="button"
												className="danger-outline"
												onClick={() => void withdraw(g)}
											>
												撤回
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{mine === null && !isError && <SkeletonRows cols={8} rows={3} />}
						{mine === null && isError && <EmptyRow cols={8} text="加载失败，请刷新重试" />}
						{mine !== null && !mine.length && (
							<EmptyRow cols={8} text="还没有申请过窗口" />
						)}
					</tbody>
				</table>
			</div>
		</>
	);
}

export function GrantReview({
	toggle,
	onPending,
	embedded,
}: {
	toggle?: ReactNode;
	onPending?: (grants: Grant[]) => void;
	embedded?: boolean;
}) {
	const { guard, notify, askTOTP } = useFeedback();
	const { data, isFetching: loading, isError, refetch: load } = useConsoleQuery({
		queryKey: [...queryKeys.grants, "review"],
		initialData: () => peek<{ grants?: Grant[] }>(API.grants) ?? undefined,
		queryFn: ({ signal }) => get<{ grants?: Grant[] }>(API.grants, { signal }),
	});
	const all = useMemo(
		() => data ? byNewest(data.grants ?? [], (g) => g.created) : null,
		[data],
	);

	useEffect(() => {
		if (all) onPending?.(all);
	}, [all, onPending]);

	const act = (g: Grant, kind: "approve" | "revoke") =>
		guard(async () => {
			if (kind === "approve") {
				const done = await askTOTP(
					"批准 JIT 窗口",
					g.subject +
						" 申请 " +
						g.environment +
						" 环境 " +
						fmtSeconds(g.ttlSeconds) +
						" 写权限：" +
						g.reason,
					(totp) =>
						post(API.grants + "/" + encodeURIComponent(g.id) + "/approve", { totp }),
				);
				if (!done) return;
				notify("窗口已批准");
			} else {
				await post(API.grants + "/" + encodeURIComponent(g.id) + "/revoke");
				notify("窗口已吊销");
			}
			await load();
		});

	const content = (
		<>
			{!embedded && (
				<PageHead title="提权审批">
					{toggle}
					<RefreshButton busy={loading} onClick={() => void load()} />
				</PageHead>
			)}
			<div className="card table-card">
				{embedded && (
					<div className="card-head">
						<h2>提权申请</h2>
						<RefreshButton busy={loading} onClick={() => void load()} />
					</div>
				)}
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
									<Tooltip
										content={
											g.state === "pending" ? "未批准的申请到期作废" : undefined
										}
									>
										<span>{fmtTime(g.expires)}</span>
									</Tooltip>
								</td>
								<td>
									<span className="actions">
										{g.state === "pending" && (
											<button
												type="button"
												className="success"
												onClick={() => void act(g, "approve")}
											>
												批准
											</button>
										)}
										{(g.state === "pending" || g.state === "active") && (
											<button
												type="button"
												className="danger-outline"
												onClick={() => void act(g, "revoke")}
											>
												吊销
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{all === null && !isError && <SkeletonRows cols={9} rows={3} />}
						{all === null && isError && <EmptyRow cols={9} text="加载失败，请刷新重试" />}
						{all !== null && !all.length && (
							<EmptyRow cols={9} text="暂无 JIT 窗口" />
						)}
					</tbody>
				</table>
			</div>
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
