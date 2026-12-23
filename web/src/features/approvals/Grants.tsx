import { useEffect, useState } from "react";
import {
	useRequestGrantMutation,
	useWithdrawGrantMutation,
} from "@/features/approvals/queries.ts";
import { API, get } from "@/shared/api/client.ts";
import {
	byNewest,
	fmtSeconds,
	fmtTime,
	formatScopes,
	list,
	shortID,
	ttlChoices,
} from "@/shared/lib/format.ts";
import type { Grant, GrantOptions } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import {
	Badge,
	Choices,
	EmptyRow,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "@/shared/ui/ui.tsx";

// JIT grants split into self-service (MyGrants in Account) and approver
// review (GrantReview in Approvals).

export function MyGrants() {
	const { fail } = useFeedback();
	const requestMutation = useRequestGrantMutation();
	const withdrawMutation = useWithdrawGrantMutation();
	const submitting = requestMutation.isPending || withdrawMutation.isPending;

	const [ttl, setTTL] = useState("");
	const [reason, setReason] = useState("");
	const [upstreams, setUpstreams] = useState<string[]>([]);
	const [scopeSelected, setScopeSelected] = useState<Record<string, string[]>>(
		{},
	);
	const [scopeText, setScopeText] = useState<Record<string, string>>({});

	const {
		data,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: [...queryKeys.grants, "mine"],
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

		const choices = ttlChoices(options.maxTtlSeconds);
		setTTL((t) =>
			choices.includes(Number(t))
				? t
				: String(choices.includes(3600) ? 3600 : choices[0]),
		);
	}, [options]);

	const scopeOpts = options?.scopes ?? {};
	const scopeEntries = Object.entries(scopeOpts);
	const noWriteTools = !options?.upstreams?.length;

	const request = async () => {
		const reqScopes: Record<string, string[]> = {};
		for (const [key, opt] of scopeEntries) {
			const vals = opt.open
				? list(scopeText[key] ?? "")
				: (scopeSelected[key] ?? []);
			if (vals.length) reqScopes[key] = vals;
		}
		const body = {
			scopes: reqScopes,
			upstreams,
			ttlSeconds: Number(ttl),
			reason: reason.trim(),
		};
		if (!Object.keys(reqScopes).length && !body.upstreams.length) {
			fail(
				new Error(
					scopeEntries.length
						? "至少选择一个 upstream 或作用域"
						: "至少选择一个 upstream",
				),
			);
			return;
		}
		if (!body.reason) {
			fail(new Error("请填写理由"));
			return;
		}
		const ok = await requestMutation
			.mutateAsync(body)
			.then(() => true)
			.catch(() => false);
		if (!ok) return;
		setReason("");
		await load();
	};

	const withdraw = async (g: Grant) => {
		const ok = await withdrawMutation
			.mutateAsync(g)
			.then(() => true)
			.catch(() => false);
		if (ok) await load();
	};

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
									: ""}
							</span>
							<button type="submit" disabled={noWriteTools || submitting}>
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

								<td>
									<Tags values={formatScopes(g.scopes, g.upstreams)} />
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
												disabled={submitting}
												onClick={() => void withdraw(g)}
											>
												撤回
											</button>
										)}
									</span>
								</td>
							</tr>
						))}
						{mine === null && !isError && <SkeletonRows cols={7} rows={3} />}
						{mine === null && isError && (
							<EmptyRow cols={7} text="加载失败，请刷新重试" />
						)}
						{mine !== null && !mine.length && (
							<EmptyRow cols={7} text="还没有申请过窗口" />
						)}
					</tbody>
				</table>
			</div>
		</>
	);
}

export { GrantReview } from "@/features/approvals/GrantReview.tsx";
