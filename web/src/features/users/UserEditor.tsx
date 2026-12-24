import { useEffect, useRef, useState } from "react";
import { useSaveUserMutation } from "@/features/users/queries.ts";
import type { Editing, Kind } from "@/features/users/types.ts";
import { coreSystemRoles, list, systemRoleMeta } from "@/shared/lib/format.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { SuggestInput, type SuggestOption } from "@/shared/ui/SuggestInput.tsx";
import { TagInput } from "@/shared/ui/TagInput.tsx";
import { Choices, Tooltip } from "@/shared/ui/ui.tsx";

export function UserEditor({
	editing,
	self,
	onKind,
	onCancel,
	onSaved,
}: {
	editing: Editing;
	self: boolean;
	onKind: (k: Kind) => void;
	onCancel: () => void;
	onSaved: (password: string | undefined, kind: Kind) => Promise<void>;
}) {
	const { user, kind, options } = editing;
	const { fail } = useFeedback();
	const saveMutation = useSaveUserMutation();
	const busy = saveMutation.isPending;
	const service = kind === "service";
	const oidc = user?.source === "oidc";
	// "*" means no limit, the same as selecting nothing, so it is not a choice.

	const nextRowId = useRef(1);
	const initialScopeRows = () => {
		const rows: { id: number; key: string; value: string }[] = [];
		for (const [k, vals] of Object.entries(user?.scopes ?? {})) {
			const clean = vals.filter((v) => v && v !== "*");
			if (clean.length) {
				rows.push({
					id: nextRowId.current++,
					key: k,
					value: clean.join(", "),
				});
			}
		}
		return rows;
	};
	const [username, setUsername] = useState(user?.username ?? "");
	const [lark, setLark] = useState(user?.larkOpenId ?? "");
	const [disabled, setDisabled] = useState(Boolean(user?.disabled));
	const [systemRoles, setSystemRoles] = useState<string[]>(
		user?.systemRoles ?? [],
	);
	const [roles, setRoles] = useState(
		(user?.roles ?? []).filter((role) => role !== "*"),
	);

	const [scopeRows, setScopeRows] = useState(initialScopeRows);

	useEffect(() => {
		setUsername(user?.username ?? "");
		setLark(user?.larkOpenId ?? "");
		setDisabled(Boolean(user?.disabled));
		setSystemRoles(user?.systemRoles ?? []);
		setRoles((user?.roles ?? []).filter((role) => role !== "*"));
		const nextRows: { id: number; key: string; value: string }[] = [];
		for (const [k, vals] of Object.entries(user?.scopes ?? {})) {
			const clean = vals.filter((v) => v && v !== "*");
			if (clean.length) {
				nextRows.push({
					id: nextRowId.current++,
					key: k,
					value: clean.join(", "),
				});
			}
		}
		setScopeRows(nextRows);
	}, [user]);

	const toolChoices = [...new Set([...(options.roles ?? []), ...roles])];
	const noRoles = service && toolChoices.length === 0;
	const hasApprover = systemRoles.includes("approver");
	const permsLocked = oidc || self;
	const relevantScopeKeys = [
		...new Set([
			...roles.flatMap((r) => options.roleScopes?.[r] ?? []),
			...scopeRows.map((r) => r.key.trim()).filter(Boolean),
		]),
	].sort();

	const showScope = service || roles.length > 0 || scopeRows.length > 0;

	const addScopeRow = () => {
		const used = new Set(scopeRows.map((r) => r.key.trim()));
		const nextKey = relevantScopeKeys.find((k) => !used.has(k)) ?? "";
		setScopeRows((prev) => [
			...prev,
			{ id: nextRowId.current++, key: nextKey, value: "" },
		]);
	};
	const updateScopeRow = (
		id: number,
		patch: Partial<{ key: string; value: string }>,
	) => {
		setScopeRows((prev) =>
			prev.map((r) => (r.id === id ? { ...r, ...patch } : r)),
		);
	};
	const removeScopeRow = (id: number) => {
		setScopeRows((prev) => prev.filter((r) => r.id !== id));
	};

	const toggleStaff = (role: string, checked: boolean) => {
		if (permsLocked) return;
		setSystemRoles((prev) => {
			const next = checked
				? [...new Set([...prev, role])]
				: prev.filter((r) => r !== role);
			return role === "approver" && !checked
				? next.filter((r) => r !== "break-glass")
				: next;
		});
	};

	const save = async () => {
		if (!user && !username.trim()) {
			fail(new Error("请输入用户名"));
			return;
		}
		if (service && !roles.length) {
			fail(new Error("服务账户至少选择一个访问角色"));
			return;
		}
		const cleanScopes: Record<string, string[]> = {};
		for (const row of scopeRows) {
			const key = row.key.trim();
			const vals = list(row.value);
			if (!key && vals.length === 0) continue;
			if (!key) {
				fail(new Error("请填写作用域维度名"));
				return;
			}
			if (!/^[a-z][a-z0-9_-]{0,63}$/.test(key) || key === "upstream") {
				fail(
					new Error(
						"作用域维度名只能包含小写字母、数字、_、-，且不能为 upstream",
					),
				);
				return;
			}
			if (vals.length > 0) {
				cleanScopes[key] = [...new Set([...(cleanScopes[key] ?? []), ...vals])];
			}
		}
		const body = {
			kind,
			username: username.trim(),
			larkOpenId: lark.trim(),
			disabled,
			systemRoles: service ? [] : systemRoles,
			roles,
			scopes: cleanScopes,
		};
		const result = await saveMutation
			.mutateAsync({ editingUsername: user?.username, body })
			.catch(() => undefined);
		if (result === undefined || typeof result === "symbol") return;
		await onSaved(result?.password, kind);
	};

	return (
		<div className="card">
			<div className="card-head">
				<h2>
					{user
						? "编辑" + (service ? "服务账户" : "用户")
						: service
							? "新建服务账户"
							: "新建用户"}
				</h2>
				<button type="button" className="ghost" onClick={onCancel}>
					取消
				</button>
			</div>
			<form
				id="user-form"
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					void save();
				}}
			>
				{!user && (
					<div className="field field-compact">
						账户类型
						<SegmentedSwitch
							label="账户类型"
							value={kind}
							className="segmented account-switch"
							options={[
								{ value: "user", label: "用户账户" },
								{ value: "service", label: "服务账户" },
							]}
							onChange={onKind}
						/>
					</div>
				)}
				<div className="form-grid">
					<label className="field">
						用户名{" "}
						<input
							maxLength={128}
							autoComplete="off"
							required
							disabled={Boolean(user)}
							value={username}
							onChange={(e) => setUsername(e.target.value)}
						/>
					</label>
					{!service && (
						<label className="field">
							Lark open_id{" "}
							<input
								maxLength={128}
								placeholder="ou_…（接收审批卡片）"
								value={lark}
								onChange={(e) => setLark(e.target.value)}
							/>
						</label>
					)}
				</div>
				{!service && (
					<div className="field choice-field">
						控制台角色
						<fieldset className="choices" aria-label="控制台角色">
							{coreSystemRoles.map((r) => {
								const meta = systemRoleMeta[r];
								return (
									<Tooltip
										key={r}
										content={
											<>
												<div className="tip-title">{meta.label}</div>
												<div className="tip-desc">{meta.desc}</div>
											</>
										}
									>
										<label className="choice">
											<input
												type="checkbox"
												checked={systemRoles.includes(r)}
												disabled={permsLocked}
												onChange={(e) => toggleStaff(r, e.target.checked)}
											/>
											<span className="mono">{r}</span>
										</label>
									</Tooltip>
								);
							})}
							<Tooltip
								content={
									<>
										<div className="tip-title">
											{systemRoleMeta["break-glass"].label}
										</div>
										<div className="tip-desc">
											{systemRoleMeta["break-glass"].desc}
											{!hasApprover ? "（需先选中 approver）" : ""}
										</div>
									</>
								}
							>
								<label className="choice">
									<input
										type="checkbox"
										checked={systemRoles.includes("break-glass")}
										disabled={permsLocked || !hasApprover}
										onChange={(e) =>
											toggleStaff("break-glass", e.target.checked)
										}
									/>
									<span className="mono">break-glass</span>
								</label>
							</Tooltip>
						</fieldset>
					</div>
				)}
				<div className="field choice-field">
					访问角色{" "}
					{toolChoices.length ? (
						<Choices
							label="访问角色"
							options={toolChoices}
							selected={roles}
							onChange={setRoles}
							disabled={permsLocked}
						/>
					) : (
						<span className="dim">暂无已配置的访问角色</span>
					)}
				</div>
				{showScope ? (
					(relevantScopeKeys.length > 0 || scopeRows.length > 0) && (
						<div className="field choice-field">
							作用域限制（不选即不限）
							{scopeRows.map((row) => {
								const key = row.key.trim();
								const knownVals = key ? (options.scopes?.[key] ?? []) : [];
								const keySuggestions: SuggestOption[] = [
									...new Set([
										...relevantScopeKeys,
										"namespace",
										"database",
										"cluster",
									]),
								].map((k) => ({ value: k }));
								return (
									<div key={row.id} className="inline-row scope-row">
										{permsLocked ? (
											<>
												<input
													className="scope-key"
													aria-label="作用域维度"
													maxLength={64}
													placeholder="维度（如 namespace / database）"
													value={row.key}
													disabled
												/>
												<input
													aria-label="作用域允许值"
													placeholder="允许的值"
													value={row.value}
													disabled
												/>
											</>
										) : (
											<>
												<div className="scope-key">
													<SuggestInput
														ariaLabel="作用域维度"
														maxLength={64}
														placeholder="维度（如 namespace / database）"
														value={row.key}
														suggestions={keySuggestions}
														onChange={(next) =>
															updateScopeRow(row.id, { key: next })
														}
													/>
												</div>
												<div className="scope-vals">
													<TagInput
														ariaLabel="作用域允许值"
														placeholder={
															knownVals.length
																? `回车添加（如 ${knownVals.slice(0, 2).join(", ")}）`
																: "回车添加允许值（如 orders, *）"
														}
														values={list(row.value)}
														onChange={(vals) =>
															updateScopeRow(row.id, {
																value: vals.join(", "),
															})
														}
													/>
												</div>
												<button
													type="button"
													className="danger-outline small"
													onClick={() => removeScopeRow(row.id)}
												>
													删除
												</button>
											</>
										)}
									</div>
								);
							})}
							{!permsLocked && (
								<div className="actions">
									<button
										type="button"
										className="secondary"
										onClick={addScopeRow}
									>
										+ 添加作用域
									</button>
								</div>
							)}
						</div>
					)
				) : (
					<p className="dim choice-field">
						勾选访问角色后，可按需配置该用户的访问范围。
					</p>
				)}
				<div className="form-grid choice-field">
					<label className="choice toggle">
						<input
							type="checkbox"
							checked={disabled}
							disabled={!user || self}
							onChange={(e) => setDisabled(e.target.checked)}
						/>
						<span>禁用</span>
					</label>
				</div>
				{noRoles && (
					<div className="callout warn">
						<b>还没有可分配的访问角色</b>
						<p>请在「角色管理」中创建业务角色，再分配给服务账户。</p>
					</div>
				)}
				{oidc && (
					<p className="callout">
						SSO 用户：角色、环境和作用域来自 oidc.groups，只能修改 Lark open_id
						和禁用状态。
					</p>
				)}
				<div className="card-foot">
					<button type="submit" disabled={noRoles || busy}>
						保存
					</button>
				</div>
			</form>
		</div>
	);
}
