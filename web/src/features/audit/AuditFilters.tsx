import {
	type AuditField,
	auditFields,
	timeWindowOptions,
} from "@/features/audit/auditUtils.tsx";
import { SuggestInput, type SuggestOption } from "@/shared/ui/SuggestInput.tsx";
import { Icon, icons, Select, Tooltip } from "@/shared/ui/ui.tsx";

export interface AuditFilterState {
	query: Record<AuditField, string>;
	windowMin: string;
	hidePre: boolean;
	showAdvanced: boolean;
}

export type AuditFilterAction =
	| { type: "setField"; field: AuditField; value: string }
	| { type: "setWindow"; value: string }
	| { type: "toggleHidePre" }
	| { type: "toggleAdvanced" }
	| { type: "reset" };

export const initialAuditFilterState: AuditFilterState = {
	query: { traceId: "", tool: "", subject: "", outcome: "", planId: "" },
	windowMin: "",
	hidePre: true,
	showAdvanced: false,
};

export function auditFilterReducer(
	state: AuditFilterState,
	action: AuditFilterAction,
): AuditFilterState {
	switch (action.type) {
		case "setField":
			return {
				...state,
				query: { ...state.query, [action.field]: action.value },
			};
		case "setWindow":
			return { ...state, windowMin: action.value };
		case "toggleHidePre":
			return { ...state, hidePre: !state.hidePre };
		case "toggleAdvanced":
			return { ...state, showAdvanced: !state.showAdvanced };
		case "reset":
			return {
				...initialAuditFilterState,
				showAdvanced: state.showAdvanced,
			};
	}
}

export function AuditFilters({
	state,
	suggestions,
	busy,
	onDispatch,
	onSearch,
	onToggleHidePre,
	onReset,
}: {
	state: AuditFilterState;
	suggestions: Record<AuditField, SuggestOption[]>;
	busy: boolean;
	onDispatch: (a: AuditFilterAction) => void;
	onSearch: (
		override?: Partial<Record<AuditField, string>>,
		overrideWindow?: string,
	) => void;
	onToggleHidePre: (nextHidePre: boolean) => void;
	onReset: () => void;
}) {
	const activeAdvancedCount = auditFields.filter(
		([key]) => key !== "tool" && state.query[key].trim() !== "",
	).length;

	return (
		<form
			noValidate
			onSubmit={(e) => {
				e.preventDefault();
				onSearch();
			}}
		>
			<div className="audit-command-bar">
				<div className="audit-search-group">
					<Icon d={icons.search} className="audit-search-icon" />
					<SuggestInput
						id="audit-tool"
						placeholder="k8s.pods_list"
						maxLength={128}
						value={state.query.tool}
						suggestions={suggestions.tool}
						onChange={(value) =>
							onDispatch({ type: "setField", field: "tool", value })
						}
					/>
				</div>
				<div className="audit-bar-right">
					<div className="audit-time-select">
						<Select
							label="时间范围"
							value={state.windowMin}
							options={timeWindowOptions}
							onChange={(value) => {
								onDispatch({ type: "setWindow", value });
								onSearch(undefined, value);
							}}
						/>
					</div>
					<button
						type="button"
						className={"audit-adv-btn" + (state.showAdvanced ? " active" : "")}
						aria-expanded={state.showAdvanced}
						aria-label={
							activeAdvancedCount > 0
								? `${state.showAdvanced ? "收起筛选" : "高级筛选"}（已启用 ${activeAdvancedCount} 项）`
								: undefined
						}
						onClick={() => onDispatch({ type: "toggleAdvanced" })}
					>
						<span>{state.showAdvanced ? "收起筛选" : "高级筛选"}</span>
						{activeAdvancedCount > 0 && (
							<span className="audit-adv-count" aria-hidden="true">
								{activeAdvancedCount}
							</span>
						)}
					</button>
					<button
						type="submit"
						className="audit-search-submit"
						disabled={busy}
						aria-busy={busy}
					>
						检索
					</button>
				</div>
			</div>
			{state.showAdvanced && (
				<div className="floating-card audit-filters">
					{auditFields
						.filter(([key]) => key !== "tool")
						.map(([key, text, placeholder]) => (
							<div key={key} className="field">
								<label htmlFor={`audit-${key}`}>{text}</label>
								<SuggestInput
									id={`audit-${key}`}
									placeholder={placeholder}
									maxLength={128}
									value={state.query[key]}
									suggestions={suggestions[key]}
									onChange={(value) =>
										onDispatch({ type: "setField", field: key, value })
									}
								/>
							</div>
						))}
					<div className="audit-filters-actions">
						<Tooltip
							content={
								state.hidePre
									? "仅显示已产生执行结果的事件（点击同时显示待执行与意图记录）"
									: "当前包含待执行与操作意图记录（点击仅看执行结果）"
							}
						>
							<button
								type="button"
								className={
									"audit-pre-toggle" + (state.hidePre ? " active" : "")
								}
								aria-pressed={state.hidePre}
								onClick={() => {
									const next = !state.hidePre;
									onDispatch({ type: "toggleHidePre" });
									onToggleHidePre(next);
								}}
							>
								<Icon d={state.hidePre ? icons.ok : icons.eye} />
								<span>仅看执行结果</span>
							</button>
						</Tooltip>
						<button type="button" className="audit-reset-btn" onClick={onReset}>
							重置
						</button>
					</div>
				</div>
			)}
		</form>
	);
}
