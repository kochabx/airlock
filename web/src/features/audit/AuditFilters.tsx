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
	limit: string;
	hidePre: boolean;
	showAdvanced: boolean;
}

export type AuditFilterAction =
	| { type: "setField"; field: AuditField; value: string }
	| { type: "setWindow"; value: string }
	| { type: "setLimit"; value: string }
	| { type: "toggleHidePre" }
	| { type: "toggleAdvanced" }
	| { type: "reset" };

export const initialAuditFilterState: AuditFilterState = {
	query: { traceId: "", tool: "", subject: "", outcome: "", planId: "" },
	windowMin: "",
	limit: "50",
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
		case "setLimit":
			return { ...state, limit: action.value };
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
	onReset: () => void;
}) {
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
						onClick={() => onDispatch({ type: "toggleAdvanced" })}
					>
						{state.showAdvanced ? "收起筛选" : "高级筛选"}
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
				<div
					className="floating-card audit-filters"
					style={{ marginBottom: 16 }}
				>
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
					<label className="field narrow">
						<span>条数</span>
						<input
							type="number"
							min={1}
							max={500}
							value={state.limit}
							onChange={(e) =>
								onDispatch({ type: "setLimit", value: e.target.value })
							}
						/>
					</label>
					<div className="audit-filter-actions">
						<Tooltip
							content={
								state.hidePre ? "已隐藏事前记录（点击显示）" : "隐藏事前记录"
							}
						>
							<button
								type="button"
								className={
									state.hidePre
										? "audit-icon-toggle active"
										: "audit-icon-toggle"
								}
								aria-label="隐藏事前记录"
								aria-pressed={state.hidePre}
								onClick={() => onDispatch({ type: "toggleHidePre" })}
							>
								<Icon d={state.hidePre ? icons.eyeOff : icons.eye} />
							</button>
						</Tooltip>
						<button
							type="button"
							className="btn btn-ghost btn-mini"
							onClick={onReset}
						>
							重置
						</button>
					</div>
				</div>
			)}
		</form>
	);
}
