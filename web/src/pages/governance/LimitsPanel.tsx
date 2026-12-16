import { useFeedback } from "../../components/feedback.tsx";
import type { LimitsConfig } from "../../lib/governance.ts";
import { ExamplePopover } from "../../components/ExamplePopover.tsx";

const dimensions = [
	{
		name: "perPrincipal",
		label: "单主体速率（次/秒）",
		desc: "单用户每秒最大调用次数",
	},
	{
		name: "perTenant",
		label: "单租户速率（次/秒）",
		desc: "单租户每秒最大调用次数",
	},
	{
		name: "global",
		label: "全局速率（次/秒）",
		desc: "网关全局每秒最大调用次数",
	},
	{
		name: "maxCallsPerSession",
		label: "单会话最大调用",
		desc: "单次会话累计调用上限",
	},
	{
		name: "repeatFailureLimit",
		label: "重复失败阈值",
		desc: "连续失败触发熔断的次数阈值",
		max: 100,
	},
] as const;

const example: LimitsConfig = {
	perPrincipal: 30,
	perTenant: 120,
	global: 600,
	maxCallsPerSession: 200,
	repeatFailureLimit: 3,
	loopGuard: true,
};
const exampleJSON = JSON.stringify(example, null, 2);

export function LimitsPanel({
	limits,
	setLimits,
	saveLimits,
	readOnly,
	busy,
}: {
	limits: LimitsConfig;
	setLimits: (limits: LimitsConfig) => void;
	saveLimits: () => void;
	readOnly: boolean;
	busy: boolean;
}) {
	const { copy } = useFeedback();
	return (
		<div className="card">
			<div className="card-head">
				<h2>限流与循环防护</h2>
				<ExamplePopover
					title="限流与循环防护示例"
					fields={[
						...dimensions,
						{ name: "loopGuard", desc: "是否开启死循环/重复调用自动阻断" },
					]}
					code={exampleJSON}
					tip="0 或留空表示不限制该维度。"
					onCopy={() => copy(exampleJSON)}
					onApply={readOnly ? undefined : () => setLimits(example)}
				/>
			</div>
			<div className="form-grid">
				{dimensions.map((dimension) => (
					<label className="field" key={dimension.name}>
						{dimension.label}
						<input
							type="number"
							min={0}
							max={"max" in dimension ? dimension.max : undefined}
							readOnly={readOnly}
							value={limits[dimension.name] ?? 0}
							onChange={(event) =>
								setLimits({
									...limits,
									[dimension.name]: Number(event.target.value),
								})
							}
						/>
					</label>
				))}
				<label className="choice toggle">
					<input
						type="checkbox"
						checked={Boolean(limits.loopGuard)}
						disabled={readOnly}
						onChange={(event) =>
							setLimits({ ...limits, loopGuard: event.target.checked })
						}
					/>
					启用语义循环检测
				</label>
			</div>
			<div className="card-foot">
				<button type="button" disabled={readOnly || busy} onClick={saveLimits}>
					保存
				</button>
			</div>
		</div>
	);
}
