import { useState } from "react";
import { useFeedback } from "../../components/feedback.tsx";
import { ttlDayOptions } from "../../components/Tokens.tsx";
import { Secret, Select } from "../../components/ui.tsx";
import { API, post, resourcePath } from "../../lib/api.ts";
import { useBusy } from "../../lib/hooks.ts";

export function ServiceTokenEditor({
	owner,
	onClose,
	onIssued,
}: {
	owner: string;
	onClose: () => void;
	onIssued: () => Promise<unknown>;
}) {
	const { guard, notify, copy, withIAMSign } = useFeedback();
	const [name, setName] = useState("");
	const [ttl, setTTL] = useState("90");
	const [secret, setSecret] = useState("");
	const [busy, run] = useBusy();
	const issue = () =>
		run(() =>
			guard(async () => {
				if (!name.trim()) throw new Error("请输入令牌名称");
				setSecret("");
				const issued = await withIAMSign((iamSignature) =>
					post<{ secret: string }>(
						`${resourcePath(API.users, owner)}/tokens`,
						{ name: name.trim(), ttlDays: Number(ttl) },
						{ iamSignature },
					),
				);
				if (!issued) return;
				setSecret(issued.secret);
				await onIssued();
				notify("令牌已签发");
			}),
		);
	return (
		<div className="card">
			<div className="card-head">
				<h2>{"为 " + owner + " 签发令牌"}</h2>
				<button type="button" className="ghost" onClick={onClose}>
					关闭
				</button>
			</div>
			<form
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					void issue();
				}}
			>
				<div className="form-grid">
					<label className="field">
						令牌名称{" "}
						<input
							maxLength={64}
							required
							autoComplete="off"
							value={name}
							onChange={(e) => setName(e.target.value)}
						/>
					</label>
					<div className="field">
						有效期{" "}
						<Select
							label="有效期"
							value={ttl}
							options={ttlDayOptions}
							onChange={setTTL}
						/>
					</div>
				</div>
				<div className="card-foot">
					<button type="submit" disabled={busy}>
						签发
					</button>
				</div>
			</form>
			{secret && (
				<Secret
					note="令牌只显示这一次，请复制后保存到调用方。"
					value={secret}
					onCopy={(v) => void copy(v)}
				/>
			)}
		</div>
	);
}
