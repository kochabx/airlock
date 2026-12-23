import { useState } from "react";
import { useIssueServiceTokenMutation } from "@/features/users/queries.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { ttlDayOptions } from "@/shared/ui/Tokens.tsx";
import { Secret, Select } from "@/shared/ui/ui.tsx";

export function ServiceTokenEditor({
	owner,
	onClose,
	onIssued,
}: {
	owner: string;
	onClose: () => void;
	onIssued: () => Promise<unknown>;
}) {
	const { fail, copy } = useFeedback();
	const [name, setName] = useState("");
	const [ttl, setTTL] = useState("90");
	const [secret, setSecret] = useState("");
	const issueMutation = useIssueServiceTokenMutation();
	const busy = issueMutation.isPending;

	const issue = async () => {
		if (!name.trim()) {
			fail(new Error("请输入令牌名称"));
			return;
		}
		setSecret("");
		const issued = await issueMutation
			.mutateAsync({ owner, name: name.trim(), ttlDays: Number(ttl) })
			.catch(() => undefined);
		if (!issued || typeof issued !== "object") return;
		setSecret(issued.secret);
		await onIssued();
	};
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
							placeholder="deploy-bot"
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
				<div className="form-actions">
					<button type="submit" disabled={busy}>
						签发
					</button>
				</div>
				{secret && (
					<Secret
						title="新令牌"
						note="只显示这一次；请保存并交给该服务使用。"
						value={secret}
						onCopy={(v) => void copy(v)}
					/>
				)}
			</form>
		</div>
	);
}
