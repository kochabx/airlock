import { QueryClientContext, useMutation } from "@tanstack/react-query";
import { useContext, useEffect, useRef, useState } from "react";
import { ApiError, type IAMSignChallenge } from "@/shared/api/client.ts";
import { queryClient } from "@/shared/query/client.ts";
import { OTPInput, useShake } from "@/shared/ui/ui.tsx";

export interface ConfirmState {
	title: string;
	description: string;
	action: string;
	resolve: (ok: boolean) => void;
}

export interface TOTPState {
	id: number;
	title: string;
	description: string;
	action: string;
	submit: (code: string) => Promise<unknown>;
	resolve: (v: unknown) => void;
	reject: (err: unknown) => void;
}

function useModal(ref: React.RefObject<HTMLDialogElement | null>) {
	useEffect(() => {
		const dialog = ref.current;
		if (dialog && !dialog.open) dialog.showModal();
		return () => dialog?.close();
	}, [ref]);
}

export function ConfirmDialog({
	state,
	onClose,
}: {
	state: ConfirmState;
	onClose: (ok: boolean) => void;
}) {
	const ref = useRef<HTMLDialogElement>(null);
	useModal(ref);
	return (
		<dialog
			ref={ref}
			className="action-dialog"
			aria-labelledby="action-title"
			aria-describedby="action-description"
			onCancel={(e) => {
				e.preventDefault();
				onClose(false);
			}}
		>
			<form
				method="dialog"
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					const submitter = (e.nativeEvent as SubmitEvent)
						.submitter as HTMLButtonElement | null;
					onClose(submitter?.value === "confirm");
				}}
			>
				<h2 id="action-title">{state.title}</h2>
				<p id="action-description">{state.description}</p>
				<div className="card-foot">
					<button type="submit" value="cancel" className="secondary" autoFocus>
						取消
					</button>
					<button type="submit" value="confirm" className="danger">
						{state.action}
					</button>
				</div>
			</form>
		</dialog>
	);
}

function useTotpMutation(submit: TOTPState["submit"]) {
	const ctxClient = useContext(QueryClientContext);
	return useMutation(
		{ mutationFn: (code: string) => submit(code) },
		ctxClient ?? queryClient,
	);
}

export function TOTPDialog({
	state,
	onDone,
}: {
	state: TOTPState;
	onDone: () => void;
}) {
	const ref = useRef<HTMLDialogElement>(null);
	useModal(ref);
	const [code, setCode] = useState("");
	const [error, setError] = useState("");
	const { isPending: busy, mutateAsync } = useTotpMutation(state.submit);
	const submitting = useRef(false);
	const [attempt, setAttempt] = useState(0);
	const [shake, replay] = useShake();
	const finish = (value: unknown, err?: unknown) => {
		onDone();
		if (err) state.reject(err);
		else state.resolve(value);
	};
	const submit = async (value = code) => {
		if (submitting.current) return;
		if (!/^[0-9]{6}$/.test(value)) {
			setError("请输入 6 位数字验证码");
			replay();
			return;
		}
		submitting.current = true;
		setError("");
		try {
			finish((await mutateAsync(value)) ?? true);
		} catch (err) {
			if (
				err instanceof ApiError &&
				(err.code === "totp_invalid" || err.code === "totp_replayed")
			) {
				submitting.current = false;
				setError(err.message);
				setCode("");
				setAttempt((n) => n + 1);
				replay();
			} else finish(null, err);
		}
	};
	return (
		<dialog
			ref={ref}
			className="action-dialog totp-dialog"
			aria-labelledby="totp-title"
			onCancel={(e) => {
				e.preventDefault();
				if (!submitting.current) finish(null);
			}}
		>
			<form
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					e.stopPropagation();
					void submit();
				}}
			>
				<h2 id="totp-title">{state.title}</h2>
				{state.description && (
					<p className="totp-description">{state.description}</p>
				)}
				<div className="otp-head">
					<span className="section-label">TOTP 验证码</span>
				</div>
				<OTPInput
					key={attempt}
					className={shake.trim()}
					autoFocus
					disabled={busy}
					onChange={setCode}
					onComplete={(c) => void submit(c)}
					onEnter={() => void submit()}
				/>
				{error && (
					<p className="totp-error" role="alert">
						{error}
					</p>
				)}
				<div className="card-foot">
					<button
						type="button"
						className="secondary"
						disabled={busy}
						onClick={() => {
							if (!submitting.current) finish(null);
						}}
					>
						取消
					</button>
					<button type="submit" className="success" disabled={busy}>
						{state.action}
					</button>
				</div>
			</form>
		</dialog>
	);
}

export function IAMSignDialog({
	challenge,
	onCopy,
	onClose,
}: {
	challenge: IAMSignChallenge;
	onCopy: (text: string) => Promise<void>;
	onClose: (sig: string | null) => void;
}) {
	const ref = useRef<HTMLDialogElement>(null);
	useModal(ref);
	const [sig, setSig] = useState("");
	const expires = challenge.expiresAt
		? new Date(challenge.expiresAt).toLocaleString()
		: "";
	return (
		<dialog
			ref={ref}
			className="action-dialog iam-sign-dialog"
			aria-labelledby="iam-sign-title"
			onCancel={(e) => {
				e.preventDefault();
				onClose(null);
			}}
		>
			<form
				className="iam-sign-form"
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
					const trimmed = sig.trim();
					if (trimmed) onClose(trimmed);
				}}
			>
				<h2 id="iam-sign-title">需要服务器端 IAM 签名</h2>
				<div className="iam-sign-summary">
					<p className="iam-sign-desc">
						{challenge.summary || "该高危 IAM 变更需要服务器管理员签名确认。"}
					</p>
					{expires && <p className="iam-sign-expiry">有效期至：{expires}</p>}
				</div>
				<div className="field">
					<span>请在网关服务器执行以下命令</span>
					<div className="iam-sign-cmd">
						<code className="mono">{challenge.command}</code>
						<button
							type="button"
							className="secondary small"
							onClick={() => void onCopy(challenge.command)}
						>
							复制命令
						</button>
					</div>
				</div>
				<label className="field">
					粘贴服务器输出的签名令牌
					<input
						className="mono"
						placeholder="chg_... . ..."
						autoComplete="off"
						value={sig}
						onChange={(e) => setSig(e.target.value)}
					/>
				</label>
				<div className="card-foot">
					<button
						type="button"
						className="secondary"
						onClick={() => onClose(null)}
					>
						取消
					</button>
					<button type="submit" disabled={!sig.trim()}>
						提交签名
					</button>
				</div>
			</form>
		</dialog>
	);
}
