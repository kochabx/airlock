import {
	createContext,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
	type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import {
	ApiError,
	errorMessage,
	iamSignChallenge,
	isAbort,
	type IAMSignChallenge,
} from "../lib/api.ts";
import { copyText } from "../lib/format.ts";
import { Icon, icons, OTPInput, useShake } from "./ui.tsx";

interface Toast {
	id: number;
	message: string;
	title: string;
	error: boolean;
}

interface Feedback {
	notify: (message: string, title?: string) => void;
	fail: (err: unknown) => void;
	// guard runs an action and reports its error as a toast.
	guard: <T>(f: () => Promise<T>) => Promise<T | undefined>;
	confirm: (
		title: string,
		description: string,
		action: string,
	) => Promise<boolean>;
	// askTOTP asks for the user's TOTP at the moment of a decision. submit runs
	// with the code; a wrong code keeps the dialog open for another try, any
	// other error closes it and is rethrown. It resolves with submit's result
	// (true for an empty response), or null when cancelled.
	askTOTP: <T>(
		title: string,
		description: string,
		submit: (code: string) => Promise<T>,
		action?: string,
	) => Promise<T | true | null>;
	askIAMSign: (challenge: IAMSignChallenge) => Promise<string | null>;
	withIAMSign: <T>(
		fn: (iamSignature?: string) => Promise<T>,
	) => Promise<T | null>;
	copy: (text: string) => Promise<void>;
}

const FeedbackContext = createContext<Feedback | null>(null);

export function useFeedback(): Feedback {
	const f = useContext(FeedbackContext);
	if (!f) throw new Error("FeedbackProvider missing");
	return f;
}

interface ConfirmState {
	title: string;
	description: string;
	action: string;
	resolve: (ok: boolean) => void;
}

interface TOTPState {
	id: number;
	title: string;
	description: string;
	action: string;
	submit: (code: string) => Promise<unknown>;
	resolve: (v: unknown) => void;
	reject: (err: unknown) => void;
}

type FormField = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

function fieldMessage(field: FormField): string {
	const label = field.getAttribute("aria-label") || field.labels?.[0]?.textContent?.trim();
	const name = label ? `「${label}」` : "此字段";
	const validity = field.validity;
	if (validity.valueMissing) return `请填写${name}`;
	if (validity.tooShort) return `${name}至少需要 ${field.getAttribute("minlength")} 个字符`;
	if (validity.tooLong) return `${name}最多允许 ${field.getAttribute("maxlength")} 个字符`;
	if (validity.rangeUnderflow) return `${name}不能小于 ${field.getAttribute("min")}`;
	if (validity.rangeOverflow) return `${name}不能大于 ${field.getAttribute("max")}`;
	if (validity.customError) return field.validationMessage;
	return `请检查${name}的格式`;
}

export function FeedbackProvider({ children }: { children: ReactNode }) {
	const [toast, setToast] = useState<Toast | null>(null);
	const [confirmState, setConfirm] = useState<ConfirmState | null>(null);
	const [totp, setTOTP] = useState<TOTPState | null>(null);
	const seq = useRef(0);

	// Success notices close themselves after 4 s; errors stay until
	// dismissed or replaced.
	useEffect(() => {
		if (!toast || toast.error) return;
		const id = window.setTimeout(() => setToast(null), 4000);
		return () => window.clearTimeout(id);
	}, [toast]);

	const notify = useCallback((message: string, title = "") => {
		setToast({ id: ++seq.current, message, title, error: false });
	}, []);
	const fail = useCallback((err: unknown) => {
		setToast({
			id: ++seq.current,
			message: errorMessage(err),
			title: "操作失败",
			error: true,
		});
	}, []);
	useEffect(() => {
		let reported = false;
		const onInvalid = (event: Event) => {
			const field = event.target;
			if (
				!(field instanceof HTMLInputElement) &&
				!(field instanceof HTMLSelectElement) &&
				!(field instanceof HTMLTextAreaElement)
			) return;
			event.preventDefault();
			// The browser dispatches one event per invalid field in a submit.
			if (reported) return;
			reported = true;
			queueMicrotask(() => { reported = false; });
			field.closest("details")?.setAttribute("open", "");
			field.focus();
			setToast({
				id: ++seq.current,
				message: fieldMessage(field),
				title: "请检查表单",
				error: true,
			});
		};
		document.addEventListener("invalid", onInvalid, true);
		return () => document.removeEventListener("invalid", onInvalid, true);
	}, []);
	const guard = useCallback(
		async <T,>(f: () => Promise<T>) => {
			try {
				setToast((t) => (t?.error ? null : t)); // a retry clears the last error
				return await f();
			} catch (err) {
				// A superseded load was aborted on purpose: nothing failed.
				if (!isAbort(err)) fail(err);
				return undefined;
			}
		},
		[fail],
	);
	// One dialog of each kind is open at a time; a newer request settles the
	// one it replaces (as cancelled), so no caller waits forever.
	const openConfirm = useRef<ConfirmState | null>(null);
	const openTOTP = useRef<TOTPState | null>(null);
	const totpSeq = useRef(0);
	const [iamSign, setIAMSign] = useState<{
		id: number;
		challenge: IAMSignChallenge;
		resolve: (sig: string | null) => void;
	} | null>(null);
	const openIAMSign = useRef<typeof iamSign>(null);
	const iamSignSeq = useRef(0);
	const confirm = useCallback(
		(title: string, description: string, action: string) =>
			new Promise<boolean>((resolve) => {
				openConfirm.current?.resolve(false);
				const next = { title, description, action, resolve };
				openConfirm.current = next;
				setConfirm(next);
			}),
		[],
	);
	const askTOTP = useCallback(
		<T,>(
			title: string,
			description: string,
			submit: (code: string) => Promise<T>,
			action = "批准",
		) =>
			new Promise<T | true | null>((resolve, reject) => {
				openTOTP.current?.resolve(null);
				const next = {
					id: ++totpSeq.current,
					title,
					description,
					action,
					submit,
					resolve: resolve as (v: unknown) => void,
					reject,
				};
				openTOTP.current = next;
				setTOTP(next);
			}),
		[],
	);
	const copy = useCallback(
		async (text: string) => {
			try {
				await copyText(text);
				notify("已复制");
			} catch (err) {
				fail(err);
			}
		},
		[notify, fail],
	);
	const askIAMSign = useCallback(
		(challenge: IAMSignChallenge) =>
			new Promise<string | null>((resolve) => {
				openIAMSign.current?.resolve(null);
				const next = {
					id: ++iamSignSeq.current,
					challenge,
					resolve,
				};
				openIAMSign.current = next;
				setIAMSign(next);
			}),
		[],
	);
	const withIAMSign = useCallback(
		async <T,>(fn: (iamSignature?: string) => Promise<T>): Promise<T | null> => {
			try {
				return await fn();
			} catch (err) {
				const challenge = iamSignChallenge(err);
				if (!challenge) throw err;
				const sig = await askIAMSign(challenge);
				if (!sig) return null;
				return await fn(sig);
			}
		},
		[askIAMSign],
	);

	const value = useMemo<Feedback>(
		() => ({ notify, fail, guard, confirm, askTOTP, askIAMSign, withIAMSign, copy }),
		[notify, fail, guard, confirm, askTOTP, askIAMSign, withIAMSign, copy],
	);
	return (
		<FeedbackContext.Provider value={value}>
			{children}
			{toast && createPortal(
				<div
					id="notice"
					key={toast.id}
					className={"toast" + (toast.error ? " error" : " timed")}
					role={toast.error ? "alert" : "status"}
					aria-live="polite"
				>
					<span className="toast-icon" aria-hidden="true">
						<Icon d={toast.error ? icons.alert : icons.check} />
					</span>
					<span className="toast-body">
						<b>{toast.title}</b>
						<span>{toast.message}</span>
					</span>
					<button
						className="toast-close ghost"
						type="button"
						aria-label="关闭"
						onClick={() => setToast(null)}
					>
						<Icon d={icons.close} />
					</button>
					<span className="toast-life" aria-hidden="true" />
				</div>,
				document.activeElement?.closest("dialog[open]") ??
					Array.from(document.querySelectorAll("dialog[open]")).at(-1) ??
					document.body,
			)}
			{confirmState && (
				<ConfirmDialog
					state={confirmState}
					onClose={(ok) => {
						confirmState.resolve(ok);
						if (openConfirm.current === confirmState)
							openConfirm.current = null;
						setConfirm(null);
					}}
				/>
			)}
			{totp && (
				<TOTPDialog
					key={totp.id}
					state={totp}
					onDone={() => {
						if (openTOTP.current === totp) openTOTP.current = null;
						setTOTP(null);
					}}
				/>
			)}
			{iamSign && (
				<IAMSignDialog
					key={iamSign.id}
					challenge={iamSign.challenge}
					onCopy={copy}
					onClose={(sig) => {
						iamSign.resolve(sig);
						if (openIAMSign.current === iamSign) openIAMSign.current = null;
						setIAMSign(null);
					}}
				/>
			)}
		</FeedbackContext.Provider>
	);
}

function useModal(ref: React.RefObject<HTMLDialogElement | null>) {
	useEffect(() => {
		const dialog = ref.current;
		if (dialog && !dialog.open) dialog.showModal();
		return () => dialog?.close();
	}, [ref]);
}

function ConfirmDialog({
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

function TOTPDialog({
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
	const [busy, setBusy] = useState(false);
	const [attempt, setAttempt] = useState(0);
	const [shake, replay] = useShake();
	const finish = (value: unknown, err?: unknown) => {
		onDone();
		if (err) state.reject(err);
		else state.resolve(value);
	};
	const submit = async (value = code) => {
		if (busy) return;
		if (!/^[0-9]{6}$/.test(value)) {
			setError("请输入 6 位数字验证码");
			replay();
			return;
		}
		setBusy(true);
		try {
			finish((await state.submit(value)) ?? true); // an empty 204 still means done
		} catch (err) {
			setBusy(false);
			if (err instanceof ApiError && err.code === "totp_invalid") {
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
				if (!busy) finish(null);
			}}
		>
			<form
				noValidate
				onSubmit={(e) => {
					e.preventDefault();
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
						onClick={() => finish(null)}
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

function IAMSignDialog({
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
					<p className="iam-sign-desc">{challenge.summary || "该高危 IAM 变更需要服务器管理员签名确认。"}</p>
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
