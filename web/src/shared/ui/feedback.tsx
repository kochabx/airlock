import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
} from "react";
import { createPortal } from "react-dom";
import {
	errorMessage,
	type IAMSignChallenge,
	iamSignChallenge,
	isAbort,
} from "@/shared/api/client.ts";
import { copyText } from "@/shared/lib/format.ts";
import {
	ConfirmDialog,
	type ConfirmState,
	IAMSignDialog,
	TOTPDialog,
	type TOTPState,
} from "@/shared/ui/feedback/dialogs.tsx";
import { Icon, icons } from "@/shared/ui/ui.tsx";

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

type FormField = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

function fieldMessage(field: FormField): string {
	const label =
		field.getAttribute("aria-label") || field.labels?.[0]?.textContent?.trim();
	const name = label ? `「${label}」` : "此字段";
	const validity = field.validity;
	if (validity.valueMissing) return `请填写${name}`;
	if (validity.tooShort)
		return `${name}至少需要 ${field.getAttribute("minlength")} 个字符`;
	if (validity.tooLong)
		return `${name}最多允许 ${field.getAttribute("maxlength")} 个字符`;
	if (validity.rangeUnderflow)
		return `${name}不能小于 ${field.getAttribute("min")}`;
	if (validity.rangeOverflow)
		return `${name}不能大于 ${field.getAttribute("max")}`;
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
			)
				return;
			event.preventDefault();
			// The browser dispatches one event per invalid field in a submit.
			if (reported) return;
			reported = true;
			queueMicrotask(() => {
				reported = false;
			});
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
		async <T,>(
			fn: (iamSignature?: string) => Promise<T>,
		): Promise<T | null> => {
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

	const [, setDialogTick] = useState(0);
	const toastTarget = (() => {
		if (!toast) return document.body;
		const activeDialog =
			document.activeElement?.closest("dialog[open]") ??
			Array.from(document.querySelectorAll("dialog[open]")).at(-1);
		return activeDialog ?? document.body;
	})();

	useEffect(() => {
		if (!toast || toastTarget === document.body) return;
		const refresh = () => setDialogTick((n) => n + 1);
		toastTarget.addEventListener("close", refresh);
		const observer = new MutationObserver(() => {
			if (!toastTarget.isConnected || !toastTarget.hasAttribute("open")) {
				refresh();
			}
		});
		observer.observe(toastTarget, {
			attributes: true,
			attributeFilter: ["open"],
		});
		if (toastTarget.parentElement) {
			observer.observe(toastTarget.parentElement, { childList: true });
		}
		return () => {
			toastTarget.removeEventListener("close", refresh);
			observer.disconnect();
		};
	}, [toast, toastTarget]);

	const value = useMemo<Feedback>(
		() => ({
			notify,
			fail,
			guard,
			confirm,
			askTOTP,
			askIAMSign,
			withIAMSign,
			copy,
		}),
		[notify, fail, guard, confirm, askTOTP, askIAMSign, withIAMSign, copy],
	);
	return (
		<FeedbackContext.Provider value={value}>
			{children}
			{toast &&
				createPortal(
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
					toastTarget,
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
