import { useEffect, useReducer, useRef } from "react";
import {
	ChangeForm,
	LoginForm,
	SetupForm,
} from "@/features/auth/AuthForms.tsx";
import { AUTH, errorMessage, get, post } from "@/shared/api/client.ts";
import { logout, useSession } from "@/shared/lib/session.tsx";
import type { Me } from "@/shared/lib/types.ts";
import { Logo, Wordmark } from "@/shared/ui/Logo.tsx";
import { OTPInput, useShake } from "@/shared/ui/ui.tsx";

type Step = "setup" | "login" | "change_password" | "enroll_totp" | "totp";

const titles: Record<Step, string> = {
	setup: "初始化管理员",
	login: "登录",
	change_password: "设置新密码",
	enroll_totp: "绑定验证器",
	totp: "两步验证",
};

interface Methods {
	password: boolean;
	sso: boolean;
	setup: boolean;
}

interface Enrollment {
	qr: string;
	secret: string;
	account: string;
}

interface AuthState {
	methods: Methods | null;
	enroll: Enrollment | null;
	error: string;
	busy: boolean;
	code: string;
	attempt: number;
}

type AuthAction =
	| { type: "methods"; methods: Methods }
	| { type: "enroll"; enroll: Enrollment }
	| { type: "error"; message: string }
	| { type: "code"; code: string }
	| { type: "submitStart" }
	| { type: "submitEnd" }
	| { type: "resetOtp"; message: string };

const initialState: AuthState = {
	methods: null,
	enroll: null,
	error: "",
	busy: false,
	code: "",
	attempt: 0,
};

function authReducer(state: AuthState, action: AuthAction): AuthState {
	switch (action.type) {
		case "methods":
			return { ...state, methods: action.methods };
		case "enroll":
			return { ...state, enroll: action.enroll };
		case "error":
			return { ...state, error: action.message };
		case "code":
			return { ...state, code: action.code };
		case "submitStart":
			return { ...state, busy: true, error: "" };
		case "submitEnd":
			return { ...state, busy: false };
		case "resetOtp":
			return {
				...state,
				error: action.message,
				code: "",
				attempt: state.attempt + 1,
			};
	}
}

export function SignIn({ pending }: { pending: Me | null }) {
	const { refresh } = useSession();
	const [state, dispatch] = useReducer(authReducer, initialState);
	const [shake, replay] = useShake();
	const step: Step | null =
		pending?.next ??
		(state.methods ? (state.methods.setup ? "setup" : "login") : null);

	useEffect(() => {
		if (pending?.next) return;
		const controller = new AbortController();
		let live = true;
		get<Methods>(AUTH.methods, { signal: controller.signal })
			.then((methods) => {
				if (live) dispatch({ type: "methods", methods });
			})
			.catch((err) => {
				if (live && !controller.signal.aborted) {
					dispatch({ type: "error", message: errorMessage(err) });
				}
			});
		return () => {
			live = false;
			controller.abort();
		};
	}, [pending]);

	const enrollRequest = useRef<Promise<Enrollment> | null>(null);
	useEffect(() => {
		if (step !== "enroll_totp" || state.enroll) return;
		if (!enrollRequest.current) {
			const request = post<Enrollment>(AUTH.enrollTOTP);
			enrollRequest.current = request;
			request.catch(() => {
				if (enrollRequest.current === request) enrollRequest.current = null;
			});
		}
		let live = true;
		enrollRequest.current.then(
			(offer) => {
				if (live) dispatch({ type: "enroll", enroll: offer });
			},
			(err: unknown) => {
				if (live) dispatch({ type: "error", message: errorMessage(err) });
			},
		);
		return () => {
			live = false;
		};
	}, [step, state.enroll]);

	const send = async (endpoint: string, body: unknown) => {
		if (state.busy) return;
		dispatch({ type: "submitStart" });
		try {
			await post(endpoint, body);
			await refresh();
		} catch (err) {
			const message = errorMessage(err);
			if (step === "totp" || step === "enroll_totp") {
				dispatch({ type: "resetOtp", message });
				replay();
			} else {
				dispatch({ type: "error", message });
			}
		} finally {
			dispatch({ type: "submitEnd" });
		}
	};
	const submitCode = (value = state.code) => {
		if (!/^[0-9]{6}$/.test(value)) {
			dispatch({ type: "error", message: "请输入 6 位数字验证码" });
			replay();
			return;
		}
		void send(AUTH.totp, { code: value });
	};

	if (!step) {
		if (state.error) {
			return (
				<div id="auth" className="auth">
					<div className="auth-card">
						<div className="auth-brand">
							<Logo />
							<Wordmark />
						</div>
						<h1>登录异常</h1>
						<p className="auth-error" role="alert">
							{state.error}
						</p>
						<button
							className="primary"
							type="button"
							onClick={() => {
								dispatch({ type: "error", message: "" });
								get<Methods>(AUTH.methods)
									.then((methods) => dispatch({ type: "methods", methods }))
									.catch((err) =>
										dispatch({ type: "error", message: errorMessage(err) }),
									);
							}}
						>
							重试
						</button>
					</div>
				</div>
			);
		}
		return <div className="auth" aria-busy="true" />;
	}
	return (
		<div id="auth" className="auth">
			<div className="auth-card">
				<div className="auth-brand">
					<Logo />
					<Wordmark />
				</div>
				<h1>{titles[step]}</h1>
				{state.error && (
					<p className="auth-error" role="alert">
						{state.error}
					</p>
				)}
				{step === "setup" && (
					<SetupForm
						busy={state.busy}
						onSubmit={(b) => void send(AUTH.setup, b)}
						onError={(message) => dispatch({ type: "error", message })}
					/>
				)}
				{step === "login" && (
					<LoginForm
						busy={state.busy}
						sso={Boolean(state.methods?.sso)}
						onSubmit={(b) => void send(AUTH.password, b)}
						onError={(message) => dispatch({ type: "error", message })}
					/>
				)}
				{step === "change_password" && (
					<ChangeForm
						busy={state.busy}
						onSubmit={(b) => void send(AUTH.changePassword, b)}
						onError={(message) => dispatch({ type: "error", message })}
					/>
				)}
				{step === "enroll_totp" && state.enroll && (
					<div className="form-stack">
						<div className="enroll">
							<img
								src={state.enroll.qr}
								alt="TOTP 二维码"
								width={176}
								height={176}
							/>
							<div className="enroll-text">
								<p>用验证器 App 扫描二维码，或手动输入密钥：</p>
								<code className="enroll-secret">{state.enroll.secret}</code>
								<p>
									账户 <b>{state.enroll.account}</b>
								</p>
							</div>
						</div>
					</div>
				)}
				{(step === "totp" || step === "enroll_totp") && (
					<form
						className="form-stack"
						noValidate
						onSubmit={(e) => {
							e.preventDefault();
							submitCode();
						}}
					>
						<div className="field">
							6 位验证码
							<OTPInput
								key={state.attempt}
								className={"auth-otp-boxes" + shake}
								autoFocus
								disabled={state.busy}
								onChange={(code) => dispatch({ type: "code", code })}
								onComplete={submitCode}
								onEnter={() => submitCode()}
							/>
						</div>
						<button type="submit" className="lg" disabled={state.busy}>
							验证
						</button>
					</form>
				)}
				{pending?.next && (
					<button
						type="button"
						className="ghost auth-restart"
						onClick={() => void logout()}
					>
						换一个账号登录
					</button>
				)}
			</div>
		</div>
	);
}
