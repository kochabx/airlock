import {
	useEffect,
	useRef,
	useState,
	type FormEvent,
	type ReactNode,
} from "react";
import { errorMessage, get, post } from "../lib/api.ts";
import { useSession } from "../lib/session.tsx";
import type { Me } from "../lib/types.ts";
import { Logo, Wordmark } from "./Logo.tsx";
import { OTPInput, useShake } from "./ui.tsx";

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

// SignIn walks a signed-out visitor through setup, password, password
// change, TOTP enrollment and TOTP verification, as /ui/auth/me directs.
export function SignIn({ pending }: { pending: Me | null }) {
	const { refresh } = useSession();
	const [methods, setMethods] = useState<Methods | null>(null);
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const [enroll, setEnroll] = useState<Enrollment | null>(null);
	const [code, setCode] = useState("");
	const [attempt, setAttempt] = useState(0);
	const [shake, replay] = useShake();
	const step: Step | null =
		pending?.next ?? (methods ? (methods.setup ? "setup" : "login") : null);

	useEffect(() => {
		if (pending?.next) return;
		get<Methods>("/ui/auth/methods")
			.then(setMethods)
			.catch((err) => setError(errorMessage(err)));
	}, [pending]);
	// One enrollment request per step: StrictMode runs effects twice, and a
	// second request racing the first could show one key while the session
	// keeps the other. Every run shares the one request (the gateway also
	// re-offers the session's key).
	const enrollRequest = useRef<Promise<Enrollment> | null>(null);
	useEffect(() => {
		if (step !== "enroll_totp" || enroll) return;
		if (!enrollRequest.current) {
			const request = post<Enrollment>("/ui/auth/totp/enroll");
			enrollRequest.current = request;
			request.catch(() => {
				if (enrollRequest.current === request) enrollRequest.current = null; // allow a retry
			});
		}
		let live = true;
		enrollRequest.current.then(
			(offer) => {
				if (live) setEnroll(offer);
			},
			(err: unknown) => {
				if (live) setError(errorMessage(err));
			},
		);
		return () => {
			live = false;
		};
	}, [step, enroll]);

	const send = async (endpoint: string, body: unknown) => {
		if (busy) return;
		setBusy(true);
		setError("");
		try {
			await post("/ui/auth/" + endpoint, body);
			await refresh();
		} catch (err) {
			setError(errorMessage(err));
			if (step === "totp" || step === "enroll_totp") {
				// A rejected code is spent; start over with empty boxes.
				setCode("");
				setAttempt((n) => n + 1);
				replay();
			}
		} finally {
			setBusy(false);
		}
	};
	const logout = async () => {
		await post("/ui/auth/logout").catch(() => undefined);
		location.reload();
	};
	const submitCode = (value = code) => {
		if (!/^[0-9]{6}$/.test(value)) {
			setError("请输入 6 位数字验证码");
			replay();
			return;
		}
		void send("totp", { code: value });
	};

	if (!step) return <div className="auth" aria-busy="true" />;
	return (
		<div id="auth" className="auth">
			<div className="auth-card">
				<div className="auth-brand">
					<Logo />
					<Wordmark />
				</div>
				<h1>{titles[step]}</h1>
				{error && (
					<p className="auth-error" role="alert">
						{error}
					</p>
				)}
				{step === "setup" && (
					<SetupForm
						busy={busy}
						onSubmit={(b) => send("setup", b)}
						onError={setError}
					/>
				)}
				{step === "login" && (
					<LoginForm
						busy={busy}
						sso={Boolean(methods?.sso)}
						onSubmit={(b) => send("password", b)}
						onError={setError}
					/>
				)}
				{step === "change_password" && (
					<ChangeForm
						busy={busy}
						onSubmit={(b) => send("password/change", b)}
						onError={setError}
					/>
				)}
				{step === "enroll_totp" && enroll && (
					<div className="form-stack">
						<div className="enroll">
							<img src={enroll.qr} alt="TOTP 二维码" width={176} height={176} />
							<div className="enroll-text">
								<p>用验证器 App 扫描二维码，或手动输入密钥：</p>
								<code className="enroll-secret">{enroll.secret}</code>
								<p>
									账户 <b>{enroll.account}</b>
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
								key={attempt}
								className={"auth-otp-boxes" + shake}
								autoFocus
								disabled={busy}
								onChange={setCode}
								onComplete={submitCode}
								onEnter={() => submitCode()}
							/>
						</div>
						<button type="submit" className="lg" disabled={busy}>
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

function PasswordField({
	label,
	value,
	onChange,
	autoComplete,
	placeholder,
	minLength,
	maxLength,
}: {
	label: string;
	value: string;
	onChange: (v: string) => void;
	autoComplete: string;
	placeholder: string;
	minLength?: number;
	maxLength: number;
}) {
	const [show, setShow] = useState(false);
	return (
		<label className="field">
			{label}{" "}
			<span className="input-wrap">
				<input
					type={show ? "text" : "password"}
					autoComplete={autoComplete}
					minLength={minLength}
					maxLength={maxLength}
					placeholder={placeholder}
					required
					value={value}
					onChange={(e) => onChange(e.target.value)}
				/>
				<button
					type="button"
					className={"pw-toggle" + (show ? " on" : "")}
					aria-label={show ? "隐藏密码" : "显示密码"}
					tabIndex={-1}
					onClick={() => setShow(!show)}
				>
					<svg viewBox="0 0 24 24" aria-hidden="true">
						<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" />
						<circle cx="12" cy="12" r="3" />
					</svg>
				</button>
			</span>
		</label>
	);
}

function Form({
	busy,
	onSubmit,
	children,
	action,
}: {
	busy: boolean;
	onSubmit: () => void;
	children: ReactNode;
	action: string;
}) {
	return (
		<form
			className="form-stack"
			noValidate
			onSubmit={(e: FormEvent) => {
				e.preventDefault();
				onSubmit();
			}}
		>
			{children}
			<button type="submit" className="lg" disabled={busy}>
				{action}
			</button>
		</form>
	);
}

function SetupForm({
	busy,
	onSubmit,
	onError,
}: {
	busy: boolean;
	onSubmit: (b: unknown) => void;
	onError: (m: string) => void;
}) {
	const [token, setToken] = useState("");
	const [username, setUsername] = useState("");
	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	return (
		<Form
			busy={busy}
			action="创建管理员"
			onSubmit={() => {
				if (!token.trim()) return onError("请输入初始化令牌");
				if (!username.trim()) return onError("请输入管理员用户名");
				if (password.length < 10) return onError("密码至少需要 10 个字符");
				if (password !== confirm) return onError("两次密码不一致");
				onSubmit({
					token: token.trim(),
					username: username.trim(),
					password,
				});
			}}
		>
			<label className="field">
				初始化令牌{" "}
				<input
					autoComplete="off"
					spellCheck={false}
					placeholder="见网关启动日志 setupToken"
					required
					value={token}
					onChange={(e) => setToken(e.target.value)}
				/>
			</label>
			<label className="field">
				管理员用户名{" "}
				<input
					autoComplete="username"
					maxLength={128}
					placeholder="admin"
					required
					value={username}
					onChange={(e) => setUsername(e.target.value)}
				/>
			</label>
			<PasswordField
				label="密码"
				value={password}
				onChange={setPassword}
				autoComplete="new-password"
				placeholder="至少 10 位"
				minLength={10}
				maxLength={72}
			/>
			<PasswordField
				label="确认密码"
				value={confirm}
				onChange={setConfirm}
				autoComplete="new-password"
				placeholder="再次输入密码"
				minLength={10}
				maxLength={72}
			/>
		</Form>
	);
}

function LoginForm({
	busy,
	sso,
	onSubmit,
	onError,
}: {
	busy: boolean;
	sso: boolean;
	onSubmit: (b: unknown) => void;
	onError: (m: string) => void;
}) {
	const [username, setUsername] = useState("");
	const [password, setPassword] = useState("");
	return (
		<>
			<Form
				busy={busy}
				action="登录"
				onSubmit={() => {
					if (!username.trim()) return onError("请输入用户名");
					if (!password) return onError("请输入密码");
					onSubmit({ username: username.trim(), password });
				}}
			>
				<label className="field">
					用户名{" "}
					<input
						autoComplete="username"
						maxLength={128}
						placeholder="输入用户名"
						required
						value={username}
						onChange={(e) => setUsername(e.target.value)}
					/>
				</label>
				<PasswordField
					label="密码"
					value={password}
					onChange={setPassword}
					autoComplete="current-password"
					placeholder="输入密码"
					maxLength={256}
				/>
			</Form>
			{sso && (
				<div className="auth-sso">
					<span className="auth-or">或</span>
					<a className="button secondary lg" href="/ui/auth/login">
						使用 SSO 登录
					</a>
				</div>
			)}
		</>
	);
}

function ChangeForm({
	busy,
	onSubmit,
	onError,
}: {
	busy: boolean;
	onSubmit: (b: unknown) => void;
	onError: (m: string) => void;
}) {
	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	return (
		<Form
			busy={busy}
			action="设置密码"
			onSubmit={() => {
				if (password.length < 10) return onError("新密码至少需要 10 个字符");
				if (password !== confirm) return onError("两次密码不一致");
				onSubmit({ password });
			}}
		>
			<PasswordField
				label="新密码"
				value={password}
				onChange={setPassword}
				autoComplete="new-password"
				placeholder="至少 10 位"
				minLength={10}
				maxLength={72}
			/>
			<PasswordField
				label="确认新密码"
				value={confirm}
				onChange={setConfirm}
				autoComplete="new-password"
				placeholder="再次输入新密码"
				minLength={10}
				maxLength={72}
			/>
		</Form>
	);
}
