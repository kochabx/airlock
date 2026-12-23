import { type FormEvent, type ReactNode, useState } from "react";
import { AUTH } from "@/shared/api/client.ts";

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

export function SetupForm({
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

export function LoginForm({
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
					<a className="button secondary lg" href={AUTH.login}>
						使用 SSO 登录
					</a>
				</div>
			)}
		</>
	);
}

export function ChangeForm({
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
