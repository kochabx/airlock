import { useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import {
	type Consent,
	parseAuthorize,
	safeRedirect,
} from "@/features/oauth/oauth.ts";
import { useOAuthConsentMutation } from "@/features/oauth/queries.ts";
import { API, errorMessage, get } from "@/shared/api/client.ts";
import { useMe } from "@/shared/lib/session.tsx";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { Logo, Wordmark } from "@/shared/ui/Logo.tsx";

// OAuth consent: an MCP client (Claude, Cursor…) asks to act as the
// signed-in user on /mcp. The user has already passed password or SSO and
// TOTP; allowing returns a one-time code to the client's redirect URI.

export function OAuthConsent() {
	const me = useMe();
	const { pathname, search, state } = useLocation();
	const navigate = useNavigate();
	const parsed = parseAuthorize(`#${pathname}${search}`);
	const [consent, setConsent] = useState<Consent | null>(null);
	const [error, setError] = useState(
		parsed ? "" : (state?.error ?? "授权请求无效"),
	);
	const decideMutation = useOAuthConsentMutation();
	const busy = decideMutation.isPending;

	const query = parsed?.query ?? "";
	const consentQuery = useConsoleQuery<{
		consent: Consent;
		redirectTo?: string;
	}>({
		queryKey: ["oauthConsent", query],
		enabled: Boolean(query),
		queryFn: ({ signal }) =>
			get<{ consent: Consent; redirectTo?: string }>(
				API.oauthConsent + "?" + query,
				{ signal },
			),
	});

	useEffect(() => {
		const res = consentQuery.data;
		if (!res) return;
		if (res.redirectTo && safeRedirect(res.redirectTo)) {
			// Leave no consent request in the address: going back must not
			// replay it.
			window.location.replace(res.redirectTo);
			return;
		}
		setConsent(res.consent);
	}, [consentQuery.data]);

	useEffect(() => {
		if (!consentQuery.error) return;
		const message = errorMessage(consentQuery.error);
		setError(message);
		void navigate("/oauth", { replace: true, state: { error: message } });
	}, [consentQuery.error, navigate]);

	const decide = async (approve: boolean) => {
		if (!parsed || busy) return;
		setError("");
		try {
			const res = await decideMutation.mutateAsync({
				request: parsed.request,
				approve,
			});
			if (typeof res !== "object" || !safeRedirect(res.redirectTo)) {
				throw new Error("客户端回调地址无效");
			}
			window.location.replace(res.redirectTo);
		} catch (err) {
			setError(errorMessage(err));
		}
	};

	return (
		<div className="auth" id="auth">
			<div className="auth-card wide">
				<div className="auth-brand">
					<Logo />
					<Wordmark />
				</div>
				<h1>授权 MCP 客户端</h1>
				{error && <p className="auth-error">{error}</p>}
				{consent && (
					<div className="form-stack">
						<p className="consent-lead">
							<b>{consent.clientName}</b> 请求以你的身份（<b>{me.subject}</b>
							）访问 airlock 的 MCP 工具。
						</p>
						<dl className="consent-facts">
							<dt>客户端</dt>
							<dd className="mono">
								{consent.clientKind === "cimd"
									? consent.clientId
									: consent.clientName + "（动态注册）"}
							</dd>
							<dt>回调地址</dt>
							<dd className="mono">{consent.redirectHost}</dd>
							<dt>访问资源</dt>
							<dd className="mono">{consent.resource}</dd>
							<dt>你的角色</dt>
							<dd>{(me.roles ?? []).join("、") || "—"}</dd>
						</dl>
						<p className="consent-note">
							客户端只能调用你的角色可见的工具；写操作仍需审批。授权可在「我的账号」中随时撤销，账号被禁用、修改密码或重置验证器后立即失效。只授权你认识并正在使用的客户端。
						</p>
						<div className="consent-actions">
							<button
								type="button"
								className="ghost lg"
								disabled={busy}
								onClick={() => void decide(false)}
							>
								拒绝
							</button>
							<button
								type="submit"
								className="lg"
								disabled={busy}
								onClick={() => void decide(true)}
							>
								允许
							</button>
						</div>
					</div>
				)}
			</div>
		</div>
	);
}
