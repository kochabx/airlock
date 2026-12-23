import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter } from "react-router";
import { App } from "@/app/App.tsx";
import { SessionProvider } from "@/shared/lib/session.tsx";
import { queryClient } from "@/shared/query/client.ts";
import { ErrorBoundary } from "@/shared/ui/ErrorBoundary.tsx";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";
import "@/shared/styles/index.css";

// airlock management console. Every request goes to this gateway's own
// authenticated API with the session cookie; nothing is stored in the
// browser beyond a deep-linked plan ID in sessionStorage. All dynamic text
// is rendered by React; no HTML string is ever parsed.
const root = document.getElementById("root");
if (root) {
	createRoot(root).render(
		<StrictMode>
			<ErrorBoundary full>
				<QueryClientProvider client={queryClient}>
					<HashRouter>
						<SessionProvider>
							<FeedbackProvider>
								<App />
							</FeedbackProvider>
						</SessionProvider>
					</HashRouter>
				</QueryClientProvider>
			</ErrorBoundary>
		</StrictMode>,
	);
}
