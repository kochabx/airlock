import { type QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { type RenderOptions, render } from "@testing-library/react";
import type { ReactElement, ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { PreferencesProvider } from "@/shared/lib/preferences.tsx";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

export interface ProviderRenderOptions extends Omit<RenderOptions, "wrapper"> {
	initialEntries?: string[];
	queryClient?: QueryClient;
}

function TestProviders({
	children,
	queryClient,
	initialEntries,
}: {
	children: ReactNode;
	queryClient: QueryClient;
	initialEntries: string[];
}) {
	return (
		<QueryClientProvider client={queryClient}>
			<PreferencesProvider>
				<MemoryRouter initialEntries={initialEntries}>
					<FeedbackProvider>{children}</FeedbackProvider>
				</MemoryRouter>
			</PreferencesProvider>
		</QueryClientProvider>
	);
}

export function renderWithProviders(
	ui: ReactElement,
	{
		initialEntries = ["/"],
		queryClient = createQueryClient(),
		...options
	}: ProviderRenderOptions = {},
) {
	return {
		queryClient,
		...render(
			<TestProviders queryClient={queryClient} initialEntries={initialEntries}>
				{ui}
			</TestProviders>,
			options,
		),
	};
}
