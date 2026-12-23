import { expect, it } from "vitest";
import { emptyDraft } from "@/features/upstreams/upstreams.ts";
import { validateWizardDraft } from "@/features/upstreams/wizardSchema.ts";

it("requires HTTPS for stored and external upstream credentials before opening TOTP", () => {
	const draft = {
		...emptyDraft(),
		name: "strata",
		transport: "http" as const,
		endpoint: "http://strata.devops.svc:8080/mcp",
	};
	expect(validateWizardDraft(draft, false, true)).toMatchObject({
		tab: "basic",
		message: expect.stringContaining("HTTPS"),
	});
	expect(validateWizardDraft(draft, false, false)).toBeNull();
	expect(
		validateWizardDraft(
			{ ...draft, endpoint: "https://strata.devops.svc:8443/mcp" },
			false,
			true,
		),
	).toBeNull();
});
