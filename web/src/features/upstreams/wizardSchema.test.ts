import { expect, it } from "vitest";
import { emptyDraft } from "@/features/upstreams/upstreams.ts";
import {
	buildWizardSubmission,
	validateWizardDraft,
} from "@/features/upstreams/wizardSchema.ts";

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

it("computes secret-delete diff and store references for HTTP and stdio submissions", () => {
	const res = buildWizardSubmission({
		draft: {
			...emptyDraft(),
			name: "api",
			transport: "http",
			endpoint: "https://api.example.com/mcp",
		},
		envRows: [],
		mountRows: [],
		secretEnvRows: [],
		initialStoreKeys: ["old_key"],
		httpAuthMode: "ref",
		httpStoreKey: "token",
		httpSecretValue: "",
		httpExternalRef: "env:API_TOKEN",
		httpHasSaved: true,
	});
	expect(res).toMatchObject({
		ok: true,
		upstreamName: "api",
		secretDeletes: ["token", "old_key"],
	});
	if (res.ok) {
		expect(res.submitDraft.secretRef).toBe("env:API_TOKEN");
	}
});
