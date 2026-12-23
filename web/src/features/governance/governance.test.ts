import { expect, test, vi } from "vitest";
import { getNotify } from "@/features/governance/governance.ts";
import { get } from "@/shared/api/client.ts";

vi.mock("@/shared/api/client.ts");

test("getNotify returns an empty list when no notification targets are configured", async () => {
	vi.mocked(get).mockResolvedValueOnce(null);
	await expect(getNotify()).resolves.toEqual([]);
});
