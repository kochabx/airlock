import { expect, test, vi } from "vitest";
import { get } from "./api.ts";
import { getNotify, parseCSVList } from "./governance.ts";

vi.mock("./api.ts");

test("getNotify returns an empty list when no notification targets are configured", async () => {
	vi.mocked(get).mockResolvedValueOnce(null);
	await expect(getNotify()).resolves.toEqual([]);
});

test("parseCSVList splits and trims non-empty entries", () => {
	expect(parseCSVList(" a, b , ,c ")).toEqual(["a", "b", "c"]);
	expect(parseCSVList("")).toEqual([]);
});
