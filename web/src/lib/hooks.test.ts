import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { useBusy, useLatest } from "./hooks.ts";

describe("hooks", () => {
  it("useBusy ignores concurrent submissions while in flight", async () => {
    const { result } = renderHook(() => useBusy());
    let resolveFirst!: (v: string) => void;
    const firstFn = vi.fn(
      () =>
        new Promise<string>((resolve) => {
          resolveFirst = resolve;
        }),
    );
    const secondFn = vi.fn(async () => "second");

    let p1!: Promise<string | undefined>;
    let p2!: Promise<string | undefined>;
    act(() => {
      p1 = result.current[1](firstFn);
      p2 = result.current[1](secondFn);
    });

    expect(result.current[0]).toBe(true);
    expect(firstFn).toHaveBeenCalledTimes(1);
    expect(secondFn).not.toHaveBeenCalled();
    await expect(p2).resolves.toBeUndefined();

    await act(async () => {
      resolveFirst("done");
      await p1;
    });
    expect(result.current[0]).toBe(false);
    await expect(p1).resolves.toBe("done");
  });

  it("useLatest aborts prior request and discards stale result", async () => {
    const { result } = renderHook(() => useLatest());
    const signals: AbortSignal[] = [];
    let resolve1!: (v: string) => void;
    let resolve2!: (v: string) => void;

    let p1!: Promise<string | undefined>;
    let p2!: Promise<string | undefined>;
    act(() => {
      p1 = result.current[1]((signal) => {
        signals.push(signal);
        return new Promise<string>((resolve) => {
          resolve1 = resolve;
        });
      });
      p2 = result.current[1]((signal) => {
        signals.push(signal);
        return new Promise<string>((resolve) => {
          resolve2 = resolve;
        });
      });
    });

    expect(signals[0].aborted).toBe(true);
    expect(signals[1].aborted).toBe(false);

    await act(async () => {
      resolve1("stale");
      resolve2("fresh");
    });

    await expect(p1).resolves.toBeUndefined();
    await expect(p2).resolves.toBe("fresh");
    expect(result.current[0]).toBe(false);
  });
});
