import { describe, expect, it } from "vitest";
import { LiveCache } from "../lib/live";

/** A fetcher that counts requests per path and resolves when told to. */
function counter() {
  const calls = new Map<string, number>();
  return {
    calls,
    fetch: async (path: string) => {
      calls.set(path, (calls.get(path) ?? 0) + 1);
      await Promise.resolve();
      return { path, n: calls.get(path) };
    },
  };
}

describe("LiveCache (PERF-01: one request per path per tick)", () => {
  it("10 subscribers to one path cause one fetch per tick", async () => {
    const c = counter();
    const cache = new LiveCache(c.fetch);
    const seen: number[] = [];
    // Ten "tabs" or components asking for the same path.
    const unsubs = Array.from({ length: 10 }, () => cache.subscribe("/actions?status=pending_approval", () => seen.push(1)));
    await cache.refreshAll(); // the initial load is shared with this tick
    expect(c.calls.get("/actions?status=pending_approval")).toBe(1);

    await cache.refreshAll();
    await cache.refreshAll();
    expect(c.calls.get("/actions?status=pending_approval")).toBe(3);
    // Every subscriber sees the same data.
    expect(cache.get<{ n: number }>("/actions?status=pending_approval").data?.n).toBe(3);
    unsubs.forEach((u) => u());
  });

  it("only paths someone is watching are fetched, once each", async () => {
    const c = counter();
    const cache = new LiveCache(c.fetch);
    const a = cache.subscribe("/channels", () => {});
    cache.subscribe("/channels", () => {});
    cache.subscribe("/incidents", () => {});
    await cache.refreshAll();
    expect(Object.fromEntries(c.calls)).toEqual({ "/channels": 1, "/incidents": 1 });
    a();
    await cache.refreshAll();
    expect(c.calls.get("/channels")).toBe(2); // one subscriber left
  });

  it("drops a path when the last subscriber leaves", async () => {
    const c = counter();
    const cache = new LiveCache(c.fetch);
    const u = cache.subscribe("/me", () => {});
    await cache.refreshAll();
    u();
    expect(cache.paths).toEqual([]);
    await cache.refreshAll();
    expect(c.calls.get("/me")).toBe(1);
  });

  it("keeps the last good data when a refresh fails", async () => {
    let fail = false;
    const cache = new LiveCache(async () => {
      if (fail) throw new Error("down");
      return { ok: true };
    });
    cache.subscribe("/me", () => {});
    await cache.refreshAll();
    fail = true;
    await cache.refreshAll();
    const s = cache.get<{ ok: boolean }>("/me");
    expect(s.data).toEqual({ ok: true });
    expect((s.error as Error).message).toBe("down");
  });
});

describe("LiveCache health (the live dot)", () => {
  /** A fetcher whose responses the test hands out one at a time. */
  function controlled() {
    const waiting: { path: string; resolve: (v: unknown) => void; reject: (e: unknown) => void }[] = [];
    const fetch = (path: string) => new Promise<unknown>((resolve, reject) => waiting.push({ path, resolve, reject }));
    const next = (path: string) => {
      const i = waiting.findIndex((w) => w.path === path);
      return waiting.splice(i, 1)[0]!;
    };
    return { fetch, next };
  }
  const held = (e: unknown) => e === "429";
  const setup = () => {
    const c = controlled();
    const health: boolean[] = [];
    const cache = new LiveCache(c.fetch, held, (ok) => health.push(ok));
    const settle = () => new Promise((r) => setTimeout(r, 0));
    return { c, cache, health, settle, ok: () => cache.healthy };
  };

  it("stays unhealthy until the failing path refreshes, not on another path's success", async () => {
    const t = setup();
    t.cache.subscribe("/intel", () => {});
    t.cache.subscribe("/status", () => {});
    t.c.next("/intel").reject("429");
    t.c.next("/status").resolve({});
    await t.settle();
    expect(t.ok()).toBe(false);
    void t.cache.load("/intel");
    t.c.next("/intel").resolve({});
    await t.settle();
    expect(t.ok()).toBe(true);
  });

  it("a refusal shows on its page and doesn't count", async () => {
    const t = setup();
    t.cache.subscribe("/memory", () => {});
    t.c.next("/memory").reject("403");
    await t.settle();
    expect(t.ok()).toBe(true);
  });

  it("closing a failing view makes the board healthy again", async () => {
    const t = setup();
    const off = t.cache.subscribe("/memory", () => {});
    t.c.next("/memory").reject("429");
    await t.settle();
    expect(t.ok()).toBe(false);
    off();
    expect(t.ok()).toBe(true);
    expect(t.health.at(-1)).toBe(true);
  });

  it("a view closed while its poll is in flight isn't marked stale by the late failure", async () => {
    const t = setup();
    const off = t.cache.subscribe("/memory", () => {});
    const pending = t.c.next("/memory");
    off();
    pending.reject("429");
    await t.settle();
    expect(t.ok()).toBe(true);
    expect(t.health).not.toContain(false);
  });

  it("an old request's success doesn't clear the reopened view's failure", async () => {
    const t = setup();
    const off = t.cache.subscribe("/memory", () => {});
    const old = t.c.next("/memory");
    off();
    t.cache.subscribe("/memory", () => {});
    t.c.next("/memory").reject("429");
    await t.settle();
    expect(t.ok()).toBe(false);
    old.resolve({});
    await t.settle();
    expect(t.ok()).toBe(false);
  });
});
