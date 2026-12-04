import { afterEach, describe, expect, it, vi } from "vitest";
import { ACTIVITY_KEY, idleState, lastActivity, LIMIT_KEY, recordActivity, resetActivity, sessionStale, WARN_MS, watchIdle } from "../lib/idle";

describe("idleState", () => {
  const t0 = 1_000_000;
  it("is always active when the limit is off", () => {
    expect(idleState(t0 + 10 * 3600_000, t0, 0).phase).toBe("active");
  });
  it("warns in the final minute and expires at the limit", () => {
    expect(idleState(t0 + 13 * 60_000, t0, 15).phase).toBe("active");
    expect(idleState(t0 + 15 * 60_000 - WARN_MS + 1, t0, 15).phase).toBe("warning");
    expect(idleState(t0 + 15 * 60_000, t0, 15)).toEqual({ phase: "expired", remainingMs: 0 });
  });
});

describe("lastActivity", () => {
  it("uses another tab's newer activity", () => {
    expect(lastActivity({ getItem: () => "2000" }, 1000)).toBe(2000);
  });
  it("ignores older or garbage values", () => {
    expect(lastActivity({ getItem: () => "500" }, 1000)).toBe(1000);
    expect(lastActivity({ getItem: () => "nope" }, 1000)).toBe(1000);
    expect(lastActivity(null, 1000)).toBe(1000);
  });
  it("keeps local expiry working when storage rejects access", () => {
    const denied = () => { throw new Error("storage denied"); };
    expect(lastActivity({ getItem: denied }, 1000)).toBe(1000);
    expect(() => recordActivity({ setItem: denied }, 1000)).not.toThrow();
    expect(idleState(901_000, lastActivity({ getItem: denied }, 1000), 15).phase).toBe("expired");
  });
});

describe("watchIdle (the idle sign-out timer)", () => {
  const setup = (minutes: number, seed: Record<string, string> = {}) => {
    vi.useFakeTimers();
    let now = 1_000_000;
    const target = new EventTarget();
    const items = new Map<string, string>(Object.entries(seed));
    const store = { getItem: (k: string) => items.get(k) ?? null, setItem: (k: string, v: string) => void items.set(k, v) };
    const states: string[] = [];
    const onExpire = vi.fn();
    const w = watchIdle(minutes, { target, store, now: () => now, onState: (s) => states.push(s.phase), onExpire });
    // One second at a time, so each tick sees the time it fires at.
    const advance = (ms: number) => {
      for (let i = 0; i < ms; i += 1000) {
        now += 1000;
        vi.advanceTimersByTime(1000);
      }
    };
    return { w, target, items, states, onExpire, advance, setNow: (v: number) => (now = v), getNow: () => now };
  };
  afterEach(() => vi.useRealTimers());

  it("warns in the last minute and signs out once at the limit", () => {
    const t = setup(2);
    t.advance(50_000);
    expect(t.states.at(-1)).toBe("active");
    t.advance(40_000);
    expect(t.states.at(-1)).toBe("warning");
    t.advance(30_000);
    expect(t.onExpire).toHaveBeenCalledTimes(1);
    t.advance(60_000);
    expect(t.onExpire).toHaveBeenCalledTimes(1);
  });

  it("input in this tab resets the clock", () => {
    const t = setup(2);
    t.advance(100_000);
    t.target.dispatchEvent(new Event("keydown"));
    t.advance(100_000);
    expect(t.onExpire).not.toHaveBeenCalled();
    t.w.stop();
  });

  it("activity in another tab (shared storage) keeps this one signed in", () => {
    const t = setup(2);
    t.advance(100_000);
    t.items.set(ACTIVITY_KEY, String(t.getNow()));
    t.advance(100_000);
    expect(t.onExpire).not.toHaveBeenCalled();
    t.w.stop();
  });

  it("Stay signed in (touch) restarts the clock, and off means off", () => {
    const t = setup(2);
    t.advance(100_000);
    t.w.touch();
    t.advance(100_000);
    expect(t.onExpire).not.toHaveBeenCalled();
    t.w.stop();
    const off = setup(0);
    off.advance(10 * 3600_000);
    expect(off.onExpire).not.toHaveBeenCalled();
    expect(off.states).toEqual([]);
  });

  it("a board reopened after sitting idle past the limit signs out at once, without counting the reopen as activity", () => {
    // Last input 20 minutes ago in a tab that has since closed; the limit is 15.
    const t = setup(15, { [ACTIVITY_KEY]: String(1_000_000 - 20 * 60_000) });
    expect(t.onExpire).toHaveBeenCalledTimes(1);
    expect(t.states).toEqual(["expired"]);
    expect(t.items.get(ACTIVITY_KEY)).toBe(String(1_000_000 - 20 * 60_000));
    t.advance(5_000);
    expect(t.onExpire).toHaveBeenCalledTimes(1);
  });

  it("a board reopened within the limit carries on and remembers the limit for the next start", () => {
    const t = setup(15, { [ACTIVITY_KEY]: String(1_000_000 - 5 * 60_000) });
    expect(t.onExpire).not.toHaveBeenCalled();
    expect(t.items.get(LIMIT_KEY)).toBe("15");
    expect(t.items.get(ACTIVITY_KEY)).toBe("1000000");
    t.w.stop();
  });
});

describe("the stored idle limit", () => {
  it("records a confirmed off (0) so a reopened board doesn't apply an old limit", () => {
    const items = new Map<string, string>([[LIMIT_KEY, "15"], [ACTIVITY_KEY, "0"]]);
    const store = { getItem: (k: string) => items.get(k) ?? null, setItem: (k: string, v: string) => void items.set(k, v) };
    const w = watchIdle(0, { target: new EventTarget(), store, now: () => 10 * 3600_000, onState: () => {}, onExpire: () => {} });
    w.stop();
    expect(items.get(LIMIT_KEY)).toBe("0");
    expect(sessionStale(store, 10 * 3600_000)).toBe(false);
  });
});

describe("sessionStale (checked before a cached sign-in is restored)", () => {
  const store = (items: Record<string, string>) => ({ getItem: (k: string) => items[k] ?? null });
  const now = 10_000_000;
  it("is true only when the stored activity is older than the stored limit", () => {
    expect(sessionStale(store({ [ACTIVITY_KEY]: String(now - 16 * 60_000), [LIMIT_KEY]: "15" }), now)).toBe(true);
    expect(sessionStale(store({ [ACTIVITY_KEY]: String(now - 14 * 60_000), [LIMIT_KEY]: "15" }), now)).toBe(false);
  });
  it("is false when anything is missing, off or unreadable", () => {
    expect(sessionStale(store({ [LIMIT_KEY]: "15" }), now)).toBe(false);
    expect(sessionStale(store({ [ACTIVITY_KEY]: "0" }), now)).toBe(false);
    expect(sessionStale(store({ [ACTIVITY_KEY]: "0", [LIMIT_KEY]: "0" }), now)).toBe(false);
    expect(sessionStale(store({ [ACTIVITY_KEY]: "x", [LIMIT_KEY]: "15" }), now)).toBe(false);
    expect(sessionStale({ getItem: () => { throw new Error("denied"); } }, now)).toBe(false);
    expect(sessionStale(null, now)).toBe(false);
  });
  it("a passed limit overrides the stored one", () => {
    expect(sessionStale(store({ [ACTIVITY_KEY]: String(now - 10 * 60_000), [LIMIT_KEY]: "15" }), now, 5)).toBe(true);
  });
  it("resetActivity clears or restarts the clock and tolerates refused storage", () => {
    const items = new Map<string, string>([[ACTIVITY_KEY, "1"]]);
    const s = { setItem: (k: string, v: string) => void items.set(k, v), removeItem: (k: string) => void items.delete(k) };
    resetActivity(s, null);
    expect(items.has(ACTIVITY_KEY)).toBe(false);
    resetActivity(s, 42);
    expect(items.get(ACTIVITY_KEY)).toBe("42");
    const denied = () => { throw new Error("denied"); };
    expect(() => resetActivity({ setItem: denied, removeItem: denied }, null)).not.toThrow();
  });
});
