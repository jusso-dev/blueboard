import { afterEach, describe, expect, it, vi } from "vitest";
import { ACTIVITY_KEY, idleState, lastActivity, recordActivity, WARN_MS, watchIdle } from "../lib/idle";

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
  const setup = (minutes: number) => {
    vi.useFakeTimers();
    let now = 1_000_000;
    const target = new EventTarget();
    const items = new Map<string, string>();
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
});
