import { describe, expect, it } from "vitest";
import { dayRange, parseLimit } from "../lib/forms";

describe("parseLimit", () => {
  it("reads plain numbers, and blank as no limit", () => {
    expect(parseLimit("Daily USD", " 1000 ")).toBe(1000);
    expect(parseLimit("Daily USD", "12.50")).toBe(12.5);
    expect(parseLimit("Daily USD", "  ")).toBeNull();
  });
  it.each(["1,000", "70%", "$5", "abc", "-1", "1e3", "Infinity", "NaN"])("refuses %s instead of sending null (no limit)", (text) => {
    expect(() => parseLimit("Daily USD", text)).toThrow("Daily USD: enter a plain number");
  });
});

describe("dayRange", () => {
  it("covers the whole of the end day in local time", () => {
    const { from, to } = dayRange("2026-12-22", "2026-12-22");
    expect(new Date(from!).getTime()).toBe(new Date(2026, 11, 22).getTime());
    expect(new Date(to!).getTime()).toBe(new Date(2026, 11, 23).getTime());
  });
  it("rolls over months and years, and leaves other values alone", () => {
    expect(new Date(dayRange(null, "2026-12-31").to!).getTime()).toBe(new Date(2027, 0, 1).getTime());
    expect(dayRange(null, null)).toEqual({ from: null, to: null });
    expect(dayRange("2026-02-30", "2026-13-01")).toEqual({ from: "2026-02-30", to: "2026-13-01" }); // no such days
    expect(dayRange("2026-12-22T00:00:00Z", null).from).toBe("2026-12-22T00:00:00Z");
  });
});
