import { describe, expect, it } from "vitest";
import { trapTarget } from "../lib/focus";

describe("modal focus trap", () => {
  const els = ["react", "reply", "copy"];
  it("wraps forward from the last element and back from the first", () => {
    expect(trapTarget(els, "copy", false)).toBe("react");
    expect(trapTarget(els, "react", true)).toBe("copy");
  });
  it("lets Tab move normally in the middle", () => {
    expect(trapTarget(els, "reply", false)).toBeNull();
    expect(trapTarget(els, "reply", true)).toBeNull();
  });
  it("pulls focus back in when it is outside the modal", () => {
    expect(trapTarget(els, "message-behind", false)).toBe("react");
    expect(trapTarget(els, null, true)).toBe("copy");
  });
  it("does nothing when the modal has no focusable element", () => {
    expect(trapTarget([], null, false)).toBeNull();
  });
});
