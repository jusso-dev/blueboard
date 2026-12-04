import { describe, expect, it } from "vitest";
import schedules from "../pages/Schedules.tsx?raw";
import watchlists from "../pages/Watchlists.tsx?raw";
import playbooks from "../pages/Playbooks.tsx?raw";
import approvals from "../pages/Approvals.tsx?raw";

/**
 * Cheap source checks for accessibility regressions the static render tests can't reach (these forms need live data).
 * A stacked field label must name its control (htmlFor + id), or screen readers announce an unnamed field.
 */
const pages: Record<string, string> = { "Schedules.tsx": schedules, "Watchlists.tsx": watchlists, "Playbooks.tsx": playbooks, "Approvals.tsx": approvals };
const page = (name: string) => pages[name]!;

describe("form labels are associated with their controls", () => {
  for (const name of ["Schedules.tsx", "Watchlists.tsx", "Playbooks.tsx"]) {
    it(name, () => {
      const src = page(name);
      const stacked = [...src.matchAll(/<label\b[^>]*className="mb-1 block[^"]*"[^>]*>/g)].map((m) => m[0]);
      expect(stacked.length).toBeGreaterThan(0);
      for (const label of stacked) expect(label).toMatch(/htmlFor=/);
      // Every htmlFor points at an id that exists.
      for (const m of src.matchAll(/htmlFor=\{`\$\{fid\}-(f\d+)`\}/g)) expect(src).toContain(`id={\`\${fid}-${m[1]}\`}`);
    });
  }
});

describe("polled lists are not live regions", () => {
  it("Approvals announces the count, not the list", () => {
    const src = page("Approvals.tsx");
    expect(src).not.toMatch(/overflow-y-auto" aria-live/);
    expect(src).toMatch(/waiting for approval/);
  });
});

describe("search status region", () => {
  it("announces progress, the count, and a failure", async () => {
    const { searchStatus } = await import("../pages/Search");
    expect(searchStatus(true, undefined, undefined)).toBe("Searching");
    expect(searchStatus(false, 1, undefined)).toBe("1 message found");
    expect(searchStatus(false, undefined, "HTTP 502")).toBe("Search failed: HTTP 502");
    expect(searchStatus(false, undefined, undefined)).toBe("");
  });
});
