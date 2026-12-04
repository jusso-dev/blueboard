import { describe, expect, it } from "vitest";
import { formatAvgCost, groupStepsByStage, type PlaybookStepView } from "../lib/playbooks";
import { describeCronClient, formatCountdown } from "../lib/schedules";
import { guessEntityKind, matchSummary, slugifyAlias } from "../lib/watchlists";

describe("playbooks helpers", () => {
  it("groups steps in canonical SOC stage order", () => {
    const steps: PlaybookStepView[] = [
      { index: 1, id: "s1", stage: "record", title: "Record", detail: null, after: [], suggested_action: null, suggested_action_mode: null },
      { index: 2, id: "s2", stage: "triage", title: "Triage", detail: null, after: [], suggested_action: null, suggested_action_mode: null },
      { index: 3, id: "s3", stage: "contain", title: "Contain", detail: null, after: ["s2"], suggested_action: "isolate_device", suggested_action_mode: "approval" },
    ];
    const groups = groupStepsByStage(steps);
    expect(groups.map((g) => g.stage)).toEqual(["triage", "contain", "record"]);
  });

  it("formats historical average cost cleanly", () => {
    expect(formatAvgCost(null)).toBe("No spend data yet");
    expect(formatAvgCost(0.0025)).toBe("~$0.0025 / run");
    expect(formatAvgCost(0.42)).toBe("~$0.42 / run");
  });
});

describe("schedules helpers", () => {
  it("describes common cron expressions in plain English, UTC by default", () => {
    expect(describeCronClient("*/30 * * * *")).toBe("Every 30 minutes");
    expect(describeCronClient("0 */6 * * *")).toBe("Every 6 hours at :00 UTC");
    expect(describeCronClient("0 21 * * *")).toBe("Daily at 21:00 UTC");
    expect(describeCronClient("bad")).toContain("5 fields");
  });

  it("describes the time in the schedule's own zone", () => {
    expect(describeCronClient("0 7 * * 1-5", "Australia/Sydney")).toBe("Weekdays at 07:00 Australia/Sydney");
    expect(describeCronClient("15 3 1 * *", "Australia/Perth")).toBe("15 3 1 * * (Australia/Perth)");
  });

  it("formats relative countdowns", () => {
    const now = Date.parse("2026-11-29T10:00:00Z");
    expect(formatCountdown("2026-11-29T09:59:00Z", now)).toBe("due now");
    expect(formatCountdown("2026-11-29T10:25:00Z", now)).toBe("in 25m");
    expect(formatCountdown("2026-11-29T13:30:00Z", now)).toBe("in 3h 30m");
    expect(formatCountdown(null, now)).toBe("—");
  });
});

describe("watchlists helpers", () => {
  it("guesses Sentinel entity kinds from alias and search key", () => {
    expect(guessEntityKind("VIPUsers", "upn")).toBe("user");
    expect(guessEntityKind("HighValueAssets", "hostname")).toBe("device");
    expect(guessEntityKind("AllowedEgressIPs", "ip")).toBe("ip");
    expect(guessEntityKind("EnterpriseAgents", "principal")).toBe("app");
    expect(guessEntityKind("TechStack", "product")).toBe("stack");
  });

  it("slugifies aliases and extracts compact match summaries", () => {
    expect(slugifyAlias("VIP Users (Exec)")).toBe("vip-users-exec");
    expect(matchSummary({ role: "VP Finance", owner: "finance-sec@contoso.com", department: "Finance" })).toBe("VP Finance · finance-sec@contoso.com");
  });
});
