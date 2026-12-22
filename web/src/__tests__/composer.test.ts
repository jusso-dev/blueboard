import { describe, expect, it, vi } from "vitest";

vi.mock("../lib/auth", () => ({ authHeaders: vi.fn(), current: () => ({ mode: "dev", apiBase: "/api" }), isDevMode: () => true, signIn: vi.fn(), signOut: vi.fn() }));

import { clampWidth, panelDocked, planPost } from "../components/feed";
import { requestBody, requestError, requestLocation } from "../components/request-action";
import { ApiError } from "../lib/api";

const ioc = { kind: "ip" as const, value: "", verdict: "suspicious" as const };
const base = { body: "", type: "chat" as const, ioc, channel: "triage" };

describe("composer: what Send does", () => {
  it("posts chat to the channel, with the thread and incident when present", () => {
    expect(planPost({ ...base, body: "  looks like a C2 beacon  ", parentId: "m1", incident: "42" })).toEqual({
      kind: "post",
      request: { channel: "triage", type: "chat", body: "looks like a C2 beacon", payload: undefined, parent_id: "m1", incident: "42" },
    });
  });

  it("does nothing for an empty or whitespace message", () => {
    expect(planPost({ ...base, body: "   \n " })).toEqual({ kind: "empty" });
  });

  it("turns /gif into a search instead of a post", () => {
    expect(planPost({ ...base, body: "/gif all clear" })).toEqual({ kind: "gif", query: "all clear" });
    // Inside an IOC the text is a note, never a command.
    expect(planPost({ ...base, type: "ioc", body: "/gif x", ioc: { ...ioc, value: "203.0.113.50" } }).kind).toBe("post");
  });

  it("needs a classification for a verdict, and sends it as the payload", () => {
    expect(planPost({ ...base, type: "verdict", body: "True positive" })).toEqual({ kind: "invalid", error: "Choose a classification for the verdict" });
    const verdict = { classification: "truePositive", confidence: 0.8 };
    expect(planPost({ ...base, type: "verdict", body: "Beaconing", verdict })).toMatchObject({ kind: "post", request: { type: "verdict", body: "Beaconing", payload: verdict } });
    expect(planPost({ ...base, type: "verdict", verdict })).toMatchObject({ kind: "post", request: { body: "Verdict: True positive" } });
  });

  it("refuses an IOC without a value, and describes one posted without a note", () => {
    expect(planPost({ ...base, type: "ioc" })).toEqual({ kind: "invalid", error: "Enter the indicator value" });
    const p = planPost({ ...base, type: "ioc", ioc: { kind: "domain", value: " bad.example ", verdict: "malicious" } });
    expect(p).toMatchObject({
      kind: "post",
      request: { type: "ioc", body: "Indicator: domain bad.example (malicious)", payload: { indicators: [{ kind: "domain", value: "bad.example", verdict: "malicious" }] } },
    });
  });

  it("converts emoji shortcodes before posting", () => {
    const p = planPost({ ...base, body: "contained :white_check_mark:" });
    expect(p.kind).toBe("post");
    expect(p.kind === "post" && p.request.body).not.toContain(":white_check_mark:");
  });
});

describe("thread panel layout", () => {
  it("docks beside the channel only on a wide screen with room for both", () => {
    expect(panelDocked(true, 1200)).toBe(true);
    expect(panelDocked(true, 700)).toBe(false);
    expect(panelDocked(false, 1600)).toBe(false);
  });
  it("keeps the panel between its minimum, half the window and what leaves the channel room", () => {
    expect(clampWidth(100, 1600, 1600)).toBe(320);
    expect(clampWidth(5000, 1600, 1600)).toBe(800);
    expect(clampWidth(700, 1000, 1600)).toBe(520);
    expect(clampWidth(500, 600, 1600)).toBe(320);
  });
});

describe("request action: filing", () => {
  it("trims the justification the API counts", () => {
    expect(requestBody("isolate_device", { machine_id: "d1" }, "  Encoded PowerShell on ws-042, isolate now.  ", "42")).toEqual({
      kind: "isolate_device",
      params: { machine_id: "d1" },
      justification: "Encoded PowerShell on ws-042, isolate now.",
      incident: "42",
    });
  });
  it("goes to the request's thread in #containment", () => {
    expect(requestLocation({ request_message_id: "m9" })).toBe("/channels/containment#m-m9");
    expect(requestLocation({ request_message_id: null })).toBe("/channels/containment");
  });
  it("says when to retry after a rate limit, and never shows an empty error", () => {
    expect(requestError(new ApiError("rate limited: action_request", 429, "30"))).toBe("rate limited: action_request (try again in 30s)");
    expect(requestError(new ApiError("justification must be 20–4000 characters", 400))).toBe("justification must be 20–4000 characters");
    expect(requestError(new ApiError("", 0))).toBe("the request couldn't be filed");
  });
});
