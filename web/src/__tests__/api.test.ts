import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const auth = vi.hoisted(() => ({
  mode: "entra" as "entra" | "dev",
  // A forced refresh hands out a new token, as MSAL does.
  authHeaders: vi.fn(async (force?: boolean): Promise<Record<string, string> | null> => ({ authorization: force ? "Bearer fresh" : "Bearer t" })),
}));
vi.mock("../lib/auth", () => ({
  authHeaders: auth.authHeaders,
  current: () => ({ mode: auth.mode, apiBase: "https://board.example/api" }),
}));

import { api, ApiError, download, FORCED_REFRESH_MS, forgetLive, isLive, livePoll, resetForcedRefresh, resetLive, setLive, showsError } from "../lib/api";

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  auth.mode = "entra";
  auth.authHeaders.mockClear();
  fetchMock.mockReset();
  resetForcedRefresh();
  resetLive();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

async function rejection(p: Promise<unknown>): Promise<ApiError> {
  const e = await p.then(
    () => null,
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(ApiError);
  return e as ApiError;
}

describe("api() maps responses", () => {
  it("returns parsed JSON on success and undefined on 204", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { handle: "ana" }));
    expect(await api("/me")).toEqual({ handle: "ana" });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    expect(await api("/x")).toBeUndefined();
  });

  it("uses the API's error text and Retry-After", async () => {
    fetchMock.mockResolvedValueOnce(json(429, { error: "rate limited: post, retry in 5s" }, { "retry-after": "5" }));
    const e = await rejection(api("/messages"));
    expect(e.message).toBe("rate limited: post, retry in 5s");
    expect(e.status).toBe(429);
    expect(e.retryAfter).toBe("5");
  });

  it("never gives an empty message for an HTML error page (HTTP/2 has no reason phrase)", async () => {
    fetchMock.mockResolvedValueOnce(new Response("<html>Bad gateway</html>", { status: 502, statusText: "" }));
    const e = await rejection(api("/incidents"));
    expect(e.message).toBe("HTTP 502");
    expect(e.status).toBe(502);
  });

  it("refuses a 200 that isn't JSON (a sign-in page or index.html) instead of returning {}", async () => {
    fetchMock.mockResolvedValueOnce(new Response("<!doctype html><title>Sign in</title>", { status: 200, headers: { "content-type": "text/html" } }));
    const e = await rejection(api("/me"));
    expect(e.status).toBe(502);
    expect(e.message).toMatch(/not JSON/);
  });

  it("refuses an empty 200", async () => {
    fetchMock.mockResolvedValueOnce(new Response("", { status: 200 }));
    await rejection(api("/me"));
  });
});

describe("api() after a 401", () => {
  it("refreshes the token once and retries the request", async () => {
    fetchMock.mockResolvedValueOnce(json(401, { error: "token expired" })).mockResolvedValueOnce(json(200, { ok: true }));
    expect(await api("/me")).toEqual({ ok: true });
    expect(auth.authHeaders).toHaveBeenCalledWith(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not force a refresh on every request when the 401 persists", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation(async () => json(401, { error: "token lacks the Board.Use scope" }));
    const first = await rejection(api("/me"));
    expect(first.status).toBe(401);
    expect(first.message).toBe("token lacks the Board.Use scope");
    await rejection(api("/channels"));
    await rejection(api("/status"));
    expect(auth.authHeaders.mock.calls.filter((c) => c[0] === true)).toHaveLength(1);

    vi.advanceTimersByTime(FORCED_REFRESH_MS);
    await rejection(api("/me"));
    expect(auth.authHeaders.mock.calls.filter((c) => c[0] === true)).toHaveLength(2);
  });

  it("requests that 401 together share one refresh and each retry with the new token", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    auth.authHeaders.mockImplementation(async (force?: boolean) => {
      if (force) await gate;
      return { authorization: force ? "Bearer fresh" : "Bearer t" };
    });
    fetchMock.mockImplementation(async (_url, init) =>
      (init?.headers as Record<string, string>).authorization === "Bearer fresh" ? json(200, { ok: true }) : json(401, { error: "token expired" }));
    const both = Promise.all([api("/channels"), api("/me")]);
    await vi.waitFor(() => expect(auth.authHeaders.mock.calls.filter((c) => c[0] === true)).toHaveLength(1));
    release();
    expect(await both).toEqual([{ ok: true }, { ok: true }]);
    expect(auth.authHeaders.mock.calls.filter((c) => c[0] === true)).toHaveLength(1);
  });

  it("reports sign-in required when the refresh needs interaction", async () => {
    fetchMock.mockResolvedValueOnce(json(401, { error: "expired" }));
    auth.authHeaders.mockResolvedValueOnce({ authorization: "Bearer t" }).mockResolvedValueOnce(null);
    const e = await rejection(api("/me"));
    expect(e.message).toBe("sign in required");
  });

  it("never refreshes in dev mode", async () => {
    auth.mode = "dev";
    fetchMock.mockResolvedValueOnce(json(401, { error: "unknown dev principal" }));
    await rejection(api("/me"));
    expect(auth.authHeaders.mock.calls.filter((c) => c[0] === true)).toHaveLength(0);
  });
});

describe("download()", () => {
  it("surfaces the API's error text", async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: "only people can export the audit log" }));
    const e = await rejection(download("/manage/audit?format=csv", "a.csv"));
    expect(e.message).toBe("only people can export the audit log");
    expect(e.status).toBe(403);
  });
});

describe("showsError() keeps the page on a transient poll failure", () => {
  const data = { id: "1" };
  it("shows the error view when there's nothing loaded yet", () => {
    expect(showsError(new ApiError("HTTP 502", 502), undefined)).toBe(true);
  });
  it("keeps loaded data on network, rate-limit and server errors", () => {
    for (const status of [0, 429, 500, 502, 503]) expect(showsError(new ApiError("x", status), data)).toBe(false);
  });
  it("gives way to a refusal even with data loaded", () => {
    expect(showsError(new ApiError("principal disabled", 403), data)).toBe(true);
    expect(showsError(new ApiError("incident not found", 404), data)).toBe(true);
  });
  it("shows nothing without an error", () => {
    expect(showsError(null, undefined)).toBe(false);
  });
});

describe("the live dot", () => {
  it("greys on every failure a page hides behind its last good data, rate limits included", async () => {
    for (const status of [429, 503]) {
      setLive(true);
      fetchMock.mockResolvedValueOnce(json(status, { error: "busy" }));
      await rejection(livePoll("/status"));
      expect(isLive()).toBe(false);
    }
    fetchMock.mockResolvedValueOnce(json(200, { ok: true }));
    await livePoll("/status");
    expect(isLive()).toBe(true);
  });

  it("stays grey until every failing view has refreshed, not on another view's success", async () => {
    fetchMock.mockResolvedValueOnce(json(429, { error: "slow down" }));
    await rejection(livePoll("/intel"));
    fetchMock.mockResolvedValueOnce(json(200, { ok: true }));
    await livePoll("/status");
    expect(isLive()).toBe(false);
    fetchMock.mockResolvedValueOnce(json(200, { ok: true }));
    await livePoll("/intel");
    expect(isLive()).toBe(true);
  });

  it("turns green again when the failing view is closed", async () => {
    fetchMock.mockResolvedValueOnce(json(503, { error: "down" }));
    await rejection(livePoll("/memory"));
    expect(isLive()).toBe(false);
    forgetLive("/memory");
    expect(isLive()).toBe(true);
  });
});
