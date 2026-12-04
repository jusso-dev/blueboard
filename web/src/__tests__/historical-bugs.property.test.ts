import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { isNearBottom } from "../lib/scroll";
import { Markdown } from "../components/markdown";
import { isAllowedGifUrl } from "../lib/gifs";
import { acquireEntraHeaders, resolveAccount } from "../lib/auth";
import { LiveCache } from "../lib/live";

/** Deterministic PRNG (Mulberry32) for reproducible property-based tests. */
function makeRng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randAlpha(rng: () => number, len: number): string {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  for (let i = 0; i < len; i++) out += chars[Math.floor(rng() * chars.length)];
  return out;
}

describe("Historical Web Bug Property Tests (BUG-69..BUG-72)", () => {
  // ── BUG-69 (41d090b): isNearBottom iff scrollHeight - scrollTop - clientHeight <= threshold ──
  it("BUG-69: isNearBottom holds iff distance to bottom <= threshold across random scroll states", () => {
    const rng = makeRng(6901);
    for (let i = 0; i < 200; i++) {
      const clientHeight = Math.floor(rng() * 1200) + 100;
      const scrollHeight = clientHeight + Math.floor(rng() * 5000);
      const scrollTop = Math.floor(rng() * (scrollHeight - clientHeight + 50));
      const threshold = Math.floor(rng() * 200);
      const expected = scrollHeight - scrollTop - clientHeight <= threshold;
      expect(isNearBottom({ scrollHeight, scrollTop, clientHeight }, threshold)).toBe(expected);
    }
  });

  // ── BUG-71 (674e5bc, 4d6d3d1): Markdown strips BiDi, ignores <<>> when highlight=false, blocks tracking pixels
  it("BUG-71: Markdown strips all BiDi controls, ignores <<>> outside search, and never renders <img> for non-allowlisted URLs", () => {
    const rng = makeRng(7101);
    const bidi = ["\u202A", "\u202B", "\u202C", "\u202D", "\u202E", "\u2066", "\u2067", "\u2068", "\u2069", "\u200E", "\u200F", "\u061C"];
    const evilHosts = ["attacker.example", "evil.com", "192.0.2.1", "media.giphy.com.evil.com", "tenor.com.attacker.net"];

    for (let i = 0; i < 120; i++) {
      const b = bidi[Math.floor(rng() * bidi.length)]!;
      const host = evilHosts[Math.floor(rng() * evilHosts.length)]!;
      const slug = randAlpha(rng, 8);
      const url = `https://${host}/${slug}.gif`;
      expect(isAllowedGifUrl(url)).toBe(false);

      const text = `Alert ${b}<<${slug}>>${b} ![pixel](${url})`;
      const html = renderToStaticMarkup(createElement(Markdown, { text, highlight: false }));

      for (const ch of bidi) expect(html).not.toContain(ch);
      expect(html).not.toContain("<mark");
      expect(html).not.toContain("<img");
    }
  });

  // ── BUG-72 (a8d03a3): resolveAccount adopts cached account & acquireEntraHeaders classifies errors properly
  it("BUG-72: resolveAccount adopts cached accounts and acquireEntraHeaders returns null iff interaction/no-account", async () => {
    const rng = makeRng(7201);
    for (let i = 0; i < 60; i++) {
      const id = randAlpha(rng, 10);
      const acct = { homeAccountId: id, username: `${id}@contoso.com` };
      let active: typeof acct | null = null;
      const pca = {
        getActiveAccount: () => active,
        getAllAccounts: () => [acct],
        setActiveAccount: (a: typeof acct | null) => { active = a; },
        acquireTokenSilent: async () => ({ accessToken: "tok" }),
      };
      const resolved = resolveAccount(pca as never);
      expect(resolved).toBe(acct);
      expect(active).toBe(acct);

      // Error classification: InteractionRequiredAuthError and no_account_error -> null; network_error -> rethrow
      const mode = i % 3;
      const failingPca = {
        ...pca,
        acquireTokenSilent: async () => {
          if (mode === 0) {
            const e = new Error("login needed");
            e.name = "InteractionRequiredAuthError";
            throw e;
          }
          if (mode === 1) {
            throw Object.assign(new Error("no account"), { errorCode: "no_account_error" });
          }
          throw Object.assign(new Error("offline"), { errorCode: "network_error" });
        },
      };
      if (mode < 2) {
        expect(await acquireEntraHeaders(failingPca as never, "api://x/Board.Access", false)).toBeNull();
      } else {
        await expect(acquireEntraHeaders(failingPca as never, "api://x/Board.Access", false)).rejects.toThrow("offline");
      }
    }
  });

  // ── Performance invariant for LiveCache unchanged-poll suppression ──────────────────────────
  it("PERF: LiveCache suppresses redundant subscriber notifications when background poll payload is unchanged", async () => {
    let payload = { count: 1, items: ["a", "b"] };
    let notifications = 0;
    const cache = new LiveCache(async () => structuredClone(payload));
    const unsub = cache.subscribe("/items", () => { notifications++; });
    await cache.refreshAll();
    const afterInitial = notifications;

    // 10 identical background polls should trigger ZERO extra subscriber notifications
    for (let i = 0; i < 10; i++) await cache.refreshAll();
    expect(notifications).toBe(afterInitial);

    // Mutating payload triggers exactly 1 notification
    payload = { count: 2, items: ["a", "b", "c"] };
    await cache.refreshAll();
    expect(notifications).toBe(afterInitial + 1);
    unsub();
  });
});
