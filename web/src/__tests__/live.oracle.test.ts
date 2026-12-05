/**
 * This oracle owns `LiveCache`'s subscription lifecycle, in-flight fetch
 * deduplication, snapshot transitions, unchanged-poll suppression, and
 * no-throw guarantees, checked at every step of an interleaved sequence of
 * `subscribe`, `unsubscribe`, `load`, `refreshAll`, and fetch settlements.
 * It owns `src/lib/live.ts`.
 *
 * ```ts
 * const cache = new LiveCache(fetcher)
 * const unsub = cache.subscribe('/incidents', onChange) // → 1 initial fetch; '/incidents' in cache.paths
 * cache.load('/incidents')                              // → reuses in-flight promise (no 2nd fetch)
 * await cache.refreshAll()                              // → 1 fetch per subscribed path; 0 notifications if unchanged
 * cache.get('/incidents')                               // → same reference (Object.is) until data, error, or loading changes
 * unsub()                                               // → removes only this subscription; drops path when last leaves
 * ```
 *
 * Why can a retired unsubscribe kill a live view? Storing callbacks in a plain
 * `Set<() => void>` keyed only by function identity collapses duplicate
 * subscriptions to the same path and lets a second call to an old unsubscribe
 * delete a newer subscription that reused the callback.
 *
 * Three moving parts govern every path: the **entry** (the active subscription
 * list, cached snapshot, and canonical payload digest), the **in-flight fetch**
 * (at most one active request bound to the entry that started it), and the
 * **snapshot reference** (the frozen object identity `useSyncExternalStore`
 * compares with `Object.is`).
 *
 * Five laws govern this contract:
 * 1. **Subscription ownership & lifecycle:** For every path and sequence of
 *    `subscribe`/`unsubscribe` calls, `cache.paths` holds a path iff at least
 *    one active subscription exists for it; each `unsubscribe` removes only its
 *    own subscription (even when called twice or when a callback is subscribed
 *    more than once), and `get(path)` returns the idle empty snapshot whenever
 *    unsubscribed (`live.ts:2-4, 38`, `live.test.ts:35-57`).
 * 2. **Single in-flight fetch & subscribed-only polling:** For every subscribed
 *    path, the first subscriber starts one initial fetch; `load` or `refreshAll`
 *    while an entry's fetch is in flight reuses that promise without calling
 *    `fetcher` again; once settled, each `load`/`refreshAll` fetches at most
 *    once per subscribed path, and unsubscribed paths—including one whose last
 *    subscriber leaves during `loading: true`—are never fetched
 *    (`live.ts:2-4, 56, 81`, `live.test.ts:18-57`).
 * 3. **Snapshot transitions & stale-fetch isolation:** For every settled fetch
 *    of the current entry, success sets `{ data, error: null, loading: false }`
 *    and failure preserves `data` with `{ data: prev.data, error, loading: false }`;
 *    a fetch from a dropped entry never updates or notifies a later entry
 *    (`live.ts:61-74`, `live.test.ts:59-72`).
 * 4. **Unchanged poll suppression & snapshot stability:** For every subscribed
 *    path holding cached data with `error === null` and `loading === false`,
 *    background `load`/`refreshAll` never flips `loading: true`, and a resolved
 *    payload equal under canonical key-sorted JSON fires zero notifications and
 *    keeps `Object.is` snapshot identity; a changed payload or error recovery
 *    notifies every active subscriber once with a new snapshot reference
 *    (`live.ts:6-7, 33, 61`, `historical-bugs.property.test.ts:106-123`;
 *    Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: unchanged
 *    background poll suppression compares JSON payloads canonically,
 *    independent of object property order).
 * 5. **No synchronous throws:** For every valid path, callback, and fetcher
 *    (including a fetcher that throws synchronously), `subscribe`, `unsubscribe`,
 *    `get`, `load`, and `refreshAll` never throw synchronously; a sync throw is
 *    recorded in the snapshot like a rejected promise (`live.ts:34-84`).
 *
 * The pure step model tracks each path's entry, active subscription tokens,
 * pending fetch bindings, snapshot version, and canonical digest independently
 * of `LiveCache`. The driver runs a controlled deferred fetcher and observes
 * `paths`, every path's snapshot and `Object.is` identity change, started
 * fetches, in-flight promise reuse, notification counts, and sync throws at
 * every step.
 *
 * Limits: `undefined` resolved payloads are excluded from the payload grammar
 * because `data === undefined` currently doubles as the uncached sentinel.
 * While a retry after an initial failure is in flight (`data === undefined`,
 * `loading === true`), both keeping the prior `error` and clearing it to `null`
 * are accepted until the retry settles.
 */

import fc from "fast-check";
import {
  differs,
  oracleProperty,
  pass,
  violation,
  type Observation,
  type Verdict,
} from "@tanstack/oracles";
import { LiveCache, type Snapshot } from "../lib/live";

// ── Domain vocabulary & grammar ──────────────────────────────────────────────

const PATHS = ["/incidents", "/approvals", "/channels"] as const;
const EMPTY_SNAP = { data: undefined, error: null, loading: false } as const;

type FetchBehavior = "async" | "sync_throw";
type SettleOutcome = "ok" | "err";

type LiveStep =
  | { kind: "subscribe"; pathIdx: number; cbIdx: number; fetchBehavior: FetchBehavior }
  | { kind: "unsubscribe"; subPick: number }
  | { kind: "call_retired_unsub"; retiredPick: number }
  | { kind: "load"; pathIdx: number; fetchBehavior: FetchBehavior; unsubLastOnLoading: boolean }
  | { kind: "refreshAll"; fetchBehavior: FetchBehavior }
  | { kind: "settle"; fetchPick: number; outcome: SettleOutcome; payloadIdx: number; errCode: number };

type LiveHistory = {
  steps: ReadonlyArray<LiveStep>;
};

/**
 * Payload fixtures covering identical objects, reordered top-level and nested
 * keys, distinct values, null, arrays, and a non-JSON-serializable BigInt.
 */
function payloadFor(idx: number): unknown {
  switch (idx) {
    case 0:
      return { a: 1, b: 2 };
    case 1:
      return { b: 2, a: 1 };
    case 2:
      return { a: 1, nested: { x: 10, y: 20 } };
    case 3:
      return { nested: { y: 20, x: 10 }, a: 1 };
    case 4:
      return { a: 2, b: 1 };
    case 5:
      return null;
    case 6:
      return [1, 2, 3];
    case 7:
      return 1n;
    default:
      return { a: 1, b: 2 };
  }
}

const stepArb: fc.Arbitrary<LiveStep> = fc.oneof(
  {
    weight: 4,
    arbitrary: fc.record({
      kind: fc.constant("subscribe" as const),
      pathIdx: fc.integer({ min: 0, max: PATHS.length - 1 }),
      cbIdx: fc.integer({ min: 0, max: 2 }),
      fetchBehavior: fc.constantFrom<FetchBehavior>("async", "async", "async", "sync_throw"),
    }),
  },
  {
    weight: 3,
    arbitrary: fc.record({
      kind: fc.constant("unsubscribe" as const),
      subPick: fc.integer({ min: 0, max: 5 }),
    }),
  },
  {
    weight: 2,
    arbitrary: fc.record({
      kind: fc.constant("call_retired_unsub" as const),
      retiredPick: fc.integer({ min: 0, max: 5 }),
    }),
  },
  {
    weight: 3,
    arbitrary: fc.record({
      kind: fc.constant("load" as const),
      pathIdx: fc.integer({ min: 0, max: PATHS.length - 1 }),
      fetchBehavior: fc.constantFrom<FetchBehavior>("async", "async", "async", "sync_throw"),
      unsubLastOnLoading: fc.boolean(),
    }),
  },
  {
    weight: 2,
    arbitrary: fc.record({
      kind: fc.constant("refreshAll" as const),
      fetchBehavior: fc.constantFrom<FetchBehavior>("async", "async", "async", "sync_throw"),
    }),
  },
  {
    weight: 5,
    arbitrary: fc.record({
      kind: fc.constant("settle" as const),
      fetchPick: fc.integer({ min: 0, max: 5 }),
      outcome: fc.constantFrom<SettleOutcome>("ok", "ok", "err"),
      payloadIdx: fc.integer({ min: 0, max: 7 }),
      errCode: fc.integer({ min: 1, max: 3 }),
    }),
  },
);

const historyArb: fc.Arbitrary<LiveHistory> = fc.record({
  steps: fc.array(stepArb, { minLength: 1, maxLength: 14 }),
});

// ── Pure reference model (independent of production) ─────────────────────────

/** Canonical JSON digest with object keys sorted recursively; undefined if non-JSON. */
function canonicalDigest(value: unknown): string | undefined {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v !== null && typeof v === "object") {
      const rec = v as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(rec).sort()) {
        out[k] = sort(rec[k]);
      }
      return out;
    }
    return v;
  };
  try {
    return JSON.stringify(sort(value));
  } catch {
    return undefined;
  }
}

type SnapData = { data: unknown; error: string | null; loading: boolean };

type StepObservation = {
  step: number;
  kind: LiveStep["kind"];
  paths: string[];
  snaps: Record<string, SnapData | { invalidSnap: unknown }>;
  refChanged: Record<string, boolean>;
  fetchesStarted: string[];
  reusedInflightPromise: boolean | null;
  loadReturnedPromise: boolean | null;
  notifications: number;
  threwSync: string | null;
};

type ModelExpectedStep = {
  paths: string[];
  snaps: Record<string, SnapData>;
  /** Allowed error values for a path during an initial-fail retry while loading:true. */
  allowedRetryErrors: Record<string, ReadonlyArray<string | null> | null>;
  refChanged: Record<string, boolean>;
  fetchesStarted: string[];
  reusedInflightPromise: boolean | null;
  notifications: number;
  threwSync: null;
};

type ModelResult = {
  steps: ModelExpectedStep[];
  reachedStates: Set<string>;
};

type ModelSub = { id: number; path: string; cbIdx: number };
type ModelEntry = {
  entryId: number;
  path: string;
  subs: ModelSub[];
  snap: SnapData;
  /** Previous error remembered when data === undefined and loading flips true on retry. */
  retryErrorChoices: ReadonlyArray<string | null> | null;
  lastCanonical: string | undefined;
  inflightFetchId: number | null;
  snapVersion: number;
};
type ModelPendingFetch = { fetchId: number; entryId: number; path: string };

/**
 * Pure step-by-step reference model of `LiveCache`. Never imports or reads
 * production state; derives every expected observation solely from the history.
 */
function runModel(history: LiveHistory): ModelResult {
  const entries = new Map<string, ModelEntry>();
  const activeSubs: ModelSub[] = [];
  const retiredSubs: ModelSub[] = [];
  const pending: ModelPendingFetch[] = [];
  const reachedStates = new Set<string>();
  const lastSeenVersion = new Map<string, number>();
  for (const p of PATHS) lastSeenVersion.set(p, 0);

  let nextSubId = 1;
  let nextEntryId = 1;
  let nextFetchId = 1;
  const steps: ModelExpectedStep[] = [];

  for (const step of history.steps) {
    const fetchesStarted: string[] = [];
    let reusedInflightPromise: boolean | null = null;
    let notifications = 0;

    const triggerLoad = (
      path: string,
      behavior: FetchBehavior,
      unsubLastOnLoading: boolean,
    ): { reused: boolean } => {
      const e = entries.get(path);
      if (!e) return { reused: false };
      if (e.inflightFetchId !== null) {
        reachedStates.add("dedup_inflight_load");
        return { reused: true };
      }

      if (e.snap.data === undefined && !e.snap.loading) {
        const prevErr = e.snap.error;
        e.snap = { data: undefined, error: prevErr, loading: true };
        e.retryErrorChoices = prevErr !== null ? [prevErr, null] : null;
        e.snapVersion += 1;
        notifications += e.subs.length;

        if (unsubLastOnLoading && e.subs.length === 1) {
          const only = e.subs[0]!;
          e.subs = [];
          const idx = activeSubs.findIndex((s) => s.id === only.id);
          if (idx >= 0) activeSubs.splice(idx, 1);
          retiredSubs.push(only);
          entries.delete(path);
          reachedStates.add("unsub_during_loading_skips_fetch");
          return { reused: false };
        }
      }

      fetchesStarted.push(path);
      if (behavior === "sync_throw") {
        // A synchronous throw settles immediately as a rejected fetch on the same entry.
        e.snap = { data: e.snap.data, error: "sync-err", loading: false };
        e.retryErrorChoices = null;
        e.snapVersion += 1;
        notifications += e.subs.length;
        return { reused: false };
      }

      const fetchId = nextFetchId++;
      e.inflightFetchId = fetchId;
      pending.push({ fetchId, entryId: e.entryId, path });
      return { reused: false };
    };

    switch (step.kind) {
      case "subscribe": {
        const path = PATHS[step.pathIdx]!;
        let e = entries.get(path);
        const first = !e;
        if (!e) {
          e = {
            entryId: nextEntryId++,
            path,
            subs: [],
            snap: { ...EMPTY_SNAP },
            retryErrorChoices: null,
            lastCanonical: undefined,
            inflightFetchId: null,
            snapVersion: 0,
          };
          entries.set(path, e);
        }
        const sub: ModelSub = { id: nextSubId++, path, cbIdx: step.cbIdx };
        e.subs.push(sub);
        activeSubs.push(sub);
        if (first) {
          if (step.fetchBehavior === "sync_throw") reachedStates.add("sync_throw_on_subscribe");
          triggerLoad(path, step.fetchBehavior, false);
        }
        break;
      }

      case "unsubscribe": {
        if (activeSubs.length > 0) {
          const idx = step.subPick % activeSubs.length;
          const sub = activeSubs.splice(idx, 1)[0]!;
          retiredSubs.push(sub);
          const e = entries.get(sub.path);
          if (e) {
            const sharedCbRemaining = e.subs.some((s) => s.id !== sub.id && s.cbIdx === sub.cbIdx);
            if (sharedCbRemaining) reachedStates.add("reused_callback_unsub");
            e.subs = e.subs.filter((s) => s.id !== sub.id);
            if (e.subs.length === 0) {
              entries.delete(sub.path);
              reachedStates.add("last_unsub_drops_path");
            }
          }
        }
        break;
      }

      case "call_retired_unsub": {
        if (retiredSubs.length > 0) {
          const retired = retiredSubs[step.retiredPick % retiredSubs.length]!;
          const e = entries.get(retired.path);
          if (e && e.subs.some((s) => s.cbIdx === retired.cbIdx)) {
            reachedStates.add("retired_unsub_recalled");
          }
        }
        break;
      }

      case "load": {
        const path = PATHS[step.pathIdx]!;
        const e = entries.get(path);
        if (!e) {
          reachedStates.add("unsubscribed_load_noop");
          reusedInflightPromise = false;
        } else {
          if (step.fetchBehavior === "sync_throw" && e.inflightFetchId === null) {
            reachedStates.add("sync_throw_on_refresh");
          }
          const res = triggerLoad(path, step.fetchBehavior, step.unsubLastOnLoading);
          reusedInflightPromise = res.reused;
        }
        break;
      }

      case "refreshAll": {
        const subscribedPaths = [...entries.keys()];
        if (subscribedPaths.length >= 2) reachedStates.add("refresh_multi_path");
        for (const p of subscribedPaths) {
          const e = entries.get(p);
          if (e && e.inflightFetchId === null && step.fetchBehavior === "sync_throw") {
            reachedStates.add("sync_throw_on_refresh");
          }
          triggerLoad(p, step.fetchBehavior, false);
        }
        break;
      }

      case "settle": {
        if (pending.length > 0) {
          const idx = step.fetchPick % pending.length;
          const f = pending.splice(idx, 1)[0]!;
          const cur = entries.get(f.path);
          if (!cur || cur.entryId !== f.entryId) {
            if (cur && cur.entryId !== f.entryId) {
              reachedStates.add("stale_fetch_isolated");
            }
            break;
          }
          cur.inflightFetchId = null;
          if (step.outcome === "err") {
            const hadData = cur.snap.data !== undefined;
            if (hadData) reachedStates.add("error_preserves_data");
            cur.snap = { data: cur.snap.data, error: `err-${step.errCode}`, loading: false };
            cur.retryErrorChoices = null;
            cur.snapVersion += 1;
            notifications += cur.subs.length;
          } else {
            const payload = payloadFor(step.payloadIdx);
            const digest = canonicalDigest(payload);
            const wasError = cur.snap.error !== null;
            const sameDigest = digest !== undefined && digest === cur.lastCanonical;

            if (digest === undefined) {
              reachedStates.add("non_json_payload_updates");
            }
            if (sameDigest && !wasError && !cur.snap.loading) {
              reachedStates.add("unchanged_poll_suppressed");
              if (
                step.payloadIdx === 1 ||
                step.payloadIdx === 3 ||
                (step.payloadIdx === 0 && JSON.stringify(cur.snap.data) !== JSON.stringify(payload)) ||
                (step.payloadIdx === 2 && JSON.stringify(cur.snap.data) !== JSON.stringify(payload))
              ) {
                if (JSON.stringify(cur.snap.data) !== JSON.stringify(payload)) {
                  reachedStates.add("reordered_keys_suppressed");
                }
              }
            } else {
              if (wasError && sameDigest) {
                reachedStates.add("error_recovery_same_payload");
              } else if (!cur.snap.loading && !wasError && cur.snap.data !== undefined && !sameDigest) {
                reachedStates.add("changed_payload_notifies");
              }
              cur.lastCanonical = digest;
              cur.snap = { data: payload, error: null, loading: false };
              cur.retryErrorChoices = null;
              cur.snapVersion += 1;
              notifications += cur.subs.length;
            }
          }
        }
        break;
      }
    }

    const snaps: Record<string, SnapData> = {};
    const allowedRetryErrors: Record<string, ReadonlyArray<string | null> | null> = {};
    const refChanged: Record<string, boolean> = {};
    for (const p of PATHS) {
      const e = entries.get(p);
      const version = e ? e.snapVersion : 0;
      snaps[p] = e ? { ...e.snap } : { ...EMPTY_SNAP };
      allowedRetryErrors[p] = e ? e.retryErrorChoices : null;
      refChanged[p] = version !== lastSeenVersion.get(p)!;
      lastSeenVersion.set(p, version);
    }

    steps.push({
      paths: [...entries.keys()].sort(),
      snaps,
      allowedRetryErrors,
      refChanged,
      fetchesStarted: [...fetchesStarted].sort(),
      reusedInflightPromise,
      notifications,
      threwSync: null,
    });
  }

  return { steps, reachedStates };
}

// ── Shared driver against real LiveCache ─────────────────────────────────────

function normalizeSnap(s: unknown): SnapData | { invalidSnap: unknown } {
  if (!s || typeof s !== "object") return { invalidSnap: s };
  const snap = s as Snapshot<unknown>;
  return {
    data: snap.data,
    error: snap.error instanceof Error ? snap.error.message : snap.error === null ? null : String(snap.error),
    loading: snap.loading,
  };
}

function isPromiseLike(v: unknown): boolean {
  return v !== null && typeof v === "object" && typeof (v as PromiseLike<unknown>).then === "function";
}

function safeReadPaths(cache: LiveCache): { paths: string[]; threw: string | null } {
  try {
    const raw = cache.paths;
    if (!Array.isArray(raw)) return { paths: ["__invalid_paths__"], threw: null };
    return { paths: [...raw].sort(), threw: null };
  } catch (err) {
    return { paths: ["__threw_paths__"], threw: err instanceof Error ? err.message : String(err) };
  }
}

function safeGetSnap(cache: LiveCache, path: string): { ref: unknown; snap: SnapData | { invalidSnap: unknown }; threw: string | null } {
  try {
    const cur = cache.get(path);
    return { ref: cur, snap: normalizeSnap(cur), threw: null };
  } catch (err) {
    return { ref: undefined, snap: { invalidSnap: "__threw_get__" }, threw: err instanceof Error ? err.message : String(err) };
  }
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

/**
 * Runs a history against the real `LiveCache` with a controlled deferred
 * fetcher and records observations at every step.
 */
async function runDriver(
  history: LiveHistory,
  observe: (checkpoint: string, value: unknown) => void,
): Promise<void> {
  type DeferredFetch = {
    path: string;
    entryToken: number;
    resolve: (v: unknown) => void;
    reject: (e: unknown) => void;
  };
  const pending: DeferredFetch[] = [];
  let fetchesThisStep: string[] = [];
  let nextFetchBehavior: FetchBehavior = "async";
  let notificationsThisStep = 0;

  // Map from active subscription index -> { path, cbIdx, unsub }
  type ActiveSub = { path: string; cbIdx: number; unsub: () => void };
  const activeSubs: ActiveSub[] = [];
  const retiredUnsubs: Array<() => void> = [];
  let nextEntryToken = 1;
  const entryTokens = new Map<string, number>();

  // Reused callback pool (3 stable function identities)
  let armedUnsub: (() => void) | null = null;
  const callbacks = [0, 1, 2].map(() => () => {
    notificationsThisStep += 1;
    if (armedUnsub) {
      const fn = armedUnsub;
      armedUnsub = null;
      fn();
    }
  });

  const cache = new LiveCache((path: string) => {
    fetchesThisStep.push(path);
    if (nextFetchBehavior === "sync_throw") {
      throw new Error("sync-err");
    }
    const entryToken = entryTokens.get(path) ?? 0;
    return new Promise((resolve, reject) => {
      pending.push({ path, entryToken, resolve, reject });
    });
  });

  const lastRef = new Map<string, unknown>();
  let initError: string | null = null;
  for (const p of PATHS) {
    const res = safeGetSnap(cache, p);
    lastRef.set(p, res.ref);
    if (res.threw && !initError) initError = res.threw;
  }
  const inflightLoadPromise = new Map<string, { entryToken: number; promise: Promise<void> }>();

  try {
    for (let i = 0; i < history.steps.length; i++) {
      const step = history.steps[i]!;
      fetchesThisStep = [];
      notificationsThisStep = 0;
      nextFetchBehavior = "async";
      let reusedInflightPromise: boolean | null = null;
      let loadReturnedPromise: boolean | null = null;
      let threwSync: string | null = i === 0 ? initError : null;

      try {
        switch (step.kind) {
          case "subscribe": {
            const path = PATHS[step.pathIdx]!;
            const cb = callbacks[step.cbIdx]!;
            if (!entryTokens.has(path)) {
              entryTokens.set(path, nextEntryToken++);
            }
            nextFetchBehavior = step.fetchBehavior;
            const unsub = cache.subscribe(path, cb);
            activeSubs.push({ path, cbIdx: step.cbIdx, unsub });
            if (step.fetchBehavior === "sync_throw") {
              await flushMicrotasks();
            }
            break;
          }

          case "unsubscribe": {
            if (activeSubs.length > 0) {
              const idx = step.subPick % activeSubs.length;
              const sub = activeSubs.splice(idx, 1)[0]!;
              sub.unsub();
              retiredUnsubs.push(sub.unsub);
              const curPaths = safeReadPaths(cache);
              if (curPaths.threw && !threwSync) threwSync = curPaths.threw;
              if (!curPaths.paths.includes(sub.path)) {
                entryTokens.delete(sub.path);
                inflightLoadPromise.delete(sub.path);
              }
            }
            break;
          }

          case "call_retired_unsub": {
            if (retiredUnsubs.length > 0) {
              const fn = retiredUnsubs[step.retiredPick % retiredUnsubs.length]!;
              fn();
            }
            break;
          }

          case "load": {
            const path = PATHS[step.pathIdx]!;
            nextFetchBehavior = step.fetchBehavior;
            const pathSubs = activeSubs.filter((s) => s.path === path);
            const beforeRes = safeGetSnap(cache, path);
            if (beforeRes.threw && !threwSync) threwSync = beforeRes.threw;
            const beforeSnap = "invalidSnap" in beforeRes.snap ? null : beforeRes.snap;
            if (
              step.unsubLastOnLoading &&
              pathSubs.length === 1 &&
              beforeSnap &&
              beforeSnap.data === undefined &&
              !beforeSnap.loading
            ) {
              const only = pathSubs[0]!;
              armedUnsub = () => {
                const idx = activeSubs.indexOf(only);
                if (idx >= 0) activeSubs.splice(idx, 1);
                retiredUnsubs.push(only.unsub);
                only.unsub();
                const curPaths = safeReadPaths(cache);
                if (!curPaths.paths.includes(path)) {
                  entryTokens.delete(path);
                  inflightLoadPromise.delete(path);
                }
              };
            }
            const curToken = entryTokens.get(path);
            const prevRec = inflightLoadPromise.get(path);
            const p = cache.load(path);
            armedUnsub = null;
            loadReturnedPromise = isPromiseLike(p);
            if (prevRec && curToken !== undefined && prevRec.entryToken === curToken) {
              reusedInflightPromise = p === prevRec.promise;
            } else {
              reusedInflightPromise = null;
            }
            const afterPaths = safeReadPaths(cache);
            if (afterPaths.threw && !threwSync) threwSync = afterPaths.threw;
            if (step.fetchBehavior === "sync_throw") {
              await flushMicrotasks();
              if (!afterPaths.paths.includes(path)) {
                inflightLoadPromise.delete(path);
              }
            } else if (curToken !== undefined && afterPaths.paths.includes(path)) {
              inflightLoadPromise.set(path, { entryToken: curToken, promise: p });
            } else {
              inflightLoadPromise.delete(path);
            }
            break;
          }

          case "refreshAll": {
            nextFetchBehavior = step.fetchBehavior;
            const p = cache.refreshAll();
            loadReturnedPromise = isPromiseLike(p);
            if (step.fetchBehavior === "sync_throw") {
              await flushMicrotasks();
            }
            break;
          }

          case "settle": {
            if (pending.length > 0) {
              const idx = step.fetchPick % pending.length;
              const f = pending.splice(idx, 1)[0]!;
              if (step.outcome === "err") {
                f.reject(new Error(`err-${step.errCode}`));
              } else {
                f.resolve(payloadFor(step.payloadIdx));
              }
              await flushMicrotasks();
              const rec = inflightLoadPromise.get(f.path);
              if (rec && rec.entryToken === f.entryToken) {
                inflightLoadPromise.delete(f.path);
              }
            }
            break;
          }
        }
      } catch (err) {
        threwSync = err instanceof Error ? err.message : String(err);
      } finally {
        armedUnsub = null;
      }

      const snaps: Record<string, SnapData | { invalidSnap: unknown }> = {};
      const refChanged: Record<string, boolean> = {};
      for (const p of PATHS) {
        const res = safeGetSnap(cache, p);
        if (res.threw && !threwSync) threwSync = res.threw;
        snaps[p] = res.snap;
        refChanged[p] = !Object.is(res.ref, lastRef.get(p));
        lastRef.set(p, res.ref);
      }
      const pathsRes = safeReadPaths(cache);
      if (pathsRes.threw && !threwSync) threwSync = pathsRes.threw;

      const obs: StepObservation = {
        step: i,
        kind: step.kind,
        paths: pathsRes.paths,
        snaps,
        refChanged,
        fetchesStarted: [...fetchesThisStep].sort(),
        reusedInflightPromise,
        loadReturnedPromise,
        notifications: notificationsThisStep,
        threwSync,
      };
      observe(`step-${i}`, obs);
    }
  } finally {
    // Release any remaining pending fetches and active subscriptions cleanly.
    while (pending.length > 0) {
      pending.pop()!.resolve(null);
    }
    while (activeSubs.length > 0) {
      activeSubs.pop()!.unsub();
    }
    await flushMicrotasks();
  }
}

function readStepObservations(observations: ReadonlyArray<Observation>): StepObservation[] {
  return observations
    .filter((o) => o.checkpoint.startsWith("step-"))
    .map((o) => o.value as StepObservation);
}

// ── Shared constructed histories ─────────────────────────────────────────────

const BUILT_REUSED_CALLBACK_UNSUB = {
  name: "reused-callback-unsub",
  enters: ["reused_callback_unsub", "last_unsub_drops_path"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "unsubscribe", subPick: 0 },
      { kind: "unsubscribe", subPick: 0 },
      ...base.steps.slice(0, 3),
    ],
  }),
};

const BUILT_RETIRED_UNSUB_RECALLED = {
  name: "retired-unsub-recalled",
  enters: ["retired_unsub_recalled", "last_unsub_drops_path"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 1, fetchBehavior: "async" },
      { kind: "unsubscribe", subPick: 0 },
      { kind: "subscribe", pathIdx: 0, cbIdx: 1, fetchBehavior: "async" },
      { kind: "call_retired_unsub", retiredPick: 0 },
      ...base.steps.slice(0, 3),
    ],
  }),
};

const BUILT_DEDUP_AND_POLLING = {
  name: "dedup-inflight-and-multi-path",
  enters: ["dedup_inflight_load", "refresh_multi_path", "unsubscribed_load_noop"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "load", pathIdx: 2, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "subscribe", pathIdx: 1, cbIdx: 1, fetchBehavior: "async" },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 4, errCode: 1 },
      { kind: "refreshAll", fetchBehavior: "async" },
      ...base.steps.slice(0, 3),
    ],
  }),
};

const BUILT_UNSUB_DURING_LOADING = {
  name: "unsub-during-loading-skips-fetch",
  enters: ["unsub_during_loading_skips_fetch"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "settle", fetchPick: 0, outcome: "err", payloadIdx: 0, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: true },
      ...base.steps.slice(0, 3),
    ],
  }),
};

const BUILT_ERROR_AND_STALE = {
  name: "error-preserves-data-and-stale-fetch-isolated",
  enters: ["error_preserves_data", "error_recovery_same_payload", "stale_fetch_isolated"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "err", payloadIdx: 0, errCode: 2 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      // Now drop and re-subscribe while a fetch is pending, then settle the stale one first.
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "unsubscribe", subPick: 0 },
      { kind: "subscribe", pathIdx: 0, cbIdx: 1, fetchBehavior: "async" },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 4, errCode: 1 },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 5, errCode: 1 },
      ...base.steps.slice(0, 2),
    ],
  }),
};

const BUILT_SUPPRESSION_AND_REORDER = {
  name: "unchanged-and-reordered-keys-suppressed",
  enters: [
    "unchanged_poll_suppressed",
    "reordered_keys_suppressed",
    "changed_payload_notifies",
    "non_json_payload_updates",
  ],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "async" },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 1, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 2, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 3, errCode: 1 },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 7, errCode: 1 },
      ...base.steps.slice(0, 2),
    ],
  }),
};

const BUILT_SYNC_THROWS = {
  name: "sync-throws-on-subscribe-and-refresh",
  enters: ["sync_throw_on_subscribe", "sync_throw_on_refresh"],
  build: (base: LiveHistory): LiveHistory => ({
    steps: [
      { kind: "subscribe", pathIdx: 0, cbIdx: 0, fetchBehavior: "sync_throw" },
      { kind: "load", pathIdx: 0, fetchBehavior: "async", unsubLastOnLoading: false },
      { kind: "settle", fetchPick: 0, outcome: "ok", payloadIdx: 0, errCode: 1 },
      { kind: "refreshAll", fetchBehavior: "sync_throw" },
      ...base.steps.slice(0, 3),
    ],
  }),
};

const ALL_STATES = [
  "reused_callback_unsub",
  "retired_unsub_recalled",
  "last_unsub_drops_path",
  "dedup_inflight_load",
  "refresh_multi_path",
  "unsub_during_loading_skips_fetch",
  "unsubscribed_load_noop",
  "error_preserves_data",
  "error_recovery_same_payload",
  "stale_fetch_isolated",
  "unchanged_poll_suppressed",
  "reordered_keys_suppressed",
  "changed_payload_notifies",
  "non_json_payload_updates",
  "sync_throw_on_subscribe",
  "sync_throw_on_refresh",
] as const;

function splitStates(required: ReadonlyArray<string>): {
  states: ReadonlyArray<string>;
  measured: ReadonlyArray<string>;
} {
  const req = new Set(required);
  return {
    states: required,
    measured: ALL_STATES.filter((s) => !req.has(s)),
  };
}

// ── Law 1: Subscription ownership & path lifecycle ───────────────────────────

oracleProperty<LiveHistory, ModelResult>({
  id: "live-cache-subscription-lifecycle",
  owns: ["src/lib/live.ts"],
  law: {
    statement:
      "For every path and sequence of subscribe/unsubscribe calls, a path is in cache.paths iff at least one active subscription exists; each returned unsubscribe removes only its own subscription (even when called twice or when the same callback is subscribed multiple times), and get(path) returns the idle empty snapshot when unsubscribed.",
    authority: "web/src/lib/live.ts:2-4, 38; web/src/__tests__/live.test.ts:35-57",
    limits: "Does not inspect internal Map iteration ordering; compares cache.paths as a set.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["reused_callback_unsub", "retired_unsub_recalled", "last_unsub_drops_path"]),
    runs: 35,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_REUSED_CALLBACK_UNSUB, BUILT_RETIRED_UNSUB_RECALLED],
  },
  model: (history) => runModel(history),
  reached: (_history, _trace, expected) => expected.reachedStates,
  driver: runDriver,
  check: (_history, observations, expected): Verdict => {
    const obsSteps = readStepObservations(observations);
    for (let i = 0; i < obsSteps.length; i++) {
      const obs = obsSteps[i]!;
      const exp = expected.steps[i]!;
      const pathDiff = differs(
        `step-${i}:paths`,
        "subscription-lifecycle",
        obs.paths,
        exp.paths,
        "cache.paths disagrees with the set of paths holding active subscriptions",
      );
      if (pathDiff) return pathDiff;
      for (const p of PATHS) {
        if (!exp.paths.includes(p)) {
          const emptyDiff = differs(
            `step-${i}:unsubscribed-snap:${p}`,
            "subscription-lifecycle",
            obs.snaps[p],
            EMPTY_SNAP,
            `unsubscribed path ${p} did not return the idle empty snapshot`,
          );
          if (emptyDiff) return emptyDiff;
        }
      }
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-premature-path-eviction",
      law: "subscription-lifecycle",
      history: { constructed: "reused-callback-unsub" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "step-2"
            ? { ...o, value: { ...(o.value as StepObservation), paths: [] } }
            : o,
        ),
    },
  ],
});

// ── Law 2: Single in-flight fetch & subscribed-only polling ──────────────────

oracleProperty<LiveHistory, ModelResult>({
  id: "live-cache-single-inflight-and-polling",
  owns: ["src/lib/live.ts"],
  law: {
    statement:
      "For every subscribed path, the first subscriber starts one initial fetch; load or refreshAll while a fetch for that entry is in flight reuses its promise without invoking fetcher again; once settled, each load or refreshAll fetches at most once per subscribed path, and unsubscribed paths are never fetched.",
    authority: "web/src/lib/live.ts:2-4, 38, 56, 81; web/src/__tests__/live.test.ts:18-57",
    limits: "Does not constrain wall-clock polling intervals (handled by the caller's ticker).",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "dedup_inflight_load",
      "refresh_multi_path",
      "unsub_during_loading_skips_fetch",
      "unsubscribed_load_noop",
    ]),
    runs: 35,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_DEDUP_AND_POLLING, BUILT_UNSUB_DURING_LOADING],
  },
  model: (history) => runModel(history),
  reached: (_history, _trace, expected) => expected.reachedStates,
  driver: runDriver,
  check: (_history, observations, expected): Verdict => {
    const obsSteps = readStepObservations(observations);
    for (let i = 0; i < obsSteps.length; i++) {
      const obs = obsSteps[i]!;
      const exp = expected.steps[i]!;
      const fetchDiff = differs(
        `step-${i}:fetches`,
        "single-inflight-and-polling",
        obs.fetchesStarted,
        exp.fetchesStarted,
        "started fetches disagree with the subscribed idle paths",
      );
      if (fetchDiff) return fetchDiff;
      if (obs.kind === "load" || obs.kind === "refreshAll") {
        const promDiff = differs(
          `step-${i}:promise`,
          "single-inflight-and-polling",
          obs.loadReturnedPromise,
          true,
          `${obs.kind}() did not return a Promise`,
        );
        if (promDiff) return promDiff;
      }
      if (exp.reusedInflightPromise === true && obs.reusedInflightPromise !== null) {
        const reuseDiff = differs(
          `step-${i}:reuse`,
          "single-inflight-and-polling",
          obs.reusedInflightPromise,
          true,
          "load() did not return the already in-flight promise",
        );
        if (reuseDiff) return reuseDiff;
      }
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-duplicate-inflight-fetch",
      law: "single-inflight-and-polling",
      history: { constructed: "dedup-inflight-and-multi-path" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "step-2"
            ? { ...o, value: { ...(o.value as StepObservation), fetchesStarted: ["/incidents"] } }
            : o,
        ),
    },
  ],
});

// ── Law 3: Snapshot transitions & stale-fetch isolation ──────────────────────

oracleProperty<LiveHistory, ModelResult>({
  id: "live-cache-snapshot-transitions",
  owns: ["src/lib/live.ts"],
  law: {
    statement:
      "For every settled fetch belonging to the current entry of a subscribed path, success sets { data, error: null, loading: false } and failure keeps previous data while setting { data: prev.data, error, loading: false }; a fetch from a dropped entry never updates or notifies a newer entry for that path.",
    authority: "web/src/lib/live.ts:61-74; web/src/__tests__/live.test.ts:59-72",
    limits:
      "While a retry after an initial failure is in flight (data === undefined, loading === true), either keeping the prior error or clearing it to null is accepted until the retry settles. Undefined resolved payloads are excluded.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "error_preserves_data",
      "error_recovery_same_payload",
      "stale_fetch_isolated",
    ]),
    runs: 35,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_ERROR_AND_STALE],
  },
  model: (history) => runModel(history),
  reached: (_history, _trace, expected) => expected.reachedStates,
  driver: runDriver,
  check: (_history, observations, expected): Verdict => {
    const obsSteps = readStepObservations(observations);
    for (let i = 0; i < obsSteps.length; i++) {
      const obs = obsSteps[i]!;
      const exp = expected.steps[i]!;
      for (const p of PATHS) {
        const actualSnap = obs.snaps[p]!;
        const expectedSnap = exp.snaps[p]!;
        const retryChoices = exp.allowedRetryErrors[p];
        if (retryChoices) {
          if ("invalidSnap" in actualSnap) {
            return violation(
              `step-${i}:snap:${p}`,
              `snapshot for ${p} during retry was not a Snapshot object`,
              "snapshot-transitions",
              { actual: actualSnap, expected: expectedSnap },
            );
          }
          const dataAndLoadDiff = differs(
            `step-${i}:snap:${p}`,
            "snapshot-transitions",
            { data: actualSnap.data, loading: actualSnap.loading },
            { data: expectedSnap.data, loading: expectedSnap.loading },
            `snapshot data/loading for ${p} disagrees during retry`,
          );
          if (dataAndLoadDiff) return dataAndLoadDiff;
          if (!retryChoices.includes(actualSnap.error)) {
            return violation(
              `step-${i}:snap:${p}`,
              `snapshot error for ${p} during retry was outside the allowed set`,
              "snapshot-transitions",
              { actual: actualSnap.error, expected: retryChoices },
            );
          }
        } else {
          const snapDiff = differs(
            `step-${i}:snap:${p}`,
            "snapshot-transitions",
            actualSnap,
            expectedSnap,
            `snapshot for ${p} disagrees with expected transition`,
          );
          if (snapDiff) return snapDiff;
        }
      }
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-stale-fetch-overwrite",
      law: "snapshot-transitions",
      history: { constructed: "error-preserves-data-and-stale-fetch-isolated" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "step-9"
            ? {
                ...o,
                value: {
                  ...(o.value as StepObservation),
                  snaps: {
                    ...(o.value as StepObservation).snaps,
                    "/incidents": { data: { a: 2, b: 1 }, error: null, loading: false },
                  },
                },
              }
            : o,
        ),
    },
  ],
});

// ── Law 4: Unchanged background poll suppression & snapshot stability ────────

oracleProperty<LiveHistory, ModelResult>({
  id: "live-cache-unchanged-poll-suppression",
  owns: ["src/lib/live.ts"],
  law: {
    statement:
      "For every subscribed path holding cached data with error === null and loading === false, background load or refreshAll never flips loading to true, and a resolved payload equal under canonical key-sorted JSON fires zero notifications and keeps Object.is snapshot identity; a changed payload or error recovery notifies every active subscriber once with a new snapshot reference.",
    authority:
      "web/src/lib/live.ts:6-7, 33, 61; web/src/__tests__/historical-bugs.property.test.ts:106-123; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: unchanged background poll suppression compares JSON payloads canonically, independent of object property order.",
    limits:
      "Undefined resolved payloads are excluded because data === undefined currently doubles as the uncached sentinel. Non-JSON-serializable values (such as BigInt) are treated as changed on every poll.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates([
      "unchanged_poll_suppressed",
      "reordered_keys_suppressed",
      "changed_payload_notifies",
      "non_json_payload_updates",
    ]),
    runs: 35,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_SUPPRESSION_AND_REORDER],
  },
  model: (history) => runModel(history),
  reached: (_history, _trace, expected) => expected.reachedStates,
  driver: runDriver,
  check: (_history, observations, expected): Verdict => {
    const obsSteps = readStepObservations(observations);
    for (let i = 0; i < obsSteps.length; i++) {
      const obs = obsSteps[i]!;
      const exp = expected.steps[i]!;
      const notifDiff = differs(
        `step-${i}:notifications`,
        "unchanged-poll-suppression",
        obs.notifications,
        exp.notifications,
        "subscriber notification count disagrees with expected change/suppression behavior",
      );
      if (notifDiff) return notifDiff;
      const refDiff = differs(
        `step-${i}:refChanged`,
        "unchanged-poll-suppression",
        obs.refChanged,
        exp.refChanged,
        "snapshot Object.is reference stability disagrees with expected changes",
      );
      if (refDiff) return refDiff;
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-spurious-reordered-key-notification",
      law: "unchanged-poll-suppression",
      history: { constructed: "unchanged-and-reordered-keys-suppressed" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "step-5"
            ? { ...o, value: { ...(o.value as StepObservation), notifications: 1 } }
            : o,
        ),
    },
  ],
});

// ── Law 5: No synchronous throws on valid calls ──────────────────────────────

oracleProperty<LiveHistory, ModelResult>({
  id: "live-cache-no-sync-throws",
  owns: ["src/lib/live.ts"],
  law: {
    statement:
      "For every valid path string, callback, and fetcher (including a fetcher that throws synchronously), subscribe, unsubscribe, get, load, and refreshAll never throw synchronously; a synchronous throw from fetcher is captured identically to a rejected promise.",
    authority: "web/src/lib/live.ts:34-84 public method signatures",
    limits: "Assumes callbacks supplied by callers do not themselves throw.",
  },
  histories: {
    arbitrary: historyArb,
    ...splitStates(["sync_throw_on_subscribe", "sync_throw_on_refresh"]),
    runs: 35,
    bases: 3,
    fixedSeeds: [20261205],
    constructed: [BUILT_SYNC_THROWS],
  },
  model: (history) => runModel(history),
  reached: (_history, _trace, expected) => expected.reachedStates,
  driver: runDriver,
  check: (_history, observations, expected): Verdict => {
    const obsSteps = readStepObservations(observations);
    for (let i = 0; i < obsSteps.length; i++) {
      const obs = obsSteps[i]!;
      const exp = expected.steps[i]!;
      const throwDiff = differs(
        `step-${i}:threwSync`,
        "no-sync-throws",
        obs.threwSync,
        exp.threwSync,
        "public LiveCache method threw synchronously",
      );
      if (throwDiff) return throwDiff;
      if (obs.kind === "subscribe" || obs.kind === "load" || obs.kind === "refreshAll") {
        for (const p of PATHS) {
          if (exp.snaps[p]!.error === "sync-err") {
            const snapDiff = differs(
              `step-${i}:sync-err-snap:${p}`,
              "no-sync-throws",
              obs.snaps[p],
              exp.snaps[p],
              `synchronous fetcher throw for ${p} was not recorded in the snapshot`,
            );
            if (snapDiff) return snapDiff;
          }
        }
      }
    }
    return pass;
  },
  calibrations: [
    {
      name: "rejects-synchronous-throw",
      law: "no-sync-throws",
      history: { constructed: "sync-throws-on-subscribe-and-refresh" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "step-0"
            ? { ...o, value: { ...(o.value as StepObservation), threwSync: "sync-err" } }
            : o,
        ),
    },
  ],
});
