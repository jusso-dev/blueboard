/**
 * Shared live-query cache (PERF-01). One entry per API path: however many components ask for the same path,
 * the board gets one request per poll tick and every subscriber gets the same result. Entries with no
 * subscribers are dropped, and a fetch already in flight is never started twice.
 *
 * Background polls skip subscriber notifications when the serialized payload is unchanged, avoiding
 * whole-tree React re-renders on idle 4-second ticks.
 *
 * Kept free of React and auth so it can be unit-tested with a fake fetcher.
 */
export type Snapshot<T> = { data: T | undefined; error: unknown; loading: boolean };

type Subscriber = { fn: () => void };

type Entry = {
  snap: Snapshot<unknown>;
  lastJson: string | undefined;
  subscribers: Set<Subscriber>;
  inflight: Promise<void> | null;
  stale: boolean;
};

function stableJson(value: unknown): string | undefined {
  try {
    return JSON.stringify(value, (_k, v: unknown) => {
      if (v !== null && typeof v === "object" && !Array.isArray(v)) {
        const rec = v as Record<string, unknown>;
        const sorted: Record<string, unknown> = {};
        for (const key of Object.keys(rec).sort()) sorted[key] = rec[key];
        return sorted;
      }
      return v;
    });
  } catch {
    return undefined;
  }
}

export class LiveCache {
  private entries = new Map<string, Entry>();

  /**
   * held: whether a failure leaves the last good data on screen as stale (network, rate limit, 5xx), as opposed to a
   * refusal the page shows. onHealth: called with true when no subscribed path is held stale, false otherwise. Only
   * the current entry for a path counts, so a late result for a view that closed (or closed and reopened) can't
   * change it.
   */
  constructor(
    private fetcher: (path: string) => Promise<unknown>,
    private held: (error: unknown) => boolean = () => false,
    private onHealth: (ok: boolean) => void = () => {},
  ) {}

  /** Snapshot for a path (stable object until it changes, as useSyncExternalStore needs). */
  get<T>(path: string): Snapshot<T> {
    return (this.entries.get(path)?.snap ?? EMPTY) as Snapshot<T>;
  }

  /** Start receiving updates for a path; fetches it if this is the first subscriber. Returns the unsubscribe. */
  subscribe(path: string, onChange: () => void): () => void {
    let e = this.entries.get(path);
    const first = !e;
    if (!e) {
      e = { snap: EMPTY, lastJson: undefined, subscribers: new Set(), inflight: null, stale: false };
      this.entries.set(path, e);
    }
    const sub: Subscriber = { fn: onChange };
    e.subscribers.add(sub);
    if (first) void this.load(path);
    let active = true;
    return () => {
      if (!active) return;
      active = false;
      e.subscribers.delete(sub);
      if (e.subscribers.size === 0 && this.entries.get(path) === e) {
        this.entries.delete(path);
        if (e.stale) this.report();
      }
    };
  }

  /** Refetch one path now (shared with any fetch already running for it). */
  load(path: string): Promise<void> {
    const e = this.entries.get(path);
    if (!e) return Promise.resolve();
    if (e.inflight) return e.inflight;
    // Only flip loading:true on initial load (when no data is cached yet); avoids 2x re-renders on every background poll.
    if (e.snap.data === undefined && !e.snap.loading) {
      this.set(e, { ...e.snap, loading: true });
      if (this.entries.get(path) !== e) return Promise.resolve();
    }
    let req: Promise<unknown>;
    try {
      req = Promise.resolve(this.fetcher(path));
    } catch (err) {
      req = Promise.reject(err);
    }
    e.inflight = req.then(
      (data) => {
        this.mark(e, false);
        const json = stableJson(data);
        if (json !== undefined && json === e.lastJson && e.snap.error === null && !e.snap.loading) {
          return;
        }
        e.lastJson = json;
        this.set(e, { data, error: null, loading: false });
      },
      (error: unknown) => {
        this.mark(e, this.held(error));
        this.set(e, { data: e.snap.data, error, loading: false });
      },
    ).finally(() => {
      e.inflight = null;
    });
    return e.inflight;
  }

  /** One poll tick: one request per subscribed path. */
  refreshAll(): Promise<void> {
    return Promise.all([...this.entries.keys()].map((p) => this.load(p))).then(() => undefined);
  }

  get paths(): string[] {
    return [...this.entries.keys()];
  }

  /** True when no subscribed path is showing data its last poll failed to refresh. */
  get healthy(): boolean {
    for (const e of this.entries.values()) if (e.stale) return false;
    return true;
  }

  private mark(e: Entry, stale: boolean) {
    if (e.stale === stale) return;
    e.stale = stale;
    // An entry already dropped (its view closed) no longer affects health.
    if ([...this.entries.values()].includes(e)) this.report();
  }

  private report() {
    this.onHealth(this.healthy);
  }

  private set(e: Entry, snap: Snapshot<unknown>) {
    e.snap = snap;
    e.subscribers.forEach((s) => s.fn());
  }
}

const EMPTY: Snapshot<never> = Object.freeze({ data: undefined, error: null, loading: false });
