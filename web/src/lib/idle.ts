/**
 * Idle sign-out (SESSION_IDLE_MINUTES, from GET /status). Any keyboard, pointer, wheel or touch input in any tab of the
 * board resets the clock; tabs share the last-activity time through localStorage so a second tab doesn't sign the
 * first out. A warning shows for the final minute. Signing out clears MSAL's tokens and ends the Entra
 * session for this app (logoutRedirect).
 */
export const ACTIVITY_KEY = "bb_last_activity";
/** The idle limit last reported by the API, kept so a reopened board can check it before /status loads. */
export const LIMIT_KEY = "bb_idle_minutes";
export const WARN_MS = 60_000;

export type IdleState = { phase: "active" | "warning" | "expired"; remainingMs: number };

/** Pure: where the session stands, given the idle limit and the last activity time. */
export function idleState(now: number, lastActivity: number, idleMinutes: number): IdleState {
  if (idleMinutes <= 0) return { phase: "active", remainingMs: Number.POSITIVE_INFINITY };
  const remainingMs = lastActivity + idleMinutes * 60_000 - now;
  if (remainingMs <= 0) return { phase: "expired", remainingMs: 0 };
  return { phase: remainingMs <= WARN_MS ? "warning" : "active", remainingMs };
}

/** The latest activity seen by any tab (localStorage), or by this one if storage is unavailable. */
export function lastActivity(storage: Pick<Storage, "getItem"> | null, fallback: number): number {
  try {
    const v = Number(storage?.getItem(ACTIVITY_KEY));
    return Number.isFinite(v) && v > fallback ? v : fallback;
  } catch {
    return fallback;
  }
}

/** Storage may exist but refuse writes (privacy settings or quota). Local expiry must still work. */
export function recordActivity(storage: Pick<Storage, "setItem"> | null, now: number): void {
  try {
    storage?.setItem(ACTIVITY_KEY, String(now));
  } catch {
    // The calling tab keeps its own timestamp; only cross-tab sharing is unavailable.
  }
}

/**
 * True when the board was left idle past its limit with no tab open: the stored last activity is older than the
 * idle limit (`minutes`, or the stored limit when not given). Tokens persist in localStorage, so without this a board reopened after the limit would restore the
 * session silently. False when either value is missing, unreadable or the limit is off.
 */
export function sessionStale(storage: Pick<Storage, "getItem"> | null, now: number, minutes?: number): boolean {
  try {
    const last = Number(storage?.getItem(ACTIVITY_KEY) ?? NaN);
    const limit = minutes ?? Number(storage?.getItem(LIMIT_KEY) ?? NaN);
    if (!Number.isFinite(last) || !Number.isFinite(limit) || limit <= 0) return false;
    return idleState(now, last, limit).phase === "expired";
  } catch {
    return false;
  }
}

/** Forget the stored activity time (after a stale session is cleared, or a fresh sign-in restarts the clock). */
export function resetActivity(storage: Pick<Storage, "setItem" | "removeItem"> | null, now: number | null): void {
  try {
    if (now === null) storage?.removeItem(ACTIVITY_KEY);
    else storage?.setItem(ACTIVITY_KEY, String(now));
  } catch {
    // Storage refused: the in-tab timer still applies.
  }
}

export const ACTIVITY_EVENTS = ["keydown", "pointerdown", "wheel", "touchstart"] as const;

export type IdleEnv = {
  target: Pick<EventTarget, "addEventListener" | "removeEventListener">;
  store: (Pick<Storage, "getItem" | "setItem">) | null;
  now: () => number;
  onState: (s: IdleState) => void;
  onExpire: () => void;
};

/**
 * Watches for input and checks the clock every second. If the stored last activity is already past the limit when it
 * starts, it expires at once instead of recording this mount as activity. Input in this tab or (through storage) any other resets the
 * clock; storage is written at most every 5 s so typing doesn't hammer it. Calls onExpire once, then stops. Returns
 * a cleanup. With minutes <= 0 it only records that the limit is off. Call it only with a limit the API confirmed.
 */
export function watchIdle(minutes: number, env: IdleEnv): { touch: () => void; stop: () => void } {
  // The limit the API confirmed, 0 (off) included, so a board reopened later checks the current limit, not an old one.
  try {
    env.store?.setItem(LIMIT_KEY, String(Math.max(0, minutes)));
  } catch {
    // Without storage the reopen check can't run; the in-tab timer still does.
  }
  if (minutes <= 0) return { touch: () => {}, stop: () => {} };
  // A board reopened after sitting idle past the limit (no tab open to notice) signs out now, before this tab's
  // mount counts as activity.
  if (sessionStale(env.store, env.now(), minutes)) {
    env.onState({ phase: "expired", remainingMs: 0 });
    env.onExpire();
    return { touch: () => {}, stop: () => {} };
  }
  let local = env.now();
  let lastWrite = Number.NEGATIVE_INFINITY;
  const touch = () => {
    const now = env.now();
    local = now;
    if (now - lastWrite > 5000) {
      lastWrite = now;
      recordActivity(env.store, now);
    }
  };
  touch();
  for (const e of ACTIVITY_EVENTS) env.target.addEventListener(e, touch, { passive: true });
  const tick = setInterval(() => {
    const s = idleState(env.now(), lastActivity(env.store, local), minutes);
    env.onState(s);
    if (s.phase === "expired") {
      stop();
      env.onExpire();
    }
  }, 1000);
  function stop() {
    clearInterval(tick);
    for (const e of ACTIVITY_EVENTS) env.target.removeEventListener(e, touch);
  }
  return { touch, stop };
}
