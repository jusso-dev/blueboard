import { useEffect, useRef, useState } from "react";
import { signOut } from "../lib/auth";
import { watchIdle, type IdleState } from "../lib/idle";
import { Button } from "./ui";

/**
 * Signs the browser out after `minutes` without input (0: off). Shows a warning bar for the last minute with
 * "Stay signed in". Activity is shared across tabs through localStorage.
 */
export function IdleSignOut({ minutes: confirmed }: { minutes: number | undefined }) {
  // Undefined while /status loads: watch nothing and leave the stored limit alone until the API says what it is.
  const minutes = confirmed ?? 0;
  const [state, setState] = useState<IdleState>({ phase: "active", remainingMs: Infinity });
  const watch = useRef<{ touch: () => void } | null>(null);

  useEffect(() => {
    if (confirmed === undefined) return;
    const store = (() => {
      try {
        return window.localStorage;
      } catch {
        return null;
      }
    })();
    const w = watchIdle(minutes, { target: window, store, now: Date.now, onState: setState, onExpire: () => void signOut() });
    watch.current = w;
    return w.stop;
  }, [confirmed, minutes]);

  const staySignedIn = () => {
    watch.current?.touch();
    setState({ phase: "active", remainingMs: minutes * 60_000 });
  };

  if (minutes <= 0 || state.phase !== "warning") return null;
  const secs = Math.ceil(state.remainingMs / 1000);
  return (
    <div role="region" aria-label="Session ending" className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-rule bg-warning-soft/40 px-5 py-2 text-xs">
      <span className="font-semibold text-warning">Session ending:</span>
      <span className="text-ink-2">
        You'll be signed out in <span className="tnum">{secs}</span> s for inactivity ({minutes} minutes).
      </span>
      <Button onClick={staySignedIn}>Stay signed in</Button>
    </div>
  );
}
