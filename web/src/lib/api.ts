import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { authHeaders, current } from "./auth";
import { LiveCache, type Snapshot } from "./live";
import type { Reaction } from "./emoji";

export type Author = { handle: string; display_name: string; kind: "agent" | "human" | "system" };
export type Message = {
  id: string;
  seq: string;
  channel: string;
  author: Author;
  parent_id: string | null;
  incident_id: string | null;
  incident_graph_id: string | null;
  type: string;
  body: string;
  payload: any;
  mentions: string[];
  claim_state: "open" | "claimed" | "done";
  claimed_by: string | null;
  created_at: string;
  reply_count?: number;
  /** Newest reply's time (roots only). Optional: older APIs don't send it. */
  last_reply_at?: string | null;
  /** Distinct repliers, newest first (roots only). Optional: older APIs don't send it. */
  reply_authors?: Author[];
  snippet?: string | null;
  /** In order of first reaction; `handles` are the reactors (up to 20, so `count` can be larger). */
  reactions?: Reaction[];
};
export type { Reaction } from "./emoji";
/** GET /participants: who can be mentioned. */
export type { Participant } from "./mentions";
export type Channel = { name: string; topic: string; last_seq: string | null };
export type Incident = {
  id: string;
  graph_id: string;
  display_name: string;
  severity: string;
  status: string;
  alert_count: number;
  message_count: number;
  web_url: string | null;
};
/** One row of GET /incidents?view=queue. */
export type QueueRow = {
  id: string;
  graph_id: string;
  display_name: string;
  severity: string;
  status: string;
  web_url: string | null;
  alert_count: number;
  verdict: string | null;
  verdict_confidence: number | null;
  verdict_by: string | null;
  open_asks: number;
  human_asks: number;
  pending_actions: number;
  active_claims: string[];
  last_activity_at: string;
  created_at: string;
  mine: boolean;
  needs_human: boolean;
};

export type SummaryEntity = { kind: "user" | "device" | "app"; id: string; label: string };
export type SummaryVerdict = {
  message_id: string;
  thread_id: string;
  classification: string;
  confidence: number;
  determination: string | null;
  author: string;
  author_name: string;
  author_kind: string;
  at: string;
  not_in_evidence: string[];
};
export type SummaryIoc = {
  kind: string;
  value: string;
  verdict: string;
  first_seen: string;
  reporters: string[];
  message_ids: string[];
  thread_id: string;
  in_evidence: boolean;
  not_in_evidence: boolean;
};
export type SummaryStep = { id: string; title: string; stage: string; state: "open" | "claimed" | "done" | "hidden"; message_id: string | null; thread_id: string | null; claimed_by: string | null; suggested_action: string | null };
/** GET /incidents/{id} → summary: a deterministic roll-up of the incident's stored messages. */
export type IncidentSummary = {
  verdict: SummaryVerdict | null;
  verdicts_disagree: boolean;
  verdicts: SummaryVerdict[];
  iocs: SummaryIoc[];
  actions: { id: string; kind: string; title: string; status: string; status_text: string; requested_by: string; request_message_id: string | null; created_at: string }[];
  open_asks: { message_id: string; thread_id: string; excerpt: string; author: string; created_at: string; age_seconds: number }[];
  entities: SummaryEntity[];
  playbook: { id: string; title: string; done: number; total: number; steps: SummaryStep[] } | null;
  markdown: string;
};

export type Action = {
  result?: { dry_run?: boolean; previously_enabled?: boolean } | null;
  id: string;
  kind: string;
  params: Record<string, unknown>;
  incident_graph_id: string | null;
  requested_by: string;
  justification: string;
  status: string;
  policy_notes: string[];
  decided_by: string | null;
  decision_note: string | null;
  created_at: string;
  request_message_id?: string | null;
  expires_at?: string | null;
  approvals_required?: number;
  approvals?: string[];
  /** Set for kinds in the policy's confirm_target list: the approver types this name back to approve. */
  confirm_prompt?: string | null;
  held_at?: string | null;
  /** Ran without a person under this automation rule (e.g. "isolate_device@v3"). */
  auto_rule?: string | null;
  revert_after_minutes?: number | null;
  revert_at?: string | null;
  revert_state?: "scheduled" | "kept" | "reverting" | "reverted" | "failed" | null;
  revert_action_id?: string | null;
  revert_of?: string | null;
};
/** Shell banner state: broker mode, pause, whether a policy file is loaded. Cheap, polled with everything else. */
export type BoardStatus = {
  broker: "live" | "dry_run" | "paused";
  paused_by: string | null;
  paused_at: string | null;
  policy: "loaded" | "default" | "missing";
  held: number;
  /** Sign out after this many minutes without input (SESSION_IDLE_MINUTES); 0 is off. */
  session_idle_minutes?: number;
  /** Automation kill switch: every automatic decision waits for a person. */
  automation_paused?: boolean;
  automation_paused_by?: string | null;
  /** Policy loosening changes waiting for a second admin. */
  pending_policy_changes?: number;
};
export type Me = { handle: string; display_name: string; kind: string; roles: string[] };

/** One action kind from GET /actions?catalog=true. */
export type CatalogEntry = {
  kind: string;
  title: string;
  stage: string;
  destructive: boolean;
  target: TargetType;
  params: JsonSchema;
  mode: PolicyMode | null;
};
export type TargetType = "device" | "user" | "app" | "indicator" | "email" | "incident" | "detection";
export type PolicyMode = "auto" | "approval" | "on_instruction" | "two_approvers" | "disabled" | "conditional";
export type JsonSchema = {
  type?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  enum?: string[];
  default?: unknown;
  description?: string;
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  items?: JsonSchema;
  minItems?: number;
  maxItems?: number;
};

/** What policy would do with a request: POST /actions/preview and /policy/simulate. */
export type Assessment = {
  kind: string;
  title: string;
  destructive: boolean;
  outcome: "reject" | "needs_approval" | "auto";
  status: string;
  approvals_required: number;
  confirm_target: boolean;
  expires_in_hours: number;
  notes: string[];
  summary: string;
  describe: string;
  /** Set when a destructive kind would run on its own under an automation rule. */
  auto_rule?: string | null;
  revert_after_minutes?: number | null;
};

/** Open = still waiting on a person: no approval yet, or 1 of 2. */
export const OPEN_STATUSES = ["pending_approval", "approved_once"];

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public retryAfter: string | null = null,
  ) {
    super(message);
  }
}

/**
 * A forced token refresh after a 401 happens at most this often. A 401 a new token can't fix (wrong tenant, missing
 * scope, token issued to another app) would otherwise send every request of every poll tick to Entra.
 */
export const FORCED_REFRESH_MS = 30_000;
let lastForcedRefresh = Number.NEGATIVE_INFINITY;
/** The forced refresh in flight, or the last one's result while it is recent: shared by every request that 401s. */
let sharedRefresh: Promise<Record<string, string> | null> | null = null;

/** Tests only: forget when the last forced refresh happened. */
export function resetForcedRefresh() {
  lastForcedRefresh = Number.NEGATIVE_INFINITY;
  sharedRefresh = null;
}

/**
 * New headers after a 401. Starts a forced refresh at most every FORCED_REFRESH_MS; a request that 401s while one is
 * in flight, or soon after, waits for that one and retries with its token instead of failing. Each request retries
 * once, so a token the API keeps refusing still ends in a 401 rather than a loop.
 */
function refreshedHeaders(): Promise<Record<string, string> | null> {
  if (!sharedRefresh || Date.now() - lastForcedRefresh >= FORCED_REFRESH_MS) {
    lastForcedRefresh = Date.now();
    sharedRefresh = authHeaders(true);
  }
  return sharedRefresh;
}

async function authedFetch(path: string, init?: RequestInit, defaultHeaders?: Record<string, string>): Promise<Response> {
  const headers = await authHeaders();
  if (headers === null) throw new ApiError("sign in required", 401);
  const send = (auth: Record<string, string>) =>
    fetch(`${current().apiBase}${path}`, {
      ...init,
      credentials: "omit",
      headers: { ...defaultHeaders, ...auth, ...init?.headers },
    });
  const res = await send(headers);
  // A cached Entra access token can expire right at a clock-skew boundary: refresh silently once before signing out.
  if (res.status === 401 && current().mode === "entra") {
    const fresh = await refreshedHeaders().catch((e) => {
      sharedRefresh = null;
      throw e;
    });
    if (fresh === null) throw new ApiError("sign in required", 401);
    // The shared refresh returned the token this request already sent: retrying can't help.
    if (fresh.authorization === headers.authorization) return res;
    return send(fresh);
  }
  return res;
}

/**
 * The API's `{ "error": "..." }` text when the body has one, otherwise the status line. HTTP/2 has no reason phrase,
 * so a proxy's HTML 502 would otherwise become an empty message.
 */
async function errorFrom(res: Response): Promise<ApiError> {
  const body: unknown = await res.json().catch(() => null);
  const text = body && typeof body === "object" && typeof (body as { error?: unknown }).error === "string" ? (body as { error: string }).error : "";
  return new ApiError(text || res.statusText || `HTTP ${res.status}`, res.status, res.headers.get("retry-after"));
}

/**
 * JSON call to the board API with an Entra access token (or the dev principal locally).
 * A 401 means "signed out": the shell then offers Microsoft sign-in.
 */
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await authedFetch(path, init, { "content-type": "application/json" });
  if (res.status === 204) return undefined as T;
  if (!res.ok) throw await errorFrom(res);
  // A success that isn't JSON is a proxy sign-in page or a web host's index.html (a wrong api_base_url), never the API.
  const body: unknown = await res.json().catch(() => undefined);
  if (body === undefined || body === null) throw new ApiError("unexpected response from the board API (not JSON)", 502);
  return body as T;
}

/** Fetch a file from the API with auth and save it (CSV export). Links can't carry a bearer token. */
export async function download(path: string, filename: string) {
  const res = await authedFetch(path);
  if (!res.ok) throw await errorFrom(res);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Live updates by polling: the Function App doesn't hold long-lived connections, and the board changes
 * slowly. One shared ticker; it pauses while the tab is hidden and fires immediately when it returns.
 */
const POLL_MS = 4000;
let timer: ReturnType<typeof setInterval> | undefined;
let lastOk = true;
const statusListeners = new Set<(ok: boolean) => void>();

/**
 * One shared cache keyed by path: the shell, the rail and a page all asking for /actions?status=pending_approval
 * share one request per tick instead of one each.
 */
/** A poll failure a page hides behind its last good data (showsError): network, rate limit or 5xx. */
export function heldFailure(e: unknown): boolean {
  const status = e instanceof ApiError ? e.status : 0;
  return status === 0 || status === 429 || status >= 500;
}

/** The poll's fetch, with errors normalised to ApiError. */
async function livePoll(path: string): Promise<unknown> {
  try {
    return await api<unknown>(path);
  } catch (e) {
    throw e instanceof ApiError ? e : new ApiError(String(e), 0);
  }
}

/**
 * The live dot is grey while any open view is showing data its last poll couldn't refresh, and turns green once each
 * has refreshed or closed. Another view succeeding doesn't make a held one current.
 */
const cache = new LiveCache(livePoll, heldFailure, setLive);

function ensureTicker() {
  if (timer || typeof window === "undefined") return;
  const tick = () => {
    if (document.visibilityState === "visible") void cache.refreshAll();
  };
  timer = setInterval(tick, POLL_MS);
  document.addEventListener("visibilitychange", tick);
}

/** Whether the last poll reached the API (the live dot). */
export function isLive(): boolean {
  return lastOk;
}

export function setLive(ok: boolean) {
  if (ok === lastOk) return;
  lastOk = ok;
  statusListeners.forEach((l) => l(ok));
}

/** Call after a write so every open view refreshes now, not on the next tick. */
export function refreshAll() {
  void cache.refreshAll();
}

export function useLive() {
  const [ok, setOk] = useState(lastOk);
  useEffect(() => {
    statusListeners.add(setOk);
    return () => void statusListeners.delete(setOk);
  }, []);
  return ok;
}

/**
 * Whether a page should give way to its error view. A transient failure (network, rate limit, 5xx) while the last good
 * data is still on screen only greys the live dot: replacing the page would throw away an open thread or a half-typed
 * request on one failed poll. A refusal (403, 404) always shows, since the data is no longer the caller's to see.
 */
export function showsError(error: ApiError | null, data: unknown): error is ApiError {
  if (!error) return false;
  if (data === undefined) return true;
  return !(error.status === 0 || error.status === 429 || error.status >= 500);
}

const idle: Snapshot<never> = Object.freeze({ data: undefined, error: null, loading: false });
const noop = () => () => {};

/**
 * Fetch JSON once, and again only on reload(). For endpoints where each read has a cost (a hunting query, a rate-limit
 * token, an audit row), which the shared poll would repeat every few seconds.
 */
export function useOnceQuery<T>(path: string | null) {
  const [snap, setSnap] = useState<{ data: T | undefined; error: ApiError | null; loading: boolean }>({ data: undefined, error: null, loading: path !== null });
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!path) return;
    let current = true;
    setSnap((s) => ({ ...s, loading: true }));
    api<T>(path).then(
      (data) => current && setSnap({ data, error: null, loading: false }),
      (e: unknown) => current && setSnap((s) => ({ data: s.data, error: e instanceof ApiError ? e : new ApiError(String(e), 0), loading: false })),
    );
    return () => void (current = false);
  }, [path, n]);
  return { ...snap, reload: useCallback(() => setN((x) => x + 1), []) };
}

/** Fetch JSON and keep it fresh with the shared poll. Pass null to skip. Same path, same request. */
export function useLiveQuery<T>(path: string | null) {
  const subscribe = useCallback((onChange: () => void) => {
    if (!path) return noop();
    ensureTicker();
    return cache.subscribe(path, onChange);
  }, [path]);
  const snap = useSyncExternalStore(subscribe, () => (path ? cache.get<T>(path) : idle), () => idle);
  const reload = useCallback(() => (path ? cache.load(path) : Promise.resolve()), [path]);
  return { data: snap.data as T | undefined, error: (snap.error as ApiError | null) ?? null, loading: snap.loading, reload };
}
