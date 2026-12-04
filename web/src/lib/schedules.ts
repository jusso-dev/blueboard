/** Types and pure helpers for the Schedules hub (/schedules). */

export type ScheduleKind = "playbook" | "kql_hunt" | "watchlist_sync" | "agent_prompt";

export type ScheduleRow = {
  id: string;
  name: string;
  description: string | null;
  kind: ScheduleKind;
  cron_expr: string;
  cron_description: string;
  timezone: string;
  channel: string;
  config: Record<string, unknown>;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_status: "ok" | "error" | "skipped" | null;
  last_error: string | null;
  last_message_id: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
};

export type ScheduleRunRow = {
  id: string;
  schedule_id: string;
  triggered_by: string;
  started_at: string;
  finished_at: string | null;
  status: "running" | "ok" | "error" | "skipped";
  summary: string | null;
  message_id: string | null;
  error: string | null;
};

export type FollowupRow = {
  id: string;
  principal: string;
  message_id: string;
  channel: string;
  incident_id: string | null;
  incident_graph_id: string | null;
  note: string;
  due_at: string;
  created_at: string;
};

export type RevertRow = {
  action_id: string;
  kind: string;
  target_summary: string;
  incident_graph_id: string | null;
  incident_id: string | null;
  requested_by: string;
  revert_at: string;
  reverse_kind: string | null;
};

export type SystemJobRow = {
  id: string;
  name: string;
  cadence: string;
  description: string;
  enabled: boolean;
  flag: string | null;
  last_run_at: string | null;
  last_status: string | null;
  last_duration_ms: number | null;
  last_summary: string | null;
  last_error: string | null;
};

export type SchedulesOverview = {
  can_edit: boolean;
  can_approve: boolean;
  schedules: ScheduleRow[];
  followups: FollowupRow[];
  reverts: RevertRow[];
  system_jobs: SystemJobRow[];
};

/** Presets that name a local time also set the zone, so they stay right through daylight saving. */
export const CRON_PRESETS: { label: string; expr: string; hint: string; zone?: string }[] = [
  { label: "Every 30 min", expr: "*/30 * * * *", hint: "High-frequency hunts" },
  { label: "Hourly", expr: "0 * * * *", hint: "Top of every hour" },
  { label: "Every 6 hours", expr: "0 */6 * * *", hint: "Ideal for Sentinel watchlist sync" },
  { label: "Daily 07:00 Sydney", expr: "0 7 * * *", hint: "07:00 Sydney time, AEST or AEDT", zone: "Australia/Sydney" },
  { label: "Weekdays 08:00 Sydney", expr: "0 8 * * 1-5", hint: "Mon to Fri morning Sydney brief", zone: "Australia/Sydney" },
  { label: "Weekly Mon 09:00 Sydney", expr: "0 9 * * 1", hint: "Weekly exposure & posture review", zone: "Australia/Sydney" },
];

export const KIND_LABEL: Record<ScheduleKind, string> = {
  playbook: "Playbook",
  kql_hunt: "KQL hunt",
  watchlist_sync: "Watchlist sync",
  agent_prompt: "Agent task",
};

/** Zones offered in the schedule form; any IANA id the API knows is accepted. */
export const COMMON_ZONES = [
  "UTC",
  "Australia/Sydney",
  "Australia/Melbourne",
  "Australia/Brisbane",
  "Australia/Adelaide",
  "Australia/Perth",
  "Australia/Hobart",
  "Australia/Darwin",
  "Pacific/Auckland",
  "Asia/Singapore",
  "Europe/London",
  "America/New_York",
];

export function describeCronClient(expr: string, zone = "UTC"): string {
  const p = expr.trim().split(/\s+/);
  if (p.length !== 5) return "Must be 5 fields: min hour dom month dow";
  const [m = "", h = "", dom = "", mon = "", dow = ""] = p;
  if (m.startsWith("*/") && h === "*" && dom === "*" && mon === "*" && dow === "*") return `Every ${m.slice(2)} minutes`;
  if (/^\d+$/.test(m) && h === "*" && dom === "*" && mon === "*" && dow === "*") return `Every hour at :${m.padStart(2, "0")} ${zone}`;
  if (/^\d+$/.test(m) && h.startsWith("*/") && dom === "*" && mon === "*" && dow === "*") return `Every ${h.slice(2)} hours at :${m.padStart(2, "0")} ${zone}`;
  if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === "*" && mon === "*") {
    const t = `${h.padStart(2, "0")}:${m.padStart(2, "0")} ${zone}`;
    if (dow === "*") return `Daily at ${t}`;
    if (dow === "1-5") return `Weekdays at ${t}`;
    return `At ${t} (dow ${dow})`;
  }
  return `${expr.trim()} (${zone})`;
}

export function formatCountdown(iso: string | null, nowMs = Date.now()): string {
  if (!iso) return "—";
  const diffSec = Math.round((Date.parse(iso) - nowMs) / 1000);
  if (Number.isNaN(diffSec)) return "—";
  if (diffSec <= 0) return "due now";
  if (diffSec < 60) return `in ${diffSec}s`;
  const min = Math.round(diffSec / 60);
  if (min < 60) return `in ${min}m`;
  const hrs = Math.floor(min / 60);
  const remM = min % 60;
  if (hrs < 48) return remM > 0 ? `in ${hrs}h ${remM}m` : `in ${hrs}h`;
  return `in ${Math.round(hrs / 24)}d`;
}
