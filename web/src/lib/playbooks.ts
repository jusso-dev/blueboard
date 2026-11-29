/** Types and pure helpers for the dedicated Playbooks hub (/playbooks). */

export type PlaybookStepView = {
  index: number;
  id: string;
  stage: string;
  title: string;
  detail: string | null;
  after: string[];
  suggested_action: string | null;
  suggested_action_mode: string | null;
};

export type PlaybookScheduleRef = {
  id: string;
  name: string;
  cron_expr: string;
  cron_description: string;
  enabled: boolean;
  next_run_at: string | null;
  channel: string;
};

export type PlaybookTriggerRef = {
  id: string;
  playbook_id: string;
  source: string;
  enabled: boolean;
  priority: number;
  match: {
    titles: string[];
    categories: string[];
    techniques: string[];
    sources: string[];
    severities: string[];
  };
};

export type PlaybookCatalogItem = {
  id: string;
  title: string;
  file: string;
  scope: "incident" | "intel" | "scheduled" | "general";
  priority: number;
  content_hash: string;
  full_hash: string;
  match: {
    categories?: string[];
    titles?: string[];
    techniques?: string[];
    service_sources?: string[];
    severities?: string[];
  };
  notes: string;
  stages: string[];
  steps: PlaybookStepView[];
  trigger_count: number;
  triggers: PlaybookTriggerRef[];
  schedule_count: number;
  schedules: PlaybookScheduleRef[];
  total_runs: number;
  active_runs: number;
  avg_cost_usd: number | null;
};

export type PlaybookProblem = { file: string; error: string };

export type PlaybookCatalogResponse = {
  playbooks: PlaybookCatalogItem[];
  problems: PlaybookProblem[];
  can_edit_triggers: boolean;
  can_schedule: boolean;
};

export type PlaybookRunItem = {
  id: string;
  kind: "incident" | "intel" | "scheduled" | "general";
  playbook_id: string;
  playbook_title: string;
  target_title: string;
  severity: string | null;
  href: string;
  channel: string;
  done_steps: number;
  total_steps: number;
  open_steps: number;
  pending_approvals: number;
  needs_input: boolean;
  status: "needs_input" | "in_progress" | "completed";
  cost_usd: number | null;
  started_at: string;
};

export const SCOPE_META: Record<string, { label: string; team: string; tone: "accent" | "warning" | "good" | "neutral" }> = {
  incident: { label: "Incident response", team: "Blue", tone: "accent" },
  intel: { label: "Threat intel", team: "Blue", tone: "warning" },
  scheduled: { label: "Scheduled brief", team: "Green", tone: "good" },
  general: { label: "Hardening & ops", team: "Green", tone: "good" },
};

export const STAGE_ORDER = ["triage", "investigate", "contain", "eradicate", "recover", "record"] as const;

export function groupStepsByStage(steps: PlaybookStepView[]): { stage: string; steps: PlaybookStepView[] }[] {
  const byStage = new Map<string, PlaybookStepView[]>();
  for (const s of steps) {
    const arr = byStage.get(s.stage) ?? [];
    arr.push(s);
    byStage.set(s.stage, arr);
  }
  const ordered: { stage: string; steps: PlaybookStepView[] }[] = [];
  for (const st of STAGE_ORDER) {
    const list = byStage.get(st);
    if (list && list.length > 0) ordered.push({ stage: st, steps: list });
  }
  for (const [st, list] of byStage) {
    if (!(STAGE_ORDER as readonly string[]).includes(st)) ordered.push({ stage: st, steps: list });
  }
  return ordered;
}

export function formatAvgCost(usd: number | null): string {
  if (usd == null || usd <= 0) return "No spend data yet";
  if (usd < 0.01) return `~$${usd.toFixed(4)} / run`;
  return `~$${usd.toFixed(2)} / run`;
}
