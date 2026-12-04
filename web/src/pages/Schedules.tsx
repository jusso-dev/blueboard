import { useEffect, useId, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { PageHeader } from "../components/shell";
import { api, refreshAll, useLiveQuery, type Channel } from "../lib/api";
import {
  COMMON_ZONES,
  CRON_PRESETS,
  describeCronClient,
  formatCountdown,
  KIND_LABEL,
  type ScheduleKind,
  type ScheduleRow,
  type ScheduleRunRow,
  type SchedulesOverview,
} from "../lib/schedules";
import type { PlaybookCatalogResponse } from "../lib/playbooks";
import type { WatchlistSummary } from "../lib/watchlists";
import { Button, cx, Empty, ErrorLine, Input, Segmented, Select, Tag, Time } from "../components/ui";

type Tab = "recurring" | "upcoming" | "system";

/**
 * Schedules Hub (/schedules): cleanly shows recurring SOC schedules we set up (playbooks, KQL hunts, Sentinel
 * watchlist syncs, agent briefs), pending one-shot follow-ups and scheduled action auto-reverts, plus live status of
 * blueboard's built-in platform timers.
 */
export default function SchedulesPage() {
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState<Tab>("recurring");
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<ScheduleRow | null>(null);
  const [historyId, setHistoryId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const { data, error } = useLiveQuery<SchedulesOverview>("/schedules");
  const { data: playbooks } = useLiveQuery<PlaybookCatalogResponse>("/playbooks/catalog");
  const { data: watchlists } = useLiveQuery<WatchlistSummary[]>("/watchlists");
  const { data: channels } = useLiveQuery<Channel[]>("/channels");

  const presetPlaybook = params.get("new_playbook");
  const presetWatchlist = params.get("new_watchlist");
  useEffect(() => {
    if (presetPlaybook || presetWatchlist) {
      setTab("recurring");
      setEditing(null);
      setShowForm(true);
    }
  }, [presetPlaybook, presetWatchlist]);

  const activeCount = useMemo(() => (data?.schedules ?? []).filter((s) => s.enabled).length, [data]);
  const upcomingCount = (data?.followups.length ?? 0) + (data?.reverts.length ?? 0);
  const nextSchedule = useMemo(
    () => (data?.schedules ?? []).filter((s) => s.enabled && s.next_run_at).sort((a, b) => Date.parse(a.next_run_at!) - Date.parse(b.next_run_at!))[0] ?? null,
    [data],
  );

  const act = async (id: string, fn: () => Promise<unknown>) => {
    setBusyId(id);
    setErr(null);
    try {
      await fn();
      refreshAll();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Schedules"
        sub="Recurring SOC playbooks, KQL hunts, Sentinel watchlist syncs, pending follow-ups, scheduled auto-reverts and built-in platform timers — in one place."
      >
        {data?.can_edit && (
          <Button
            variant={showForm ? "secondary" : "primary"}
            onClick={() => {
              setEditing(null);
              setShowForm((v) => !v);
              if (presetPlaybook || presetWatchlist) setParams({});
            }}
          >
            {showForm ? "Close form" : "New schedule"}
          </Button>
        )}
      </PageHeader>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {error && <Empty title="Couldn't load schedules">{error.message}</Empty>}

        {data && (
          <>
            <section className="grid grid-cols-4 border-b border-rule max-lg:grid-cols-2 max-sm:grid-cols-1">
              <SummaryTile label="Active schedules" value={String(activeCount)} hint={`${data.schedules.length} total configured`} />
              <SummaryTile
                label="Next scheduled run"
                value={nextSchedule ? formatCountdown(nextSchedule.next_run_at) : "None"}
                hint={nextSchedule ? `${nextSchedule.name} (${nextSchedule.cron_description})` : "Create a recurring schedule"}
              />
              <SummaryTile
                label="Follow-ups & auto-reverts"
                value={String(upcomingCount)}
                hint={`${data.followups.length} follow-up(s) · ${data.reverts.length} auto-revert(s)`}
              />
              <SummaryTile
                label="System timers"
                value={`${data.system_jobs.filter((j) => j.enabled).length} / ${data.system_jobs.length}`}
                hint="Built-in platform jobs enabled"
              />
            </section>

            <div className="flex flex-wrap items-center gap-3 border-b border-rule px-6 py-3 max-sm:px-4">
              <Segmented
                label="Schedules section"
                value={tab}
                onChange={setTab}
                options={[
                  { value: "recurring", label: `Recurring (${data.schedules.length})` },
                  { value: "upcoming", label: `Follow-ups & reverts (${upcomingCount})` },
                  { value: "system", label: `System jobs (${data.system_jobs.length})` },
                ]}
              />
              {err && <ErrorLine>{err}</ErrorLine>}
            </div>

            {showForm && data.can_edit && (
              <ScheduleForm
                initial={editing}
                presetPlaybook={presetPlaybook}
                presetWatchlist={presetWatchlist}
                playbooks={playbooks?.playbooks ?? []}
                watchlists={watchlists ?? []}
                channels={channels ?? []}
                onDone={() => {
                  setShowForm(false);
                  setEditing(null);
                  if (presetPlaybook || presetWatchlist) setParams({});
                }}
              />
            )}

            {tab === "recurring" && (
              <section className="px-6 py-4 max-sm:px-4">
                {data.schedules.length === 0 ? (
                  <Empty title="No recurring schedules set up yet">
                    Set up a daily morning SOC threat brief, a 6-hourly Sentinel watchlist sync, or a scheduled KQL hunt. Schedules never run brokered write actions directly.
                  </Empty>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-rule">
                    <table className="w-full min-w-[58rem] text-left text-xs">
                      <thead className="label border-b border-rule bg-paper-2">
                        <tr>
                          <th className="px-3 py-2 font-normal">Schedule</th>
                          <th className="px-3 py-2 font-normal">Kind &amp; target</th>
                          <th className="px-3 py-2 font-normal">Cadence</th>
                          <th className="px-3 py-2 font-normal">Next run</th>
                          <th className="px-3 py-2 font-normal">Last run</th>
                          <th className="px-3 py-2 text-right font-normal">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.schedules.map((s) => (
                          <tr key={s.id} className={cx("border-t border-rule align-top hover:bg-paper-2/50", !s.enabled && "opacity-65")}>
                            <td className="px-3 py-2.5">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-ui font-medium text-ink">{s.name}</span>
                                <Tag tone={s.enabled ? "good" : "neutral"}>{s.enabled ? "active" : "paused"}</Tag>
                              </div>
                              {s.description && <p className="mt-0.5 text-muted">{s.description}</p>}
                              <p className="mt-0.5 font-mono text-meta text-faint">
                                #{s.channel}
                                {s.created_by ? ` · by @${s.created_by}` : ""}
                              </p>
                            </td>
                            <td className="px-3 py-2.5">
                              <Tag tone="accent">{KIND_LABEL[s.kind]}</Tag>
                              <p className="mt-1 font-mono text-ink-2">{describeConfig(s)}</p>
                            </td>
                            <td className="px-3 py-2.5">
                              <p className="text-ink-2">{s.cron_description}</p>
                              <p className="font-mono text-meta text-faint">
                                {s.cron_expr} · {s.timezone}
                              </p>
                            </td>
                            <td className="tnum px-3 py-2.5">
                              {s.enabled && s.next_run_at ? (
                                <>
                                  <p className="font-medium text-ink-2">{formatCountdown(s.next_run_at)}</p>
                                  <p className="text-meta text-faint">
                                    <Time iso={s.next_run_at} />
                                  </p>
                                </>
                              ) : (
                                <span className="text-faint">paused</span>
                              )}
                            </td>
                            <td className="px-3 py-2.5">
                              {s.last_run_at ? (
                                <>
                                  <div className="flex items-center gap-1.5">
                                    <Tag tone={s.last_status === "ok" ? "good" : s.last_status === "error" ? "critical" : "neutral"}>
                                      {s.last_status ?? "ok"}
                                    </Tag>
                                    <Time iso={s.last_run_at} />
                                  </div>
                                  {s.last_error && <p className="mt-0.5 text-critical [overflow-wrap:anywhere]">{s.last_error}</p>}
                                  {s.last_message_id && (
                                    <Link to={`/channels/${encodeURIComponent(s.channel)}#m-${s.last_message_id}`} className="mt-0.5 block text-meta text-accent hover:underline">
                                      Open last post ↗
                                    </Link>
                                  )}
                                </>
                              ) : (
                                <span className="text-faint">not run yet</span>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right">
                              <div className="inline-flex flex-wrap justify-end gap-1">
                                <Button size="sm" variant="ghost" onClick={() => setHistoryId(historyId === s.id ? null : s.id)}>
                                  {historyId === s.id ? "Hide runs" : "History"}
                                </Button>
                                {data.can_edit && (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      loading={busyId === `run:${s.id}`}
                                      onClick={() => void act(`run:${s.id}`, () => api(`/schedules/${s.id}/run`, { method: "POST", body: "{}" }))}
                                    >
                                      Run now
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      loading={busyId === `tog:${s.id}`}
                                      onClick={() => void act(`tog:${s.id}`, () => api(`/schedules/${s.id}/toggle`, { method: "POST", body: JSON.stringify({ enabled: !s.enabled }) }))}
                                    >
                                      {s.enabled ? "Pause" : "Enable"}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      onClick={() => {
                                        setEditing(s);
                                        setShowForm(true);
                                      }}
                                    >
                                      Edit
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="danger"
                                      loading={busyId === `del:${s.id}`}
                                      onClick={() => void act(`del:${s.id}`, () => api(`/schedules/${s.id}`, { method: "DELETE" }))}
                                    >
                                      Delete
                                    </Button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {historyId && <ScheduleHistory scheduleId={historyId} onClose={() => setHistoryId(null)} />}
              </section>
            )}

            {tab === "upcoming" && (
              <div className="divide-y divide-rule">
                <section className="px-6 py-4 max-sm:px-4">
                  <h2 className="label pb-2 text-ink-2">Scheduled automatic reverts ({data.reverts.length})</h2>
                  <p className="pb-3 text-xs text-muted">
                    Reversible containment actions with <code className="font-mono">revert_after_minutes</code> set. Approvers can keep the containment in place or revert immediately.
                  </p>
                  {data.reverts.length === 0 ? (
                    <p className="text-xs text-faint">No automatic reverts currently scheduled.</p>
                  ) : (
                    <ul className="space-y-2">
                      {data.reverts.map((rv) => (
                        <li key={rv.action_id} className="flex flex-wrap items-center gap-3 rounded-lg border border-rule bg-paper-2/50 px-3.5 py-2.5 text-xs">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Tag tone="warning">{rv.kind}</Tag>
                              <span className="font-mono text-ink">{rv.target_summary || rv.action_id}</span>
                              {rv.reverse_kind && <span className="text-muted">→ {rv.reverse_kind}</span>}
                            </div>
                            <p className="mt-1 text-muted">
                              Reverts {formatCountdown(rv.revert_at)} (<Time iso={rv.revert_at} />) · requested by @{rv.requested_by}
                              {rv.incident_id && (
                                <>
                                  {" · "}
                                  <Link to={`/incidents/${rv.incident_id}`} className="text-accent hover:underline">
                                    INC {rv.incident_graph_id}
                                  </Link>
                                </>
                              )}
                            </p>
                          </div>
                          {data.can_approve && (
                            <div className="flex items-center gap-1.5">
                              <Button
                                size="sm"
                                variant="secondary"
                                loading={busyId === `keep:${rv.action_id}`}
                                onClick={() =>
                                  void act(`keep:${rv.action_id}`, () =>
                                    api(`/actions/${rv.action_id}/revert`, { method: "POST", body: JSON.stringify({ op: "keep", note: "Kept from Schedules hub" }) }),
                                  )
                                }
                              >
                                Keep
                              </Button>
                              <Button
                                size="sm"
                                variant="danger"
                                loading={busyId === `rev:${rv.action_id}`}
                                onClick={() =>
                                  void act(`rev:${rv.action_id}`, () =>
                                    api(`/actions/${rv.action_id}/revert`, { method: "POST", body: JSON.stringify({ op: "revert_now", note: "Reverted from Schedules hub" }) }),
                                  )
                                }
                              >
                                Revert now
                              </Button>
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="px-6 py-4 max-sm:px-4">
                  <h2 className="label pb-2 text-ink-2">Pending one-shot follow-ups ({data.followups.length})</h2>
                  <p className="pb-3 text-xs text-muted">
                    Reminders scheduled by agents or analysts via <code className="font-mono">schedule_followup</code>. At due time the board posts a reply @mentioning the owner.
                  </p>
                  {data.followups.length === 0 ? (
                    <p className="text-xs text-faint">No pending follow-ups.</p>
                  ) : (
                    <ul className="space-y-2">
                      {data.followups.map((f) => (
                        <li key={f.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-rule bg-paper-2/50 px-3.5 py-2.5 text-xs">
                          <div className="min-w-0 flex-1">
                            <p className="text-ink">{f.note}</p>
                            <p className="mt-0.5 text-muted">
                              For <span className="font-mono text-ink-2">@{f.principal}</span> · due {formatCountdown(f.due_at)} (<Time iso={f.due_at} />) ·{" "}
                              <Link
                                to={f.incident_id ? `/incidents/${f.incident_id}` : `/channels/${encodeURIComponent(f.channel)}#m-${f.message_id}`}
                                className="text-accent hover:underline"
                              >
                                {f.incident_graph_id ? `INC ${f.incident_graph_id}` : `#${f.channel}`}
                              </Link>
                            </p>
                          </div>
                          <Button
                            size="sm"
                            variant="ghost"
                            loading={busyId === `fup:${f.id}`}
                            onClick={() => void act(`fup:${f.id}`, () => api(`/schedules/followups/${f.id}`, { method: "DELETE" }))}
                          >
                            Cancel
                          </Button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>
            )}

            {tab === "system" && (
              <section className="px-6 py-4 max-sm:px-4">
                <p className="pb-3 text-xs text-muted">
                  Built-in Azure Functions timers with PostgreSQL advisory locks. Toggle flags live in Function App settings (see <Link to="/setup" className="text-accent hover:underline">Setup</Link>).
                </p>
                <div className="overflow-x-auto rounded-lg border border-rule">
                  <table className="w-full min-w-[52rem] text-left text-xs">
                    <thead className="label border-b border-rule bg-paper-2">
                      <tr>
                        <th className="px-3 py-2 font-normal">Job</th>
                        <th className="px-3 py-2 font-normal">Cadence</th>
                        <th className="px-3 py-2 font-normal">State</th>
                        <th className="px-3 py-2 font-normal">Last run</th>
                        <th className="px-3 py-2 font-normal">Setting / detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.system_jobs.map((j) => (
                        <tr key={j.id} className="border-t border-rule align-top">
                          <td className="px-3 py-2">
                            <p className="font-medium text-ink">{j.name}</p>
                            <p className="mt-0.5 text-muted">{j.description}</p>
                          </td>
                          <td className="tnum px-3 py-2 whitespace-nowrap text-ink-2">{j.cadence}</td>
                          <td className="px-3 py-2">
                            <Tag tone={!j.enabled ? "neutral" : j.last_status === "error" ? "critical" : "good"}>
                              {!j.enabled ? "off" : j.last_status === "error" ? "error" : "on"}
                            </Tag>
                          </td>
                          <td className="tnum px-3 py-2 whitespace-nowrap text-muted">
                            {j.last_run_at ? (
                              <>
                                <Time iso={j.last_run_at} />
                                {j.last_duration_ms != null && <span className="block text-meta text-faint">{j.last_duration_ms} ms</span>}
                              </>
                            ) : (
                              <span className="text-faint">—</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            {j.flag && <code className="label block text-ink-2">{j.flag}</code>}
                            {j.last_error && <span className="text-critical">{j.last_error}</span>}
                            {!j.last_error && j.last_summary && <span className="text-muted">{j.last_summary}</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </>
  );
}

function SummaryTile({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="min-w-0 border-rule px-6 py-4 max-sm:px-4 [&:not(:first-child)]:border-l max-lg:[&:nth-child(3)]:border-l-0 max-lg:[&:nth-child(n+3)]:border-t">
      <p className="text-xs text-muted">{label}</p>
      <p className="tnum mt-1 text-xl font-semibold tracking-tight text-ink">{value}</p>
      <p className="mt-1 truncate text-meta text-faint" title={hint}>
        {hint}
      </p>
    </div>
  );
}

function describeConfig(s: ScheduleRow): string {
  const c = s.config ?? {};
  switch (s.kind) {
    case "playbook":
      return `playbook: ${String(c.playbook_id ?? "—")}`;
    case "watchlist_sync":
      return `watchlist: ${String(c.alias ?? "—")}`;
    case "kql_hunt":
      return `${String(c.target ?? "defender")} · ${String(c.timespan ?? "P1D")} · ${String(c.query ?? "").slice(0, 60)}`;
    case "agent_prompt":
      return String(c.prompt ?? "").slice(0, 70);
  }
}

function ScheduleHistory({ scheduleId, onClose }: { scheduleId: string; onClose: () => void }) {
  const { data: runs } = useLiveQuery<ScheduleRunRow[]>(`/schedules/${scheduleId}/runs?limit=20`);
  return (
    <div className="mt-4 rounded-lg border border-rule bg-paper-2 p-4">
      <div className="flex items-center justify-between pb-2">
        <h3 className="label text-ink-2">Recent runs</h3>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
      {!runs || runs.length === 0 ? (
        <p className="text-xs text-muted">No runs recorded yet.</p>
      ) : (
        <ul className="divide-y divide-rule text-xs">
          {runs.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-2 py-2">
              <Tag tone={r.status === "ok" ? "good" : r.status === "error" ? "critical" : "neutral"}>{r.status}</Tag>
              <span className="font-mono text-muted">{r.triggered_by}</span>
              <span className="min-w-0 flex-1 text-ink-2">{r.summary ?? r.error ?? "—"}</span>
              <span className="tnum text-faint">
                <Time iso={r.started_at} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ScheduleForm({
  initial,
  presetPlaybook,
  presetWatchlist,
  playbooks,
  watchlists,
  channels,
  onDone,
}: {
  initial: ScheduleRow | null;
  presetPlaybook: string | null;
  presetWatchlist: string | null;
  playbooks: PlaybookCatalogResponse["playbooks"];
  watchlists: WatchlistSummary[];
  channels: Channel[];
  onDone: () => void;
}) {
  const fid = useId();
  const sentinelWatchlists = watchlists.filter((w) => w.source_kind === "sentinel_arm" || w.source_kind === "sentinel_kql");
  const initKind: ScheduleKind = initial?.kind ?? (presetWatchlist ? "watchlist_sync" : "playbook");

  const [name, setName] = useState(
    initial?.name ??
      (presetPlaybook
        ? `Scheduled ${presetPlaybook}`
        : presetWatchlist
          ? `Sync Sentinel watchlist: ${presetWatchlist}`
          : "Morning SOC threat & exposure brief"),
  );
  const [description, setDescription] = useState(initial?.description ?? "");
  const [kind, setKind] = useState<ScheduleKind>(initKind);
  const [cronExpr, setCronExpr] = useState(initial?.cron_expr ?? (presetWatchlist ? "0 */6 * * *" : "0 21 * * *"));
  const [timezone, setTimezone] = useState(initial?.timezone ?? "UTC");
  const [channel, setChannel] = useState(initial?.channel ?? (presetPlaybook === "emerging-threat-detection" ? "intel" : "triage"));
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);

  // Kind-specific fields
  const [playbookId, setPlaybookId] = useState(
    String(initial?.config?.playbook_id ?? presetPlaybook ?? playbooks.find((p) => p.scope === "scheduled")?.id ?? playbooks[0]?.id ?? "scheduled-threat-brief"),
  );
  const [playbookContext, setPlaybookContext] = useState(String(initial?.config?.context ?? ""));
  const [watchlistAlias, setWatchlistAlias] = useState(String(initial?.config?.alias ?? presetWatchlist ?? sentinelWatchlists[0]?.alias ?? ""));
  const [postSyncSummary, setPostSyncSummary] = useState(Boolean(initial?.config?.post_summary ?? false));
  const [huntTarget, setHuntTarget] = useState(String(initial?.config?.target ?? "defender"));
  const [huntTimespan, setHuntTimespan] = useState(String(initial?.config?.timespan ?? "P1D"));
  const [huntQuery, setHuntQuery] = useState(
    String(initial?.config?.query ?? "DeviceProcessEvents | where ProcessCommandLine has_any ('-enc', 'FromBase64String') | take 25"),
  );
  const [postOnlyIfHits, setPostOnlyIfHits] = useState(initial?.config?.post_only_if_hits !== false);
  const [prompt, setPrompt] = useState(String(initial?.config?.prompt ?? "Review open high-severity incidents and summarise anything waiting on analyst action."));
  const [mentions, setMentions] = useState(
    Array.isArray(initial?.config?.mentions) ? (initial?.config?.mentions as string[]).join(", ") : "enrichment-agent",
  );

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true);
    setErr(null);
    const config =
      kind === "playbook"
        ? { playbook_id: playbookId, context: playbookContext.trim() || undefined }
        : kind === "watchlist_sync"
          ? { alias: watchlistAlias, post_summary: postSyncSummary }
          : kind === "kql_hunt"
            ? { target: huntTarget, timespan: huntTimespan, query: huntQuery.trim(), post_only_if_hits: postOnlyIfHits }
            : {
                prompt: prompt.trim(),
                mentions: mentions
                  .split(/[,;\s]+/)
                  .map((x) => x.trim().replace(/^@/, ""))
                  .filter(Boolean),
              };
    try {
      await api(initial ? `/schedules/${initial.id}` : "/schedules", {
        method: initial ? "PUT" : "POST",
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim() || undefined,
          kind,
          cron_expr: cronExpr.trim(),
          timezone: timezone.trim() || "UTC",
          channel,
          config,
          enabled,
        }),
      });
      refreshAll();
      onDone();
    } catch (e) {
      setErr((e as Error).message);
      setBusy(false);
    }
  };

  return (
    <form
      className="border-b border-rule bg-paper-2/70 px-6 py-4 max-sm:px-4"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <div className="mx-auto max-w-4xl space-y-3">
        <h2 className="text-sm font-semibold text-ink">{initial ? `Edit schedule: ${initial.name}` : "Create recurring schedule"}</h2>

        {!initial && !presetPlaybook && !presetWatchlist && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="label text-faint">Quick templates:</span>
            <button
              type="button"
              className="rounded-md border border-rule bg-paper px-2.5 py-1 text-meta text-ink-2 transition-colors hover:border-rule-2 hover:text-ink"
              onClick={() => {
                setName("Morning news & emerging threats sweep");
                setDescription("Check CISA KEV, new advisories, and configured tech-stack watches for anything affecting our tenant.");
                setKind("agent_prompt");
                setCronExpr("0 8 * * 1-5");
                setTimezone("Australia/Sydney");
                setChannel("intel");
                setPrompt("Check the last 24h of threat intel findings, CISA KEV additions, and our configured tech-stack watches (`list_ti_watches`, `list_ti_findings`). For any new CVE or active campaign that overlaps our environment, run `check_cve_exposure` and post a concise morning threat picture in #intel (or note 'all clear' if nothing new applies).");
                setMentions("enrichment-agent");
              }}
            >
              Morning news & threats
            </button>
            <button
              type="button"
              className="rounded-md border border-rule bg-paper px-2.5 py-1 text-meta text-ink-2 transition-colors hover:border-rule-2 hover:text-ink"
              onClick={() => {
                setName("Midday environment & exposure check");
                setDescription("Proactive daytime sweep of open incidents, risky sign-ins, VIP/HVA watchlist hits, and pending approvals.");
                setKind("agent_prompt");
                setCronExpr("0 12 * * 1-5");
                setTimezone("Australia/Sydney");
                setChannel("triage");
                setPrompt("Run a quick midday environment health check: review open incidents (`list_incidents`), check any VIP/HighValueAssets watchlist overlaps (`list_watchlists`), and run a quick Defender/Sentinel sweep for unusual sign-ins or high-severity exposure changes over the last 6 hours. Summarize only actionable items.");
                setMentions("enrichment-agent");
              }}
            >
              Midday environment check
            </button>
            <button
              type="button"
              className="rounded-md border border-rule bg-paper px-2.5 py-1 text-meta text-ink-2 transition-colors hover:border-rule-2 hover:text-ink"
              onClick={() => {
                setName("End-of-day SOC handover");
                setDescription("Daily shift handover in #general covering resolved incidents, open work, and waiting approvals.");
                setKind("agent_prompt");
                setCronExpr("0 17 * * 1-5");
                setTimezone("Australia/Sydney");
                setChannel("general");
                setPrompt("Post a concise end-of-day SOC handover covering the last 12 hours: incidents triaged or resolved, open incidents needing follow-up, pending approvals waiting on a human, and any emerging threat intel items to watch overnight.");
                setMentions("enrichment-agent");
              }}
            >
              End-of-day handover
            </button>
            <button
              type="button"
              className="rounded-md border border-rule bg-paper px-2.5 py-1 text-meta text-ink-2 transition-colors hover:border-rule-2 hover:text-ink"
              onClick={() => {
                setName("Daily threat brief playbook");
                setDescription("Run the structured scheduled-threat-brief playbook every morning.");
                setKind("playbook");
                setCronExpr("0 7 * * *");
                setTimezone("Australia/Sydney");
                setChannel("intel");
                setPlaybookId("scheduled-threat-brief");
              }}
            >
              Threat brief playbook
            </button>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label htmlFor={`${fid}-f1`} className="mb-1 block text-xs text-ink-2">Name</label>
            <Input id={`${fid}-f1`} className="w-full" required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Morning Threat & Exposure Brief" />
          </div>
          <div>
            <label htmlFor={`${fid}-f2`} className="mb-1 block text-xs text-ink-2">Kind</label>
            <Select id={`${fid}-f2`} className="w-full" value={kind} onChange={(e) => setKind(e.target.value as ScheduleKind)}>
              <option value="playbook">Run playbook</option>
              <option value="kql_hunt">Run KQL hunt</option>
              <option value="watchlist_sync">Sync Sentinel watchlist</option>
              <option value="agent_prompt">Post claimable agent task</option>
            </Select>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <label htmlFor={`${fid}-f3`} className="mb-1 block text-xs text-ink-2">Cron expression (5 fields, in the time zone)</label>
            <Input id={`${fid}-f3`} className="w-full font-mono" required value={cronExpr} onChange={(e) => setCronExpr(e.target.value)} placeholder="0 21 * * *" />
            <p className="mt-1 text-meta text-accent">{describeCronClient(cronExpr, timezone.trim() || "UTC")}</p>
          </div>
          <div>
            <label htmlFor={`${fid}-f4`} className="mb-1 block text-xs text-ink-2">Time zone</label>
            <Input id={`${fid}-f4`} className="w-full" list={`${fid}-zones`} value={timezone} onChange={(e) => setTimezone(e.target.value)} placeholder="UTC or Australia/Sydney" />
            <datalist id={`${fid}-zones`}>
              {COMMON_ZONES.map((z) => (
                <option key={z} value={z} />
              ))}
            </datalist>
            <p className="mt-1 text-meta text-faint">Follows daylight saving.</p>
          </div>
          <div>
            <label htmlFor={`${fid}-f5`} className="mb-1 block text-xs text-ink-2">Target channel</label>
            <Select id={`${fid}-f5`} className="w-full" value={channel} onChange={(e) => setChannel(e.target.value)}>
              {(channels.length ? channels : [{ name: "triage" }, { name: "intel" }, { name: "general" }]).map((c) => (
                <option key={c.name} value={c.name}>
                  # {c.name}
                </option>
              ))}
            </Select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="label pr-1">Presets:</span>
          {CRON_PRESETS.map((p) => (
            <button
              key={p.label}
              type="button"
              title={p.hint}
              onClick={() => {
                setCronExpr(p.expr);
                if (p.zone) setTimezone(p.zone);
              }}
              className="rounded-full border border-rule bg-paper px-2 py-0.5 text-meta text-muted hover:border-accent hover:text-ink"
            >
              {p.label}
            </button>
          ))}
        </div>

        {kind === "playbook" && (
          <div className="grid gap-3 rounded border border-rule bg-paper p-3 sm:grid-cols-2">
            <div>
              <label htmlFor={`${fid}-f6`} className="mb-1 block text-xs text-ink-2">Playbook</label>
              <Select id={`${fid}-f6`} className="w-full" value={playbookId} onChange={(e) => setPlaybookId(e.target.value)}>
                {playbooks.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.title} ({p.scope})
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label htmlFor={`${fid}-f7`} className="mb-1 block text-xs text-ink-2">Starting context note (optional)</label>
              <Input id={`${fid}-f7`} className="w-full" value={playbookContext} onChange={(e) => setPlaybookContext(e.target.value)} placeholder="Focus on critical CVEs and internet-facing assets" />
            </div>
          </div>
        )}

        {kind === "watchlist_sync" && (
          <div className="space-y-2 rounded border border-rule bg-paper p-3">
            {sentinelWatchlists.length === 0 ? (
              <p className="text-xs text-warning">
                No Sentinel-synced watchlists exist yet. Pull one first on <Link to="/watchlists" className="text-accent underline">Watchlists → Pull from Sentinel</Link>.
              </p>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor={`${fid}-f8`} className="mb-1 block text-xs text-ink-2">Sentinel-synced watchlist</label>
                  <Select id={`${fid}-f8`} className="w-full" value={watchlistAlias} onChange={(e) => setWatchlistAlias(e.target.value)}>
                    {sentinelWatchlists.map((w) => (
                      <option key={w.alias} value={w.alias}>
                        {w.name} ({w.alias} · {w.row_count} rows)
                      </option>
                    ))}
                  </Select>
                </div>
                <label className="flex items-center gap-2 self-end text-xs text-ink-2">
                  <input type="checkbox" checked={postSyncSummary} onChange={(e) => setPostSyncSummary(e.target.checked)} />
                  Post sync status message into #{channel}
                </label>
              </div>
            )}
          </div>
        )}

        {kind === "kql_hunt" && (
          <div className="space-y-2 rounded border border-rule bg-paper p-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor={`${fid}-f9`} className="mb-1 block text-xs text-ink-2">Target</label>
                <Select id={`${fid}-f9`} className="w-full" value={huntTarget} onChange={(e) => setHuntTarget(e.target.value)}>
                  <option value="defender">Defender XDR Advanced Hunting</option>
                  <option value="sentinel">Microsoft Sentinel Log Analytics</option>
                </Select>
              </div>
              <div>
                <label htmlFor={`${fid}-f10`} className="mb-1 block text-xs text-ink-2">Lookback timespan (ISO-8601)</label>
                <Select id={`${fid}-f10`} className="w-full" value={huntTimespan} onChange={(e) => setHuntTimespan(e.target.value)}>
                  <option value="PT1H">Last 1 hour (PT1H)</option>
                  <option value="PT6H">Last 6 hours (PT6H)</option>
                  <option value="P1D">Last 24 hours (P1D)</option>
                  <option value="P7D">Last 7 days (P7D)</option>
                </Select>
              </div>
              <label className="flex items-center gap-2 self-end text-xs text-ink-2">
                <input type="checkbox" checked={postOnlyIfHits} onChange={(e) => setPostOnlyIfHits(e.target.checked)} />
                Post only when rows &gt; 0
              </label>
            </div>
            <div>
              <label htmlFor={`${fid}-f11`} className="mb-1 block text-xs text-ink-2">Read-only KQL query (checked by lexical KQL guard)</label>
              <textarea id={`${fid}-f11`}
                rows={3}
                required
                value={huntQuery}
                onChange={(e) => setHuntQuery(e.target.value)}
                className="w-full rounded-[var(--radius-control)] border border-control bg-paper-2 px-2.5 py-2 font-mono text-xs text-ink"
              />
            </div>
          </div>
        )}

        {kind === "agent_prompt" && (
          <div className="space-y-2 rounded border border-rule bg-paper p-3">
            <div>
              <label htmlFor={`${fid}-f12`} className="mb-1 block text-xs text-ink-2">Mention handles (comma-separated, optional)</label>
              <Input id={`${fid}-f12`} className="w-full" value={mentions} onChange={(e) => setMentions(e.target.value)} placeholder="threat-intel-agent, sentinel-hunter" />
            </div>
            <div>
              <label htmlFor={`${fid}-f13`} className="mb-1 block text-xs text-ink-2">Claimable task instructions</label>
              <textarea id={`${fid}-f13`}
                rows={3}
                required
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                className="w-full rounded-[var(--radius-control)] border border-control bg-paper-2 px-2.5 py-2 text-xs text-ink"
              />
            </div>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
          <Input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Description / rationale (optional)" aria-label="Description (optional)" />
          <label className="flex items-center gap-2 text-xs text-ink-2">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            Enabled
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" size="sm" loading={busy} disabled={!name.trim() || (kind === "watchlist_sync" && !watchlistAlias)}>
            {initial ? "Save changes" : "Create schedule"}
          </Button>
          <Button type="button" variant="ghost" size="sm" onClick={onDone}>
            Cancel
          </Button>
          {err && <ErrorLine>{err}</ErrorLine>}
        </div>
      </div>
    </form>
  );
}
