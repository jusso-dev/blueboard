import { useId, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { PageHeader } from "../components/shell";
import { api, refreshAll, useLiveQuery, type Channel, type Incident } from "../lib/api";
import { MODE_WORDS } from "../lib/actions";
import {
  formatAvgCost,
  groupStepsByStage,
  SCOPE_META,
  type PlaybookCatalogItem,
  type PlaybookCatalogResponse,
  type PlaybookRunItem,
} from "../lib/playbooks";
import { Button, cx, Empty, ErrorLine, Input, Segmented, Select, Severity, Tag, Time } from "../components/ui";

type Tab = "catalog" | "runs" | "launch-url";

/**
 * Dedicated Playbooks Hub (/playbooks): browse bundled SOC playbooks by scope, inspect step DAGs, prerequisites,
 * policy gates and attached triggers/schedules, monitor active & Needs-Input runs ("Sessions"), launch on demand,
 * or submit an external threat advisory URL directly into the emerging-threat-detection workflow.
 */
export default function PlaybooksPage() {
  const [tab, setTab] = useState<Tab>("catalog");
  const [scope, setScope] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [runFilter, setRunFilter] = useState<"all" | "needs_input" | "active" | "completed">("all");

  const { data: cat, error: catErr } = useLiveQuery<PlaybookCatalogResponse>("/playbooks/catalog");
  const { data: runs, error: runsErr } = useLiveQuery<PlaybookRunItem[]>(
    `/playbooks/runs${runFilter === "all" ? "" : `?filter=${runFilter}`}`,
  );
  const { data: allRuns } = useLiveQuery<PlaybookRunItem[]>("/playbooks/runs");

  const needsInputCount = useMemo(() => (allRuns ?? []).filter((r) => r.needs_input).length, [allRuns]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (cat?.playbooks ?? []).filter((p) => {
      if (scope !== "all" && p.scope !== scope) return false;
      if (!q) return true;
      return (
        p.title.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        p.notes.toLowerCase().includes(q) ||
        p.steps.some((s) => s.title.toLowerCase().includes(q) || (s.suggested_action ?? "").toLowerCase().includes(q)) ||
        (p.match.techniques ?? []).some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [cat, scope, query]);

  const selected = useMemo(
    () => (selectedId ? (cat?.playbooks.find((p) => p.id === selectedId) ?? null) : null),
    [cat, selectedId],
  );

  return (
    <>
      <PageHeader
        title="Playbooks"
        sub="Progressive multi-agent checklists for incident response, emerging threats, post-incident hardening and scheduled SOC briefs. Playbooks never execute write actions directly."
      >
        <Segmented
          label="Playbooks view"
          value={tab}
          onChange={setTab}
          options={[
            { value: "catalog", label: `Catalog (${cat?.playbooks.length ?? 0})` },
            { value: "runs", label: needsInputCount > 0 ? `Runs · ${needsInputCount} needs input` : `Runs (${allRuns?.length ?? 0})` },
            { value: "launch-url", label: "Analyze URL" },
          ]}
        />
      </PageHeader>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {catErr && <Empty title="Couldn't load playbooks">{catErr.message}</Empty>}

        {cat && cat.problems.length > 0 && (
          <section className="border-b border-rule bg-warning-soft/30 px-6 py-3 text-xs max-sm:px-4">
            <p className="font-semibold text-warning">{cat.problems.length} playbook file(s) skipped on startup</p>
            <ul className="mt-1 space-y-0.5 font-mono text-ink-2">
              {cat.problems.map((p) => (
                <li key={p.file}>
                  {p.file}: {p.error}
                </li>
              ))}
            </ul>
          </section>
        )}

        {tab === "launch-url" && <AdvisoryUrlLauncher />}

        {tab === "runs" && (
          <RunsSection
            runs={runs ?? []}
            error={runsErr?.message}
            filter={runFilter}
            onFilter={setRunFilter}
            needsInputCount={needsInputCount}
          />
        )}

        {tab === "catalog" && cat && (
          <div className="grid min-h-full lg:grid-cols-[minmax(0,1fr)_minmax(24rem,30rem)]">
            <div className="min-w-0 border-rule lg:border-r">
              <div className="flex flex-wrap items-center gap-2 border-b border-rule px-6 py-3 max-sm:px-4">
                <Select aria-label="Filter by scope" value={scope} onChange={(e) => setScope(e.target.value)}>
                  <option value="all">All scopes ({cat.playbooks.length})</option>
                  <option value="incident">Incident response</option>
                  <option value="intel">Threat intel</option>
                  <option value="scheduled">Scheduled briefs</option>
                  <option value="general">Hardening &amp; ops</option>
                </Select>
                <Input
                  aria-label="Search playbooks"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search title, MITRE technique, action…"
                  className="w-64 max-sm:w-full"
                />
                <div className="ml-auto flex items-center gap-2">
                  <Link to="/schedules" className="text-xs text-accent underline-offset-4 hover:underline">
                    Schedules
                  </Link>
                  <span className="text-faint">·</span>
                  <Link to="/policy" className="text-xs text-accent underline-offset-4 hover:underline">
                    Edit triggers on Policy
                  </Link>
                </div>
              </div>

              {filtered.length === 0 ? (
                <Empty title="No playbooks match">Try another scope or search term.</Empty>
              ) : (
                <ul className="divide-y divide-rule">
                  {filtered.map((pb) => {
                    const meta = SCOPE_META[pb.scope] ?? { label: pb.scope, team: "SOC", tone: "neutral" as const };
                    const isSel = selected?.id === pb.id;
                    return (
                      <li
                        key={pb.id}
                        className={cx(
                          "px-6 py-4 transition-colors max-sm:px-4",
                          isSel ? "bg-accent-soft/20" : "hover:bg-paper-2/60",
                        )}
                      >
                        <div className="flex flex-wrap items-start gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                onClick={() => setSelectedId(pb.id)}
                                className="text-left text-sm font-semibold text-ink hover:text-accent"
                              >
                                {pb.title}
                              </button>
                              <Tag tone={meta.tone}>{meta.label}</Tag>
                              {pb.active_runs > 0 && <Tag tone="warning">{pb.active_runs} active</Tag>}
                            </div>
                            <p className="mt-1 font-mono text-xs text-muted">
                              {pb.id} · {pb.steps.length} steps · sha256 {pb.content_hash}
                            </p>
                            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-meta">
                              {pb.stages.map((st, idx) => (
                                <span key={st} className="inline-flex items-center gap-1 text-muted">
                                  {idx > 0 && <span aria-hidden className="text-faint">→</span>}
                                  <span className="rounded-[4px] border border-rule bg-paper-2 px-1.5 py-0.5 text-ink-2">{st}</span>
                                </span>
                              ))}
                            </div>
                            <p className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted">
                              <span>
                                {pb.trigger_count} auto-trigger{pb.trigger_count === 1 ? "" : "s"}
                              </span>
                              <span>
                                {pb.schedule_count} schedule{pb.schedule_count === 1 ? "" : "s"}
                              </span>
                              <span className="tnum">
                                {pb.total_runs} run{pb.total_runs === 1 ? "" : "s"}
                              </span>
                              <span className="tnum">{formatAvgCost(pb.avg_cost_usd)}</span>
                            </p>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            <Button size="sm" variant={isSel ? "primary" : "secondary"} onClick={() => setSelectedId(pb.id)}>
                              {isSel ? "Inspecting" : "Inspect"}
                            </Button>
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <aside className="min-w-0 bg-paper">
              {selected ? (
                <PlaybookInspector pb={selected} canSchedule={cat.can_schedule} />
              ) : (
                <div className="px-6 py-12 text-center">
                  <p className="text-sm font-medium text-ink-2">Select a playbook to inspect its step graph</p>
                  <p className="mt-1 text-xs text-muted">
                    View progressive prerequisites, effective policy modes for suggested actions, attached triggers, recurring schedules and on-demand launch controls.
                  </p>
                </div>
              )}
            </aside>
          </div>
        )}
      </div>
    </>
  );
}

function PlaybookInspector({ pb, canSchedule }: { pb: PlaybookCatalogItem; canSchedule: boolean }) {
  const fid = useId();
  const navigate = useNavigate();
  const { data: incidents } = useLiveQuery<Incident[]>(pb.scope === "incident" ? "/incidents?limit=30" : null);
  const { data: channels } = useLiveQuery<Channel[]>("/channels");

  const [showRun, setShowRun] = useState(false);
  const [incidentId, setIncidentId] = useState("");
  const [channel, setChannel] = useState(pb.scope === "intel" ? "intel" : "triage");
  const [runTitle, setRunTitle] = useState("");
  const [context, setContext] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const stageGroups = useMemo(() => groupStepsByStage(pb.steps), [pb.steps]);
  const meta = SCOPE_META[pb.scope] ?? { label: pb.scope, team: "SOC", tone: "neutral" as const };

  const launch = async () => {
    setBusy(true);
    setErr(null);
    try {
      const payload =
        pb.scope === "incident" && incidentId
          ? { incident: incidentId }
          : { channel, title: runTitle.trim() || undefined, context: context.trim() || undefined };
      const r = await api<{ incident_id?: string; channel?: string; root_message_id?: string }>(`/playbooks/${encodeURIComponent(pb.id)}/run`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      refreshAll();
      setShowRun(false);
      if (r.incident_id) navigate(`/incidents/${r.incident_id}`);
      else if (r.channel) navigate(`/channels/${encodeURIComponent(r.channel)}${r.root_message_id ? `#m-${r.root_message_id}` : ""}`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5 px-6 py-5 max-sm:px-4">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <Tag tone={meta.tone}>{meta.label}</Tag>
          <span className="font-mono text-xs text-muted">{pb.file}</span>
        </div>
        <h2 className="mt-1.5 text-base font-semibold text-ink">{pb.title}</h2>
        <p className="mt-1 font-mono text-meta text-muted">
          id: {pb.id} · integrity: sha256:{pb.content_hash}…
        </p>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button size="sm" variant="primary" onClick={() => setShowRun((v) => !v)}>
            {showRun ? "Close launcher" : "Run playbook"}
          </Button>
          {canSchedule && (
            <Link
              to={`/schedules?new_playbook=${encodeURIComponent(pb.id)}`}
              className="inline-flex h-9 items-center rounded-[var(--radius-control)] border border-control bg-paper-2 px-2.5 text-ui font-medium text-ink hover:border-ink-2"
            >
              Schedule this playbook
            </Link>
          )}
        </div>
      </div>

      {showRun && (
        <form
          className="space-y-2.5 rounded-lg border border-rule-strong bg-paper-2 p-3.5"
          onSubmit={(e) => {
            e.preventDefault();
            void launch();
          }}
        >
          <p className="label text-ink-2">Launch {pb.title}</p>
          {pb.scope === "incident" && (
            <div>
              <label htmlFor={`${fid}-f1`} className="mb-1 block text-xs text-ink-2">Attach to open incident (optional — or run standalone in a channel)</label>
              <Select id={`${fid}-f1`} className="w-full" value={incidentId} onChange={(e) => setIncidentId(e.target.value)}>
                <option value="">Run standalone in a channel</option>
                {(incidents ?? []).map((i) => (
                  <option key={i.id} value={i.id}>
                    INC {i.graph_id} · {i.display_name}
                  </option>
                ))}
              </Select>
            </div>
          )}
          {!(pb.scope === "incident" && incidentId) && (
            <>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label htmlFor={`${fid}-f2`} className="mb-1 block text-xs text-ink-2">Channel</label>
                  <Select id={`${fid}-f2`} className="w-full" value={channel} onChange={(e) => setChannel(e.target.value)}>
                    {(channels ?? [{ name: "triage" }, { name: "intel" }, { name: "general" }]).map((c) => (
                      <option key={c.name} value={c.name}>
                        # {c.name}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label htmlFor={`${fid}-f3`} className="mb-1 block text-xs text-ink-2">Run title (optional)</label>
                  <Input id={`${fid}-f3`} className="w-full" value={runTitle} onChange={(e) => setRunTitle(e.target.value)} placeholder={pb.title} />
                </div>
              </div>
              <textarea
                rows={2}
                value={context}
                onChange={(e) => setContext(e.target.value)}
                placeholder="Focus context or scope notes for agents claiming steps (e.g. target CVE, actor, or tenant slice)…"
                className="w-full rounded-[var(--radius-control)] border border-control bg-paper px-2.5 py-2 text-xs text-ink placeholder:text-faint"
              />
            </>
          )}
          <div className="flex items-center gap-2">
            <Button type="submit" size="sm" variant="primary" loading={busy}>
              Start run
            </Button>
            {err && <ErrorLine>{err}</ErrorLine>}
          </div>
        </form>
      )}

      <div>
        <h3 className="label pb-2 text-ink-2">Step DAG ({pb.steps.length} progressive steps)</h3>
        <div className="space-y-3">
          {stageGroups.map((g) => (
            <div key={g.stage} className="rounded-lg border border-rule bg-paper-2/50 p-3">
              <p className="label pb-1.5 text-ink-2">{g.stage}</p>
              <ol className="space-y-2">
                {g.steps.map((s) => (
                  <li key={s.id} className="rounded border border-rule bg-paper px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-baseline gap-1.5">
                      <span className="label tnum text-faint">#{s.index}</span>
                      <span className="font-medium text-ink">{s.title}</span>
                      <span className="font-mono text-meta text-faint">({s.id})</span>
                    </div>
                    {s.detail && <p className="mt-1 text-muted [overflow-wrap:anywhere]">{s.detail}</p>}
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      {s.after.length > 0 && (
                        <span className="font-mono text-meta text-muted">
                          after: {s.after.join(", ")}
                        </span>
                      )}
                      {s.suggested_action && (
                        <Tag tone={s.suggested_action_mode === "disabled" ? "neutral" : s.suggested_action_mode === "auto" ? "good" : "warning"}>
                          suggests {s.suggested_action} · {MODE_WORDS[s.suggested_action_mode ?? ""] ?? s.suggested_action_mode}
                        </Tag>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      </div>

      {pb.schedules.length > 0 && (
        <div>
          <h3 className="label pb-1.5 text-ink-2">Attached schedules ({pb.schedules.length})</h3>
          <ul className="space-y-1.5 text-xs">
            {pb.schedules.map((s) => (
              <li key={s.id} className="flex items-center justify-between gap-2 rounded border border-rule px-2.5 py-1.5">
                <div className="min-w-0">
                  <Link to="/schedules" className="font-medium text-ink hover:text-accent">
                    {s.name}
                  </Link>
                  <p className="text-meta text-muted">
                    {s.cron_description} · #{s.channel}
                  </p>
                </div>
                <Tag tone={s.enabled ? "good" : "neutral"}>{s.enabled ? "on" : "paused"}</Tag>
              </li>
            ))}
          </ul>
        </div>
      )}

      {pb.triggers.length > 0 && (
        <div>
          <div className="flex items-center justify-between pb-1.5">
            <h3 className="label text-ink-2">Auto-attach triggers ({pb.triggers.length})</h3>
            <Link to="/policy" className="text-xs text-accent hover:underline">
              Manage on Policy
            </Link>
          </div>
          <ul className="space-y-1 text-xs text-muted">
            {pb.triggers.map((t) => (
              <li key={t.id} className="rounded border border-rule px-2.5 py-1.5">
                <span className="font-mono text-ink-2">{t.id}</span>
                {!t.enabled && <span className="label ml-2">off</span>}
                <span className="ml-2">
                  {[
                    t.match.titles.length && `titles: ${t.match.titles.slice(0, 4).join(", ")}`,
                    t.match.techniques.length && `MITRE: ${t.match.techniques.join(", ")}`,
                    t.match.categories.length && `categories: ${t.match.categories.join(", ")}`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {pb.notes && (
        <div>
          <h3 className="label pb-1 text-ink-2">Operator notes</h3>
          <p className="whitespace-pre-wrap text-xs text-muted">{pb.notes}</p>
        </div>
      )}
    </div>
  );
}

function RunsSection({
  runs,
  error,
  filter,
  onFilter,
  needsInputCount,
}: {
  runs: PlaybookRunItem[];
  error?: string;
  filter: "all" | "needs_input" | "active" | "completed";
  onFilter: (v: "all" | "needs_input" | "active" | "completed") => void;
  needsInputCount: number;
}) {
  return (
    <div>
      <div className="flex flex-wrap items-center gap-3 border-b border-rule px-6 py-3 max-sm:px-4">
        <Segmented
          label="Filter runs"
          value={filter}
          onChange={onFilter}
          options={[
            { value: "all", label: "All runs" },
            { value: "needs_input", label: `Needs input (${needsInputCount})` },
            { value: "active", label: "Active" },
            { value: "completed", label: "Completed" },
          ]}
        />
        <p className="text-xs text-muted">
          Unified view of active and past playbook runs across incidents, threat intel findings and scheduled tasks.
        </p>
      </div>

      {error && <Empty title="Couldn't load playbook runs">{error}</Empty>}
      {!error && runs.length === 0 && (
        <Empty title={filter === "needs_input" ? "Nothing waiting for human input" : "No playbook runs yet"}>
          Launch a playbook from the Catalog, analyze an external advisory URL, or set up a recurring run on Schedules.
        </Empty>
      )}
      {runs.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[52rem] text-left text-xs">
            <thead className="label border-b border-rule bg-paper-2">
              <tr>
                <th className="px-6 py-2 font-normal max-sm:px-4">Run</th>
                <th className="py-2 pr-4 font-normal">Playbook</th>
                <th className="py-2 pr-4 font-normal">Status</th>
                <th className="py-2 pr-4 font-normal">Progress</th>
                <th className="py-2 pr-4 font-normal">Spend</th>
                <th className="py-2 pr-6 text-right font-normal max-sm:pr-4">Started</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => {
                const pct = r.total_steps > 0 ? Math.round((r.done_steps / r.total_steps) * 100) : 0;
                return (
                  <tr key={`${r.kind}:${r.id}`} className="border-b border-rule align-middle hover:bg-paper-2/60">
                    <td className="px-6 py-2.5 max-sm:px-4">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {r.severity && <Severity value={r.severity} />}
                        <Link to={r.href} className="font-medium text-ink hover:text-accent">
                          {r.target_title}
                        </Link>
                      </div>
                      <p className="mt-0.5 text-meta text-muted">
                        #{r.channel} · {r.kind}
                      </p>
                    </td>
                    <td className="py-2.5 pr-4">
                      <span className="text-ink-2">{r.playbook_title}</span>
                      <span className="label block">{r.playbook_id}</span>
                    </td>
                    <td className="py-2.5 pr-4">
                      {r.status === "needs_input" ? (
                        <Tag tone="warning">
                          Needs input{r.pending_approvals > 0 ? ` · ${r.pending_approvals} approval` : ""}
                        </Tag>
                      ) : r.status === "completed" ? (
                        <Tag tone="good">Completed</Tag>
                      ) : (
                        <Tag tone="accent">In progress</Tag>
                      )}
                    </td>
                    <td className="py-2.5 pr-4">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-20 overflow-hidden rounded-full bg-paper-3">
                          <div className="h-full bg-accent" style={{ width: `${pct}%` }} />
                        </div>
                        <span className="tnum text-ink-2">
                          {r.done_steps} / {r.total_steps}
                        </span>
                      </div>
                    </td>
                    <td className="tnum py-2.5 pr-4 text-muted">
                      {r.cost_usd != null && r.cost_usd > 0 ? `$${r.cost_usd.toFixed(3)}` : "—"}
                    </td>
                    <td className="tnum py-2.5 pr-6 text-right max-sm:pr-4">
                      <Time iso={r.started_at} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** Perception-style External Threat Advisory URL → Emerging-Threat Playbook launcher. */
function AdvisoryUrlLauncher() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ run: { root_message_id: string | null } }>("/playbooks/launch-url", {
        method: "POST",
        body: JSON.stringify({ url: url.trim(), title: title.trim() || undefined, severity }),
      });
      refreshAll();
      navigate(`/channels/intel${r.run.root_message_id ? `#m-${r.run.root_message_id}` : ""}`);
    } catch (e) {
      setErr((e as Error).message);
      setBusy(false);
    }
  };

  return (
    <section className="mx-auto max-w-2xl px-6 py-8 max-sm:px-4">
      <h2 className="text-base font-semibold text-ink">Analyze external threat advisory URL</h2>
      <p className="mt-1 text-ui text-muted">
        Paste any public vendor security advisory, CISA alert or threat blog URL. blueboard fetches the page safely through{" "}
        <code className="font-mono text-ink-2">OutboundGuard</code> (public HTTPS only, treated strictly as untrusted data), records a structured threat intel finding, and launches{" "}
        <code className="font-mono text-ink-2">emerging-threat-detection</code> in <code className="font-mono text-ink-2">#intel</code> (extract TTPs/IOCs → check Defender exposure → 30-day hunt → backtest KQL → propose detection for human approval).
      </p>
      <form
        className="mt-4 space-y-3 rounded-lg border border-rule bg-paper-2 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div>
          <label htmlFor="adv-url" className="mb-1 block text-xs text-ink-2">
            Advisory URL (https://)
          </label>
          <Input
            id="adv-url"
            type="url"
            required
            className="w-full"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://www.cisa.gov/news-events/cybersecurity-advisories/..."
          />
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_160px]">
          <div>
            <label htmlFor="adv-title" className="mb-1 block text-xs text-ink-2">
              Title override (optional — auto-extracted from page)
            </label>
            <Input id="adv-title" className="w-full" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Crimson Collective AWS & Okta campaign" />
          </div>
          <div>
            <label htmlFor="adv-sev" className="mb-1 block text-xs text-ink-2">
              Severity
            </label>
            <Select id="adv-sev" className="w-full" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="informational">informational</option>
            </Select>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 pt-1">
          <Button type="submit" variant="primary" loading={busy} disabled={!url.trim()}>
            Fetch &amp; launch emerging-threat playbook
          </Button>
          {err && <ErrorLine>{err}</ErrorLine>}
        </div>
      </form>
    </section>
  );
}
