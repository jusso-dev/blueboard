import { useId, useMemo, useRef, useState, type DragEvent } from "react";
import { Link } from "react-router";
import { PageHeader, useMe } from "../components/shell";
import { api, download, refreshAll, showsError, useLiveQuery } from "../lib/api";
import {
  ENTITY_KINDS,
  guessEntityKind,
  slugifyAlias,
  SOURCE_LABEL,
  type EntityKind,
  type SentinelCandidate,
  type SentinelDiscoverResponse,
  type WatchlistDetail,
  type WatchlistImportPreview,
  type WatchlistSummary,
  type WatchlistTemplate,
} from "../lib/watchlists";
import { Button, cx, Empty, ErrorLine, Input, Loading, Segmented, Select, Tag, Time } from "../components/ui";

type Tab = "lists" | "sentinel" | "templates" | "import";

/**
 * Sentinel-style Watchlists (/watchlists): named multi-column lookup tables for VIP users, high-value assets,
 * terminated staff, approved scanners/egress IPs, service principals/AI agents and synced Microsoft Sentinel
 * watchlists (via ARM API or Log Analytics _GetWatchlist fallback).
 */
export default function WatchlistsPage() {
  const me = useMe();
  const canEdit = !!me?.roles.includes("hunter");
  const [tab, setTab] = useState<Tab>("lists");
  const [selectedAlias, setSelectedAlias] = useState<string | null>(null);

  const { data: lists, error } = useLiveQuery<WatchlistSummary[]>("/watchlists");
  const { data: templates } = useLiveQuery<WatchlistTemplate[]>("/watchlists/templates");

  const activeAlias = selectedAlias ?? lists?.[0]?.alias ?? null;

  return (
    <>
      <PageHeader
        title="Watchlists"
        sub="Named multi-column lookup tables (like Microsoft Sentinel Watchlists) for VIPs, high-value assets, approved scanners and AI agents — matched automatically on incidents and queryable by agents via MCP."
      >
        <Segmented
          label="Watchlists view"
          value={tab}
          onChange={setTab}
          options={[
            { value: "lists", label: `Your watchlists (${lists?.length ?? 0})` },
            { value: "sentinel", label: "Pull from Sentinel" },
            { value: "templates", label: `Templates (${templates?.length ?? 0})` },
            { value: "import", label: "Import CSV / JSON" },
          ]}
        />
      </PageHeader>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {error && <Empty title="Couldn't load watchlists">{error.message}</Empty>}

        {tab === "lists" && lists && (
          <YourWatchlists
            lists={lists}
            selectedAlias={activeAlias}
            onSelect={setSelectedAlias}
            canEdit={canEdit}
            onGoTab={setTab}
          />
        )}

        {tab === "sentinel" && (
          <SentinelPullSection
            canEdit={canEdit}
            onImported={(alias) => {
              setSelectedAlias(alias);
              setTab("lists");
            }}
          />
        )}

        {tab === "templates" && (
          <TemplatesGallery
            templates={templates ?? []}
            existingAliases={new Set((lists ?? []).map((w) => w.alias))}
            canEdit={canEdit}
            onCreated={(alias) => {
              setSelectedAlias(alias);
              setTab("lists");
            }}
          />
        )}

        {tab === "import" && (
          <CsvJsonImporter
            existing={lists ?? []}
            canEdit={canEdit}
            onImported={(alias) => {
              setSelectedAlias(alias);
              setTab("lists");
            }}
          />
        )}
      </div>
    </>
  );
}

function YourWatchlists({
  lists,
  selectedAlias,
  onSelect,
  canEdit,
  onGoTab,
}: {
  lists: WatchlistSummary[];
  selectedAlias: string | null;
  onSelect: (alias: string) => void;
  canEdit: boolean;
  onGoTab: (t: Tab) => void;
}) {
  if (lists.length === 0) {
    return (
      <div className="mx-auto max-w-lg px-6 py-14 text-center">
        <p className="text-sm font-medium text-ink-2">No watchlists yet</p>
        <p className="mt-1 text-ui text-muted">
          Pull existing watchlists directly from your Microsoft Sentinel workspace, start from a curated SOC template, or drop in a CSV / JSON file.
        </p>
        <div className="mt-4 flex flex-wrap justify-center gap-2">
          <Button variant="primary" size="sm" onClick={() => onGoTab("sentinel")}>
            Pull from Sentinel
          </Button>
          <Button variant="secondary" size="sm" onClick={() => onGoTab("templates")}>
            Browse templates
          </Button>
          <Button variant="secondary" size="sm" onClick={() => onGoTab("import")}>
            Import CSV / JSON
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="grid min-h-full lg:grid-cols-[20rem_minmax(0,1fr)]">
      <aside className="border-rule lg:border-r">
        <ul className="divide-y divide-rule">
          {lists.map((w) => {
            const active = w.alias === selectedAlias;
            return (
              <li key={w.id}>
                <button
                  type="button"
                  onClick={() => onSelect(w.alias)}
                  className={cx(
                    "block w-full px-5 py-3.5 text-left transition-colors max-sm:px-4",
                    active ? "bg-accent-soft/25" : "hover:bg-paper-2/70",
                    !w.enabled && "opacity-60",
                  )}
                >
                  <div className="flex items-center gap-1.5">
                    <span className="min-w-0 flex-1 truncate text-ui font-medium text-ink">{w.name}</span>
                    <span className="tnum text-meta text-muted">{w.row_count}</span>
                  </div>
                  <p className="mt-0.5 truncate font-mono text-meta text-muted">{w.alias}</p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1">
                    <Tag tone="accent">{w.entity_kind}</Tag>
                    <Tag tone={w.source_kind.startsWith("sentinel") ? "good" : "neutral"}>
                      {SOURCE_LABEL[w.source_kind] ?? w.source_kind}
                    </Tag>
                    {w.last_sync_status === "error" && <Tag tone="critical">sync error</Tag>}
                    {!w.enabled && <Tag>off</Tag>}
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      </aside>

      <div className="min-w-0">
        {selectedAlias && <WatchlistDetailPane key={selectedAlias} alias={selectedAlias} canEdit={canEdit} onDeleted={() => onSelect(lists.find((x) => x.alias !== selectedAlias)?.alias ?? "")} />}
      </div>
    </div>
  );
}

function WatchlistDetailPane({ alias, canEdit, onDeleted }: { alias: string; canEdit: boolean; onDeleted: () => void }) {
  const [search, setSearch] = useState("");
  const [showAddRow, setShowAddRow] = useState(false);
  const [rowDraft, setRowDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const query = useMemo(() => {
    const p = new URLSearchParams({ limit: "250" });
    if (search.trim()) p.set("q", search.trim());
    return `/watchlists/${encodeURIComponent(alias)}?${p.toString()}`;
  }, [alias, search]);

  const { data: current, error } = useLiveQuery<WatchlistDetail>(query);
  // Each search is a new query with no data yet. Keep the pane up meanwhile (from the last answer):
  // replacing it with a spinner would unmount the search box after every character. Its rows aren't this search's, though.
  const [last, setLast] = useState<WatchlistDetail | undefined>(undefined);
  if (current && current !== last) setLast(current);
  const data = current ?? last;
  const wl = data?.watchlist;
  const items = current?.items ?? [];
  const failure = error?.message;

  const run = async (key: string, fn: () => Promise<unknown>) => {
    setBusy(key);
    setErr(null);
    try {
      await fn();
      refreshAll();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const exportCsv = async () => {
    setBusy("export");
    setErr(null);
    try {
      await download(`/watchlists/${encodeURIComponent(alias)}/export`, `watchlist-${alias}.csv`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  if (showsError(error, data)) return <Empty title="Couldn't load watchlist">{error.message}</Empty>;
  if (!wl) return <Loading />;

  const isSentinel = wl.source_kind === "sentinel_arm" || wl.source_kind === "sentinel_kql";

  return (
    <div className="space-y-4 px-6 py-5 max-sm:px-4">
      <div className="flex flex-wrap items-start gap-3 border-b border-rule pb-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-ink">{wl.name}</h2>
            <Tag tone="accent">{wl.entity_kind}</Tag>
            <Tag tone={isSentinel ? "good" : "neutral"}>{SOURCE_LABEL[wl.source_kind] ?? wl.source_kind}</Tag>
            {!wl.enabled && <Tag>disabled</Tag>}
          </div>
          {wl.description && <p className="mt-1 text-xs text-muted">{wl.description}</p>}
          <p className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 font-mono text-meta text-muted">
            <span>alias: {wl.alias}</span>
            <span>search_key: {wl.search_key}</span>
            <span className="tnum">{wl.row_count} row(s)</span>
            {wl.last_synced_at && (
              <span>
                synced <Time iso={wl.last_synced_at} />
              </span>
            )}
          </p>
          {wl.last_sync_error && <p className="mt-1 text-xs text-critical">Last sync error: {wl.last_sync_error}</p>}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {canEdit && isSentinel && (
            <>
              <Button size="sm" variant="primary" loading={busy === "sync"} onClick={() => void run("sync", () => api(`/watchlists/${encodeURIComponent(wl.alias)}/sync`, { method: "POST", body: "{}" }))}>
                Sync now
              </Button>
              <Link
                to={`/schedules?new_watchlist=${encodeURIComponent(wl.alias)}`}
                className="inline-flex h-9 items-center rounded-[var(--radius-control)] border border-control bg-paper-2 px-2.5 text-ui font-medium text-ink hover:border-ink-2"
              >
                Schedule sync
              </Link>
            </>
          )}
          <Button size="sm" variant="secondary" loading={busy === "export"} onClick={() => void exportCsv()}>
            Export CSV
          </Button>
          {canEdit && (
            <>
              <Button
                size="sm"
                variant="ghost"
                loading={busy === "toggle"}
                onClick={() => void run("toggle", () => api(`/watchlists/${encodeURIComponent(wl.alias)}`, { method: "PUT", body: JSON.stringify({ enabled: !wl.enabled }) }))}
              >
                {wl.enabled ? "Disable" : "Enable"}
              </Button>
              <Button
                size="sm"
                variant="danger"
                loading={busy === "delete"}
                onClick={() =>
                  void run("delete", async () => {
                    await api(`/watchlists/${encodeURIComponent(wl.alias)}`, { method: "DELETE" });
                    onDeleted();
                  })
                }
              >
                Delete
              </Button>
            </>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label="Filter watchlist rows"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={`Search ${wl.row_count} row(s) across all columns…`}
          className="w-72 max-sm:w-full"
        />
        {canEdit && (
          <Button
            size="sm"
            variant={showAddRow ? "secondary" : "primary"}
            onClick={() => {
              const blank: Record<string, string> = {};
              for (const c of wl.columns) blank[c] = "";
              setRowDraft(blank);
              setShowAddRow((v) => !v);
            }}
          >
            {showAddRow ? "Cancel" : "Add row"}
          </Button>
        )}
        <code className="ml-auto hidden rounded border border-rule bg-paper-2 px-2 py-1 font-mono text-meta text-muted xl:inline">
          MCP: lookup_watchlist &#123;"alias":"{wl.alias}"&#125;
        </code>
      </div>

      {err && <ErrorLine>{err}</ErrorLine>}

      {showAddRow && canEdit && (
        <form
          className="space-y-2.5 rounded-lg border border-rule-strong bg-paper-2 p-3.5"
          onSubmit={(e) => {
            e.preventDefault();
            void run("add-row", async () => {
              await api(`/watchlists/${encodeURIComponent(wl.alias)}/items`, {
                method: "POST",
                body: JSON.stringify({ data: rowDraft }),
              });
              setShowAddRow(false);
            });
          }}
        >
          <p className="label text-ink-2">Add or update row (key: {wl.search_key})</p>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {wl.columns.map((col) => (
              <div key={col}>
                <label className="mb-0.5 block font-mono text-meta text-ink-2">
                  {col}
                  {col.toLowerCase() === wl.search_key.toLowerCase() && <span className="ml-1 text-accent">*</span>}
                </label>
                <Input
                  className="w-full"
                  required={col.toLowerCase() === wl.search_key.toLowerCase()}
                  value={rowDraft[col] ?? ""}
                  onChange={(e) => setRowDraft((d) => ({ ...d, [col]: e.target.value }))}
                  placeholder={col}
                />
              </div>
            ))}
          </div>
          <Button type="submit" size="sm" variant="primary" loading={busy === "add-row"}>
            Save row
          </Button>
        </form>
      )}

      {!current ? (
        failure ? (
          <Empty title="Search failed">{failure}</Empty>
        ) : (
          <Loading />
        )
      ) : items.length === 0 ? (
        <Empty title={search.trim() ? "No matching rows" : "This watchlist has no rows yet"}>
          {search.trim() ? "Try another search query." : "Add a row above, import a CSV/JSON file, or click Sync now."}
        </Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-rule">
          <table className="w-full min-w-[44rem] text-left text-xs">
            <thead className="label border-b border-rule bg-paper-2">
              <tr>
                {wl.columns.map((c) => (
                  <th key={c} className="px-3 py-2 font-normal">
                    {c}
                    {c.toLowerCase() === wl.search_key.toLowerCase() && <span className="ml-1 text-accent">(key)</span>}
                  </th>
                ))}
                {canEdit && <th className="w-16 px-3 py-2 text-right font-normal" />}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="border-t border-rule align-top hover:bg-paper-2/50">
                  {wl.columns.map((c) => (
                    <td key={c} className={cx("px-3 py-2 [overflow-wrap:anywhere]", c.toLowerCase() === wl.search_key.toLowerCase() ? "font-mono font-medium text-ink" : "text-ink-2")}>
                      {item.data[c] ?? item.data[Object.keys(item.data).find((k) => k.toLowerCase() === c.toLowerCase()) ?? ""] ?? ""}
                    </td>
                  ))}
                  {canEdit && (
                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        disabled={busy === `rm:${item.id}`}
                        onClick={() => void run(`rm:${item.id}`, () => api(`/watchlists/${encodeURIComponent(wl.alias)}/items/${item.id}`, { method: "DELETE" }))}
                        className="label text-faint hover:text-critical"
                        title="Delete row"
                      >
                        ×
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** Pull watchlists directly from Microsoft Sentinel (ARM API with automatic Log Analytics _GetWatchlist fallback). */
function SentinelPullSection({ canEdit, onImported }: { canEdit: boolean; onImported: (alias: string) => void }) {
  const [res, setRes] = useState<SentinelDiscoverResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [entityChoice, setEntityChoice] = useState<Record<string, EntityKind>>({});
  const [busyAlias, setBusyAlias] = useState<string | null>(null);

  const discover = async () => {
    setLoading(true);
    setErr(null);
    try {
      const r = await api<SentinelDiscoverResponse>("/watchlists/sentinel/discover");
      setRes(r);
      const guessed: Record<string, EntityKind> = {};
      for (const w of r.watchlists) guessed[w.sentinel_alias] = guessEntityKind(w.sentinel_alias, w.search_key);
      setEntityChoice(guessed);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  };

  const pull = async (w: SentinelCandidate) => {
    setBusyAlias(w.sentinel_alias);
    setErr(null);
    try {
      const imported = await api<WatchlistSummary>("/watchlists/sentinel/import", {
        method: "POST",
        body: JSON.stringify({
          sentinel_alias: w.sentinel_alias,
          entity_kind: entityChoice[w.sentinel_alias] ?? guessEntityKind(w.sentinel_alias, w.search_key),
          source_mode: "auto",
        }),
      });
      refreshAll();
      onImported(imported.alias);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusyAlias(null);
    }
  };

  return (
    <section className="mx-auto max-w-4xl space-y-4 px-6 py-6 max-sm:px-4">
      <div className="rounded-lg border border-rule bg-paper-2 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-0 flex-1">
            <h2 className="text-sm font-semibold text-ink">Pull watchlists from Microsoft Sentinel</h2>
            <p className="mt-1 text-xs text-muted">
              Discovers watchlists in your Microsoft Sentinel workspace via the ARM API (<code className="font-mono">Microsoft.SecurityInsights/watchlists</code>) when{" "}
              <code className="font-mono">SENTINEL_WORKSPACE_RESOURCE_ID</code> is configured, and automatically falls back to Log Analytics KQL (<code className="font-mono">_GetWatchlistAlias</code> /{" "}
              <code className="font-mono">_GetWatchlist</code>) when only <code className="font-mono">SENTINEL_WORKSPACE_ID</code> is set.
            </p>
          </div>
          <Button variant="primary" size="sm" loading={loading} disabled={!canEdit} onClick={() => void discover()}>
            {res ? "Refresh from Sentinel" : "Discover Sentinel watchlists"}
          </Button>
        </div>
        {!canEdit && <p className="mt-2 text-xs text-warning">Importing watchlists requires the Board.Hunt role.</p>}
        {err && (
          <div className="mt-2">
            <ErrorLine>{err}</ErrorLine>
          </div>
        )}
      </div>

      {res && !res.configured && (
        <div className="rounded-lg border border-warning-soft bg-warning-soft/30 p-4 text-xs text-ink-2">
          <p className="font-semibold text-warning">Sentinel workspace not configured</p>
          <p className="mt-1">{res.note}</p>
        </div>
      )}

      {res && res.configured && (
        <>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            <Tag tone="good">{res.method === "sentinel_arm" ? "Connected via ARM API" : "Connected via Log Analytics KQL"}</Tag>
            <span>{res.watchlists.length} watchlist(s) available in Sentinel</span>
            {res.note && <span className="text-warning">{res.note}</span>}
          </div>

          {res.watchlists.length === 0 ? (
            <Empty title="No watchlists found in Sentinel">Create a watchlist in Microsoft Sentinel, or start from our Templates or CSV/JSON tabs.</Empty>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-rule">
              <table className="w-full min-w-[46rem] text-left text-xs">
                <thead className="label border-b border-rule bg-paper-2">
                  <tr>
                    <th className="px-3 py-2 font-normal">Sentinel watchlist</th>
                    <th className="px-3 py-2 font-normal">Search key</th>
                    <th className="px-3 py-2 font-normal">Map as entity kind</th>
                    <th className="px-3 py-2 text-right font-normal">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {res.watchlists.map((w) => (
                    <tr key={w.sentinel_alias} className="border-t border-rule align-middle">
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-ink">{w.display_name}</span>
                          <span className="font-mono text-meta text-muted">({w.sentinel_alias})</span>
                          {w.already_imported && <Tag tone="good">imported as {w.local_alias}</Tag>}
                        </div>
                        {w.description && <p className="mt-0.5 text-muted">{w.description}</p>}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-ink-2">{w.search_key ?? "auto"}</td>
                      <td className="px-3 py-2.5">
                        <Select
                          aria-label={`Entity kind for ${w.sentinel_alias}`}
                          value={entityChoice[w.sentinel_alias] ?? "generic"}
                          onChange={(e) => setEntityChoice((m) => ({ ...m, [w.sentinel_alias]: e.target.value as EntityKind }))}
                          className="h-8 text-xs"
                        >
                          {ENTITY_KINDS.map((k) => (
                            <option key={k.value} value={k.value}>
                              {k.label}
                            </option>
                          ))}
                        </Select>
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <Button size="sm" variant={w.already_imported ? "secondary" : "primary"} loading={busyAlias === w.sentinel_alias} onClick={() => void pull(w)}>
                          {w.already_imported ? "Re-pull & update" : "Pull into blueboard"}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

/** Sentinel-style built-in starter templates gallery. */
function TemplatesGallery({
  templates,
  existingAliases,
  canEdit,
  onCreated,
}: {
  templates: WatchlistTemplate[];
  existingAliases: Set<string>;
  canEdit: boolean;
  onCreated: (alias: string) => void;
}) {
  const [includeSamples, setIncludeSamples] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const create = async (t: WatchlistTemplate) => {
    setBusyId(t.id);
    setErr(null);
    try {
      const created = await api<WatchlistSummary>("/watchlists", {
        method: "POST",
        body: JSON.stringify({
          alias: t.alias,
          name: t.name,
          description: t.description,
          entity_kind: t.entity_kind,
          search_key: t.search_key,
          columns: t.columns,
          template_id: t.id,
          include_sample_rows: includeSamples,
        }),
      });
      refreshAll();
      onCreated(created.alias);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="mx-auto max-w-5xl space-y-4 px-6 py-6 max-sm:px-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted">
          Pre-structured SOC watchlist templates mirroring Microsoft Sentinel's starter gallery. Pick one to create the schema in a single click.
        </p>
        <label className="flex items-center gap-2 text-xs text-ink-2">
          <input type="checkbox" checked={includeSamples} onChange={(e) => setIncludeSamples(e.target.checked)} />
          Include illustrative sample rows
        </label>
      </div>
      {err && <ErrorLine>{err}</ErrorLine>}

      <div className="grid gap-3 md:grid-cols-2">
        {templates.map((t) => {
          const exists = existingAliases.has(t.alias);
          return (
            <div key={t.id} className="flex flex-col justify-between rounded-lg border border-rule bg-paper-2/50 p-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-ink">{t.name}</h3>
                  <Tag tone="accent">{t.entity_kind}</Tag>
                  {exists && <Tag tone="good">created</Tag>}
                </div>
                <p className="mt-1 text-xs text-muted">{t.description}</p>
                <p className="mt-2 font-mono text-meta text-ink-2">
                  key: <span className="text-accent">{t.search_key}</span> · columns: {t.columns.join(", ")}
                </p>
              </div>
              <div className="mt-3 flex items-center justify-between border-t border-rule pt-3">
                <span className="text-meta text-faint">{t.sample_rows.length} sample row(s) included</span>
                <Button size="sm" variant={exists ? "secondary" : "primary"} disabled={!canEdit || exists} loading={busyId === t.id} onClick={() => void create(t)}>
                  {exists ? "Already created" : "Create watchlist"}
                </Button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

/** Drag-and-drop CSV / JSON bulk importer with server-side dry-run diff preview. */
function CsvJsonImporter({
  existing,
  canEdit,
  onImported,
}: {
  existing: WatchlistSummary[];
  canEdit: boolean;
  onImported: (alias: string) => void;
}) {
  const fid = useId();
  const [target, setTarget] = useState<string>("__new");
  const [newName, setNewName] = useState("");
  const [newAlias, setNewAlias] = useState("");
  const [entityKind, setEntityKind] = useState<EntityKind>("user");
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [mode, setMode] = useState<"replace" | "merge">("replace");
  const [searchKey, setSearchKey] = useState("");
  const [content, setContent] = useState("");
  const [aliasEdited, setAliasEdited] = useState(false);
  /** A list this form already created, so retrying after a failed import doesn't fail with "already exists". */
  const created = useRef<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [preview, setPreview] = useState<WatchlistImportPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const readFile = async (file: File) => {
    const text = await file.text();
    setContent(text);
    const isJson = file.name.toLowerCase().endsWith(".json") || text.trimStart().startsWith("[");
    setFormat(isJson ? "json" : "csv");
    if (target === "__new" && !newName) {
      const base = file.name.replace(/\.(csv|json)$/i, "");
      setNewName(base);
      setNewAlias(slugifyAlias(base));
      setEntityKind(guessEntityKind(base));
    }
    setPreview(null);
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    const f = e.dataTransfer.files?.[0];
    if (f) void readFile(f);
  };

  const runImport = async (dryRun: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      let alias = target;
      if (target === "__new") {
        alias = slugifyAlias(newAlias || newName);
        if (!alias) throw new Error("Enter a watchlist name or alias first.");
        if (!dryRun) {
          if (created.current === alias) {
            // A retry: the name or entity kind may have been corrected since the list was made.
            await api(`/watchlists/${encodeURIComponent(alias)}`, { method: "PUT", body: JSON.stringify({ name: newName.trim() || alias, entity_kind: entityKind }) });
          } else await api("/watchlists", {
            method: "POST",
            body: JSON.stringify({
              alias,
              name: newName.trim() || alias,
              entity_kind: entityKind,
              search_key: searchKey.trim() || "value",
            }),
          });
          created.current = alias;
        } else {
          // For dry-run against a brand-new watchlist, preview locally if it doesn't exist yet
          const existingHit = existing.find((x) => x.alias === alias);
          if (!existingHit) {
            const lines = content.trim().split(/\r?\n/).filter(Boolean);
            setPreview({
              alias,
              dry_run: true,
              mode,
              search_key: searchKey.trim() || (format === "csv" ? (lines[0]?.split(",")[0]?.replace(/^"|"$/g, "") ?? "value") : "auto"),
              columns: format === "csv" ? (lines[0]?.split(",").map((x) => x.trim().replace(/^"|"$/g, "")) ?? []) : [],
              parsed_rows: format === "csv" ? Math.max(0, lines.length - 1) : 0,
              added: format === "csv" ? Math.max(0, lines.length - 1) : 0,
              updated: 0,
              unchanged: 0,
              removed: 0,
              skipped_rows: 0,
              sample_rows: [],
            });
            setBusy(false);
            return;
          }
        }
      }

      const res = await api<WatchlistImportPreview>(`/watchlists/${encodeURIComponent(alias)}/import`, {
        method: "POST",
        body: JSON.stringify({
          format,
          content,
          mode,
          search_key: searchKey.trim() || undefined,
          dry_run: dryRun,
        }),
      });
      setPreview(res);
      if (!dryRun) {
        refreshAll();
        onImported(alias);
      }
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="mx-auto max-w-4xl space-y-4 px-6 py-6 max-sm:px-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor={`${fid}-f1`} className="mb-1 block text-xs text-ink-2">Destination watchlist</label>
          <Select id={`${fid}-f1`} className="w-full" value={target} onChange={(e) => { setTarget(e.target.value); setPreview(null); }}>
            <option value="__new">+ Create new watchlist</option>
            {existing.map((w) => (
              <option key={w.alias} value={w.alias}>
                Update: {w.name} ({w.alias})
              </option>
            ))}
          </Select>
        </div>
        <div>
          <label htmlFor={`${fid}-f2`} className="mb-1 block text-xs text-ink-2">Format</label>
          <Select id={`${fid}-f2`} className="w-full" value={format} onChange={(e) => setFormat(e.target.value as "csv" | "json")}>
            <option value="csv">CSV (header row first)</option>
            <option value="json">JSON array of objects</option>
          </Select>
        </div>
        <div>
          <label htmlFor={`${fid}-f3`} className="mb-1 block text-xs text-ink-2">Import mode</label>
          <Select id={`${fid}-f3`} className="w-full" value={mode} onChange={(e) => setMode(e.target.value as "replace" | "merge")}>
            <option value="replace">Replace all rows</option>
            <option value="merge">Merge (upsert by search_key)</option>
          </Select>
        </div>
      </div>

      {target === "__new" && (
        <div className="grid gap-3 rounded-lg border border-rule bg-paper-2 p-3.5 sm:grid-cols-4">
          <div className="sm:col-span-2">
            <label htmlFor={`${fid}-f4`} className="mb-1 block text-xs text-ink-2">Watchlist name</label>
            <Input id={`${fid}-f4`}
              className="w-full"
              value={newName}
              onChange={(e) => {
                setNewName(e.target.value);
                if (!aliasEdited) setNewAlias(slugifyAlias(e.target.value));
              }}
              placeholder="e.g. Finance Approvers"
            />
          </div>
          <div>
            <label htmlFor={`${fid}-f5`} className="mb-1 block text-xs text-ink-2">Alias</label>
            <Input id={`${fid}-f5`} className="w-full font-mono" value={newAlias} onChange={(e) => { setNewAlias(e.target.value); setAliasEdited(e.target.value !== ""); }} placeholder="finance-approvers" />
          </div>
          <div>
            <label htmlFor={`${fid}-f6`} className="mb-1 block text-xs text-ink-2">Entity kind</label>
            <Select id={`${fid}-f6`} className="w-full" value={entityKind} onChange={(e) => setEntityKind(e.target.value as EntityKind)}>
              {ENTITY_KINDS.map((k) => (
                <option key={k.value} value={k.value}>
                  {k.label}
                </option>
              ))}
            </Select>
          </div>
        </div>
      )}

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
        className={cx(
          "rounded-lg border-2 border-dashed p-5 text-center transition-colors",
          dragOver ? "border-accent bg-accent-soft/20" : "border-rule bg-paper-2/40",
        )}
      >
        <p className="text-xs font-medium text-ink-2">Drop a .csv or .json file here, or pick a file / paste below</p>
        <label className="mt-2 inline-flex cursor-pointer items-center rounded-[var(--radius-control)] border border-control bg-paper px-3 py-1.5 text-xs font-medium text-ink hover:border-ink-2">
          Choose file
          <input
            type="file"
            accept=".csv,.json,text/csv,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void readFile(f);
            }}
          />
        </label>
      </div>

      <div className="grid gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="text-xs text-ink-2">Raw CSV or JSON content</label>
          <Input
            value={searchKey}
            onChange={(e) => setSearchKey(e.target.value)}
            placeholder="search_key column (default: first column)"
            className="w-64 font-mono text-xs"
          />
        </div>
        <textarea
          rows={7}
          value={content}
          onChange={(e) => {
            setContent(e.target.value);
            setPreview(null);
          }}
          placeholder={"upn,display_name,role,owner\nceo@contoso.com,Alex Morgan,CEO,soc-duty@contoso.com"}
          className="w-full rounded-[var(--radius-control)] border border-control bg-paper-2 px-3 py-2 font-mono text-xs text-ink placeholder:text-faint"
        />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" disabled={!canEdit || !content.trim()} loading={busy} onClick={() => void runImport(true)}>
          Preview diff
        </Button>
        <Button size="sm" variant="primary" disabled={!canEdit || !content.trim()} loading={busy} onClick={() => void runImport(false)}>
          Import watchlist
        </Button>
        {!canEdit && <span className="text-xs text-warning">Board.Hunt role required to import.</span>}
        {err && <ErrorLine>{err}</ErrorLine>}
      </div>

      {preview && (
        <div className="rounded-lg border border-rule bg-paper-2 p-4 text-xs">
          <p className="font-semibold text-ink">
            Diff preview for <code className="font-mono">{preview.alias}</code> (key: <code className="font-mono text-accent">{preview.search_key}</code>)
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Tag tone="good">+{preview.added} added</Tag>
            <Tag tone="accent">~{preview.updated} updated</Tag>
            <Tag>{preview.unchanged} unchanged</Tag>
            {preview.removed > 0 && <Tag tone="warning">-{preview.removed} removed</Tag>}
            {preview.skipped_rows > 0 && <Tag tone="warning">{preview.skipped_rows} skipped</Tag>}
          </div>
          {preview.columns.length > 0 && (
            <p className="mt-2 font-mono text-meta text-muted">Columns: {preview.columns.join(", ")}</p>
          )}
        </div>
      )}
    </section>
  );
}
