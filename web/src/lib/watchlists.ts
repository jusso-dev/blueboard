/** Types and pure helpers for Sentinel-style named Watchlists (/watchlists). */

export type EntityKind = "user" | "device" | "ip" | "domain" | "app" | "cve" | "stack" | "generic";

export type WatchlistSummary = {
  id: string;
  alias: string;
  name: string;
  description: string | null;
  entity_kind: EntityKind;
  search_key: string;
  columns: string[];
  source_kind: "manual" | "csv" | "template" | "sentinel_arm" | "sentinel_kql" | "defender_inventory";
  source_config: Record<string, unknown>;
  enabled: boolean;
  row_count: number;
  last_synced_at: string | null;
  last_sync_status: string | null;
  last_sync_error: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
};

export type WatchlistItem = {
  id: string;
  search_key_raw: string;
  search_key_norm: string;
  data: Record<string, string>;
  updated_at: string;
};

export type WatchlistDetail = {
  watchlist: WatchlistSummary;
  items: WatchlistItem[];
  offset: number;
  limit: number;
};

export type WatchlistTemplate = {
  id: string;
  alias: string;
  name: string;
  description: string;
  entity_kind: EntityKind;
  search_key: string;
  columns: string[];
  sample_rows: Record<string, string>[];
};

export type WatchlistImportPreview = {
  alias: string;
  dry_run: boolean;
  mode: "replace" | "merge";
  search_key: string;
  columns: string[];
  parsed_rows: number;
  added: number;
  updated: number;
  unchanged: number;
  removed: number;
  skipped_rows: number;
  sample_rows: Record<string, string>[];
};

export type SentinelCandidate = {
  sentinel_alias: string;
  display_name: string;
  description: string | null;
  search_key: string | null;
  provider: string | null;
  source_type: string | null;
  method: "sentinel_arm" | "sentinel_kql";
  already_imported: boolean;
  local_alias: string | null;
};

export type SentinelDiscoverResponse = {
  configured: boolean;
  method: string | null;
  note: string | null;
  watchlists: SentinelCandidate[];
};

export type WatchlistEntityMatch = {
  alias: string;
  watchlist_name: string;
  entity_kind: EntityKind;
  matched_value: string;
  source_kind: string;
  data: Record<string, string>;
};

export const ENTITY_KINDS: { value: EntityKind; label: string }[] = [
  { value: "user", label: "Users (UPN / email)" },
  { value: "device", label: "Devices (hostname / ID)" },
  { value: "ip", label: "IP addresses" },
  { value: "domain", label: "Domains / URLs" },
  { value: "app", label: "Apps / AI Agents / SPNs" },
  { value: "cve", label: "CVEs" },
  { value: "stack", label: "Tech stack / vendors" },
  { value: "generic", label: "Generic" },
];

export const SOURCE_LABEL: Record<string, string> = {
  sentinel_arm: "Sentinel ARM",
  sentinel_kql: "Sentinel KQL",
  csv: "CSV / JSON",
  template: "Template",
  manual: "Manual",
  defender_inventory: "Defender inventory",
};

export function guessEntityKind(alias: string, searchKey?: string | null): EntityKind {
  const s = `${alias} ${searchKey ?? ""}`.toLowerCase();
  if (/(agent|service.?principal|spn|\bapp\b|application)/.test(s)) return "app";
  if (/(vip|user|staff|employee|terminated|upn|account|executive)/.test(s)) return "user";
  if (/(asset|host|device|server|workstation|machine|\bdc\b)/.test(s)) return "device";
  if (/(cidr|egress|scanner|network|subnet|(^|[^a-z])ips?([^a-z]|$))/.test(s)) return "ip";
  if (/(domain|fqdn|\burl\b)/.test(s)) return "domain";
  if (/cve/.test(s)) return "cve";
  if (/(stack|vendor|product|software)/.test(s)) return "stack";
  return "generic";
}

export function slugifyAlias(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, 63);
}

/** Extract compact contextual metadata (owner, role, tier, service) for an incident watchlist chip. */
export function matchSummary(data: Record<string, string>): string {
  const keys = ["role", "asset_tier", "business_service", "service", "owner", "sponsor", "business_process", "risk_note", "department", "notes"];
  const parts: string[] = [];
  for (const k of keys) {
    const val = data[k] ?? data[Object.keys(data).find((x) => x.toLowerCase() === k) ?? ""];
    if (val && val.trim()) parts.push(val.trim());
    if (parts.length >= 2) break;
  }
  return parts.join(" · ");
}
