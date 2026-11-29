-- Sentinel-style named multi-column watchlists (/watchlists): manual, template, CSV/JSON import,
-- Microsoft Sentinel ARM / Log Analytics KQL sync, and Defender inventory sync.

create table if not exists watchlists (
  id               uuid primary key default gen_random_uuid(),
  alias            text not null unique check (alias ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  name             text not null check (length(name) between 2 and 120),
  description      text check (description is null or length(description) <= 1000),
  entity_kind      text not null default 'generic'
                     check (entity_kind in ('user', 'device', 'ip', 'domain', 'app', 'cve', 'stack', 'generic')),
  search_key       text not null check (length(search_key) between 1 and 80),
  columns          text[] not null default '{}',
  source_kind      text not null default 'manual'
                     check (source_kind in ('manual', 'csv', 'template', 'sentinel_arm', 'sentinel_kql', 'defender_inventory')),
  source_config    jsonb not null default '{}'::jsonb,
  enabled          boolean not null default true,
  row_count        int not null default 0,
  last_synced_at   timestamptz,
  last_sync_status text,
  last_sync_error  text,
  created_by       uuid references principals(id) on delete set null,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

create table if not exists watchlist_items (
  id              uuid primary key default gen_random_uuid(),
  watchlist_id    uuid not null references watchlists(id) on delete cascade,
  search_key_norm text not null check (length(search_key_norm) between 1 and 320),
  search_key_raw  text not null check (length(search_key_raw) between 1 and 320),
  data            jsonb not null default '{}'::jsonb,
  updated_at      timestamptz not null default now(),
  unique (watchlist_id, search_key_norm)
);

create index if not exists watchlist_items_norm on watchlist_items (search_key_norm);
create index if not exists watchlist_items_watchlist on watchlist_items (watchlist_id, search_key_norm);
create index if not exists watchlist_items_data_gin on watchlist_items using gin (data);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'blueboard_app') then
    grant select, insert, update, delete on watchlists, watchlist_items to blueboard_app;
  end if;
end
$$;
