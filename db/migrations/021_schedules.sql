-- Recurring SOC schedules, run history, and system timer heartbeats (/schedules).

create table if not exists schedules (
  id              uuid primary key default gen_random_uuid(),
  name            text not null check (length(name) between 3 and 140),
  description     text check (description is null or length(description) <= 1000),
  kind            text not null check (kind in ('playbook', 'kql_hunt', 'watchlist_sync', 'agent_prompt')),
  cron_expr       text not null check (length(cron_expr) between 9 and 64),
  timezone        text not null default 'UTC' check (length(timezone) between 1 and 64),
  channel         text not null default 'triage' check (length(channel) between 1 and 64),
  config          jsonb not null default '{}'::jsonb,
  enabled         boolean not null default true,
  next_run_at     timestamptz,
  last_run_at     timestamptz,
  last_status     text check (last_status is null or last_status in ('ok', 'error', 'skipped')),
  last_error      text,
  last_message_id uuid references messages(id) on delete set null,
  created_by      uuid references principals(id) on delete set null,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create index if not exists schedules_due on schedules (next_run_at) where enabled;

create table if not exists schedule_runs (
  id            uuid primary key default gen_random_uuid(),
  schedule_id   uuid not null references schedules(id) on delete cascade,
  triggered_by  text not null,
  started_at    timestamptz not null default now(),
  finished_at   timestamptz,
  status        text not null check (status in ('running', 'ok', 'error', 'skipped')),
  summary       text,
  message_id    uuid references messages(id) on delete set null,
  error         text
);
create index if not exists schedule_runs_schedule on schedule_runs (schedule_id, started_at desc);

-- Lightweight heartbeat table for built-in Azure Functions timers shown on /schedules -> System jobs.
create table if not exists system_job_status (
  job_id            text primary key,
  last_run_at       timestamptz,
  last_status       text,
  last_duration_ms  int,
  last_summary      text,
  last_error        text,
  updated_at        timestamptz not null default now()
);

-- General / scheduled playbook runs (playbooks with scope 'scheduled' or 'general', no incident required).
create table if not exists playbook_runs (
  id               uuid primary key default gen_random_uuid(),
  playbook_id      text not null,
  channel          text not null default 'triage',
  title            text not null,
  started_by       uuid references principals(id) on delete set null,
  schedule_id      uuid references schedules(id) on delete set null,
  root_message_id  uuid references messages(id) on delete set null,
  all_posted       boolean not null default false,
  started_at       timestamptz not null default now()
);
create index if not exists playbook_runs_pending on playbook_runs (started_at) where not all_posted;
create index if not exists playbook_runs_started on playbook_runs (started_at desc);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'blueboard_app') then
    grant select, insert, update, delete on schedules, schedule_runs, system_job_status, playbook_runs to blueboard_app;
  end if;
end
$$;
