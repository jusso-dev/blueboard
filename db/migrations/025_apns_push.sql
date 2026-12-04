-- APNs (the iOS app's push) as a fifth notification sink next to teams, mail, webhook and ntfy, and the device tokens
-- people register from the app (POST /api/devices). The APNs key, key id, team id and bundle id stay in app settings
-- (APNS_*), never in the database. A device token only addresses one app on one phone: it isn't a credential.
--
-- Same drop-and-re-add as 012, so the migration can run again safely.
alter table notifications drop constraint if exists notifications_sink_check;
alter table notifications add constraint notifications_sink_check
  check (sink in ('teams', 'mail', 'webhook', 'ntfy', 'apns'));

-- One row per phone (token), owned by the person last signed in on it. Deleted with the person, and by the notifier
-- when Apple says the token is dead (410, or 400 BadDeviceToken / DeviceTokenNotForTopic / Unregistered).
create table if not exists push_devices (
  id            bigserial primary key,
  principal_id  uuid not null references principals(id) on delete cascade,
  token         text not null unique check (token ~ '^[0-9a-f]+$' and length(token) between 64 and 400 and length(token) % 2 = 0),
  environment   text not null check (environment in ('production', 'development')),
  bundle_id     text not null check (length(bundle_id) between 1 and 155),
  app_version   text check (length(app_version) <= 64),
  device_name   text check (length(device_name) <= 100),
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now()
);
create index if not exists push_devices_principal on push_devices (principal_id);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'blueboard_app') then
    grant select, insert, update, delete on push_devices to blueboard_app;
    grant usage, select on sequence push_devices_id_seq to blueboard_app;
  end if;
exception when insufficient_privilege then
  raise notice 'blueboard: cannot grant push_devices to blueboard_app; relying on default privileges';
end
$$;
