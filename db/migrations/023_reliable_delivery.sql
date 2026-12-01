-- Replay historical audit IDs once: the old cursor could skip late commits.
create table audit_export_pending (
    audit_id bigint primary key references audit_log(id)
);
create function queue_audit_export() returns trigger language plpgsql as $$
begin
    insert into audit_export_pending (audit_id) values (new.id);
    return new;
end
$$;
create trigger audit_export_enqueue after insert on audit_log
    for each row execute function queue_audit_export();
insert into audit_export_pending select id from audit_log;
do $$ begin
    if exists (select 1 from pg_roles where rolname = 'blueboard_app') then
        grant select, insert, delete on audit_export_pending to blueboard_app;
    end if;
end $$;

alter table incidents add column ingest_initialized boolean not null default false;
create index incidents_pending_initialization on incidents(id) where not ingest_initialized;

alter table actions drop constraint actions_status_check;
alter table actions add constraint actions_status_check check (status in
    ('pending_approval','approved_once','approved','denied','running','awaiting_provider','succeeded','failed','rejected','expired'));
create index actions_awaiting_provider on actions(updated_at, id) where status = 'awaiting_provider';

update actions set revert_state = null, revert_at = null
where revert_state = 'scheduled' and result @> '{"dry_run":true}';

-- Reconcile historical submissions without issuing their external write again.
update actions set status = 'awaiting_provider', finished_at = null,
    revert_at = null, revert_state = case when revert_state = 'scheduled' then null else revert_state end
where status = 'succeeded' and kind in ('isolate_device','release_device','restrict_app_execution',
    'unrestrict_app_execution','run_av_scan','collect_investigation_package','stop_and_quarantine_file')
    and result->>'status' in ('Pending','InProgress') and result->>'id' ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$';

-- Historical responses that were already terminal failures cannot authorize a reversal.
update actions set status = 'failed', error = 'Defender machine action ended with ' || (result->>'status'),
    revert_at = null, revert_state = case when revert_state = 'scheduled' then null else revert_state end
where status = 'succeeded' and kind in ('isolate_device','release_device','restrict_app_execution',
    'unrestrict_app_execution','run_av_scan','collect_investigation_package','stop_and_quarantine_file')
    and result->>'status' in ('Failed','Cancelled','TimeOut');
