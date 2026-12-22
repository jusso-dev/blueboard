-- A general or scheduled playbook run posts each step once. Incident steps (006) and intel runs (018) already have this
-- index; without it two workers unlocking the same run could both post a step.

-- Duplicates from before the index stay on the board as ordinary messages: only their link to the run is removed, keeping
-- the copy someone finished or claimed, else the first.
update messages m set payload = m.payload #- '{checklist,general_run}'
from (
  select id, row_number() over (
           partition by payload #>> '{checklist,general_run}', payload #>> '{checklist,step}'
           order by case claim_state when 'done' then 0 when 'claimed' then 1 else 2 end, seq) as n
  from messages
  where type = 'question' and incident_id is null and payload #> '{checklist,general_run}' is not null
) d
where d.id = m.id and d.n > 1;

create unique index if not exists messages_general_checklist_step
  on messages ((payload #>> '{checklist,general_run}'), (payload #>> '{checklist,step}'))
  where type = 'question' and incident_id is null and payload #> '{checklist,general_run}' is not null;
