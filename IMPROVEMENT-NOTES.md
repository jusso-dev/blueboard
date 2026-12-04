# Improvement notes (branch `improve/across-the-board-20261202`)

An across-the-board quality pass over the API (`api/Blueboard.Api`) and the SPA (`web/`), building on the recent
broker safety, incident ingest, audit export and watchlist sync fixes.

## Baseline (before any change)

| Command | Result |
|---|---|
| `dotnet build api/Blueboard.slnx -c Release` | Fails offline: `NU1900` (warning as error) because the NuGet vulnerability feed is unreachable through the local proxy (HTTP 429). Not a code problem. |
| `dotnet build api/Blueboard.slnx -c Release -p:NuGetAudit=false` | Pass, 0 warnings (local only; the flag is not committed) |
| `BLUEBOARD_TEST_DATABASE_URL=<local throwaway Postgres 16> dotnet test --solution api/Blueboard.slnx -c Release --no-build` | Pass, 1079 / 1079 |
| `pnpm install --frozen-lockfile` (web) | Pass on retry (npm registry rate-limited the first attempt) |
| `pnpm typecheck`, `pnpm test`, `pnpm build` (web) | Pass: typecheck clean, 181 / 181 vitest, build OK. There is no lint script in `web/package.json`. |

## Ranked findings (audit)

1. **Agents can create and run recurring schedules (authz, persistence).** `ScheduleService.RequireEditor` accepts any
   principal with `Board.Hunt` or `Board.Admin`, including agents calling the REST API with their workload token. An
   agent could create an `agent_prompt` or `playbook` schedule that keeps posting as the board itself in any channel
   every 5 minutes, and the timer runs it with no actor, so it keeps running after an admin disables the agent (the
   same persistence class as TM-12 for follow-ups). The docs say agents get `Board.Hunt` for hunting and lookups only;
   schedules are an operator feature on `/schedules`.
2. **Raw exception text is stored and shown for schedule runs, system jobs and watchlist syncs (safe error mapping).**
   `ScheduleService.ExecuteOneAsync`, `RecordSystemJobAsync` and `WatchlistService.SyncAsync` / discovery store
   `ex.Message` of any exception (Npgsql, HTTP, JSON) in `schedule_runs.error`, `system_job_status.last_error` and
   `watchlists.last_sync_error`, all rendered in the UI. The ingest timer already does the safe thing (BoardException
   text, otherwise the type name).
3. **A cancelled schedule run stays `running` for ever.** `ExecuteOneAsync` excludes `OperationCanceledException`
   from its catch, so a host shutdown mid-run leaves the `schedule_runs` row `running` with no `finished_at`.
4. **Cron expressions that never fire are accepted.** `0 0 30 2 *` (30 February) parses, `NextUtc` returns null, and
   the schedule is saved enabled with `next_run_at = null`: it silently never runs.
5. **SPA: a 2xx response that isn't JSON resolves to `{}`** (`web/src/lib/api.ts`). A proxy login page or SPA
   fallback served with 200 makes `/me` resolve to `{}` and the shell crashes on `me.roles.includes`. Error messages are
   also blank over HTTP/2 (empty `statusText`), and `download()` ignores the JSON error body.
6. **SPA: a persistent 401 forces a token refresh on every request of every poll tick**, and the signed-out screen
   never says why (wrong tenant, missing scope). In the dev/demo host the "Sign in" button does nothing and the
   dev-login link is hidden in production builds.
7. **SPA: one failed poll unmounts whole pages.** `Incident`, `Intel`, `IntelKey`, `Memory`, `Watchlists` and the
   automation panel return an error view whenever `error` is set, even though the live cache keeps the last good
   data; a single 502 discards the open thread and a half-typed action request.
8. **SPA: CSV exports on Reports and Access review fail silently** (unhandled promise rejection, no message).
9. **SPA accessibility:** about 22 form labels on Schedules, Watchlists and Playbooks are not associated with their
   controls; the Approvals list is one big `aria-live` region that re-announces relative times every poll.
10. **Duplicate action requests on retry.** An agent that retries `request_action` after a timeout files a second,
    identical pending approval (no idempotency key or duplicate check). Approving both runs the action twice.
11. **SPA test coverage gaps:** nothing covers `api()` error mapping, the 401 retry, or the shell's signed-out gating.

## Changes

| # | Commit | Finding | What changed | Tests |
|---|---|---|---|---|
| 1 | `3cd6125` | 1 | `ScheduleService` management (create, update, toggle, run now, delete) needs a human principal with `Board.Hunt` or `Board.Admin`; `can_edit` is false for agents. Threat model TM-12 and CHANGELOG updated. | Integration `ScheduleTests.Agents_cannot_create_or_run_schedules_even_with_hunt`, `Overview_tells_an_agent_it_cannot_edit` (both red before) |
| 2 | `452baac` | 2, 3, 4 | `ErrorText.Safe` (BoardException message, else exception type) for schedule runs, system job heartbeats and watchlist sync / discovery errors; cancelled schedule runs recorded as `error`; never-firing cron refused. | Unit `Background_job_errors_show_board_messages_but_only_the_type_of_anything_else`, `Cron_schedule_for_an_impossible_date_has_no_next_run`; integration `A_cron_that_never_fires_is_refused`, `A_failed_run_records_a_safe_error_and_a_cancelled_run_is_not_left_running` (red before) |
| 3 | `4ef99af` | 10 | `Broker.RequestAsync`: an identical open request (same requester, kind, params, incident) returns the waiting one, serialised by an advisory lock, audited `action.request_repeated`. `docs/AGENTS.md` notes retries are safe. The pending-cap test now files three distinct requests. | Integration `ApprovalTests.Repeating_an_identical_pending_request_returns_the_one_already_waiting` (red before, includes 3 concurrent repeats) |
| 4 | `0ed7ac1` | 5, 6, 11 | `api()` refuses non-JSON or empty 2xx; error text falls back to `HTTP <status>`; `download()` surfaces JSON errors; forced token refresh at most every 30 s; sign-in screen shows the reason and sign-in errors, demo mode opens `/dev-login`, 403 gets its own screen. | vitest `api.test.ts` (5 of 10 red before), `shell.test.ts` |
| 5 | `b28412b` | 7, 8 | `showsError()` keeps last good data on transient (0, 429, 5xx) poll failures in six views; `Loading` status replaces blank pages; Reports and Access review exports show failures. | vitest `showsError` cases in `api.test.ts` |
| 6 | `4a546b2` | 9 | 22 labels associated via `useId`/`htmlFor`; accessible names for placeholder-only fields; Approvals and Search announce counts instead of live lists. | vitest `a11y-source.test.ts` (4 of 4 red before) |
| 7 | `e09e860` | web audit | Message action sheet moves focus in, traps Tab, restores focus on close; `lib/focus.ts` shared with the shortcuts dialog. | vitest `focus.test.ts` |
| 8 | `67c5691` | Left for later 1 | Cron runs in the schedule's IANA time zone (DST-aware: skipped times don't run, repeated times run once). Free-text labels refused; migration 024 sets existing rows to `UTC` so run times don't change. Form offers common zones; Sydney presets and templates set the zone. | Unit `Cron_runs_at_wall_clock_time_in_the_schedule_time_zone_across_daylight_saving`, `Schedule_time_zones_are_IANA_ids_or_UTC`; integration `A_schedule_runs_in_its_time_zone_and_free_text_labels_are_refused` (red before); vitest `describeCronClient` zone case |
| 9 | `c915037` | Left for later 2 | The timer files the run row in the claim transaction; each sweep closes runs `running` over 35 minutes as interrupted and re-runs a recent timer run once only if it posted nothing. | Integration `A_run_a_stopped_host_left_running_is_closed_and_run_once_more_only_if_it_posted_nothing` (red before), `A_due_schedule_is_claimed_with_its_run_row_and_advanced` |
| 10 | `e68ab38` | Left for later 3 | Timer `kql_hunt` runs as the schedule's creator (audited and rate-limited as them), stops once they are disabled or lose hunt rights, and re-validates the stored query each run. TM-12 updated. | Integration `A_timer_hunt_rechecks_its_query_and_runs_as_its_owner_while_they_may` (red before) |
| 11 | `de4005e` | Left for later 5 | An identical open action request from a different requester joins the waiting one: their justification is posted in its thread, audited `action.request_joined`. | Integration `ApprovalTests.A_second_requester_asking_for_the_same_action_joins_the_waiting_request` (red before) |
| 12 | `4317016` | Left for later 4 | Router error screens: a page error shows inside the shell with Reload and Back to the board; a shell error gets the same screen at the top; a stale chunk after a deployment says to reload. Routes moved to `routes.tsx`. | vitest `page-error.test.ts` (route coverage red before) |
| 13 | `e3a264a` | Left for later 6 | Pure logic pulled out of Composer (`planPost`), ThreadPanel (`clampWidth`, `panelDocked`, shared focus trap), request-action (`requestBody`, `requestLocation`, `requestError`) and idle sign-out (`watchIdle`); `/config.json` validated with a clear message. | vitest `composer.test.ts`, `watchIdle` cases in `idle.test.ts`, `parseConfig` cases in `auth.test.ts` (red before) |
| 14 | `4499dbd` | Strix vuln-0001 | Idle sign-out applies when the board is reopened: the limit is stored with the last activity time, `initAuth` clears cached tokens instead of restoring a stale session, and the timer expires at once instead of counting the reopen as activity. Sign-out forgets the time; an interactive sign-in restarts it. TM-29 updated. | vitest `idle.test.ts`, 6 new cases (all red before) |
| 15 | `9440c54` | Strix rec 6 | `Settings`, `TiSettings` and connector settings records print URL, key, token, secret and password properties only as set or unset. | Unit `SettingsRedactionTests` (red before) |
| 16 | `b42ec72` | Strix rec 7 | `strix_runs/` is git-ignored. | Checked with `git check-ignore` |
| 17 | `caea33e` | Second audit 1 | `remember`: an agent updates only its own unverified, unarchived memories; the upsert re-checks this in its `where` clause so a concurrent verify or archive by a person isn't overwritten. Before, any agent could overwrite another's entry (still credited to the first) and revive archived ones. | Integration `MemoryTests.An_agent_cannot_overwrite_or_revive_a_memory_it_did_not_write` (red before) |
| 18 | `c5443d1` | Second audit 2 | Threat intel finding status: agents change only findings they posted (403 otherwise); people triage any. | Integration `IntelFindingStatusTests` (red before) |
| 19 | `5516528` | Second audit 4 | Attaching a playbook by hand (REST, MCP `attach_playbook`, ticket inbound) writes `playbook.attached`. | Integration `PlaybookAttachAuditTests` (red before) |
| 20 | `f32e248` | Second audit 3 | Opening a ServiceNow or Jira ticket is serialised per incident and system with an advisory lock spanning check, external create and link insert; a link that still loses is audited `connector.ticket_orphaned`. | Integration `ConnectorTests.Two_people_opening_a_ticket_at_once_create_one_external_ticket` (2 external creates before, 1 after; run 3 times) |

## Second audit (2026-12-04)

A read-only sweep of the remaining routes and MCP tools for authz, validation, SQL, audit and idempotency found six
items. Four were fixed (changes 17 to 20). Every other `limit` and `offset` reaching SQL was found clamped.

## Final results

Second session (2026-12-04), run in the worktree before each commit and at the end:

| Command | Result |
|---|---|
| `dotnet build api/Blueboard.slnx -c Release -p:NuGetAudit=false` | Pass, 0 warnings, 0 errors (audit flag local only, not committed) |
| `BLUEBOARD_TEST_DATABASE_URL=postgres://<local throwaway Postgres 16> dotnet test --solution api/Blueboard.slnx -c Release --no-build` | Pass, 1099 / 1099 (start of session 1093; +6) |
| `pnpm typecheck`, `pnpm test`, `pnpm build` (web) | Pass: 28 files, 235 / 235 tests (start of session 229; +6), build OK. Still no lint script in `web/package.json`. |

First session:

| Command | Result |
|---|---|
| `dotnet build api/Blueboard.slnx -c Release` | First pass: pass, 0 warnings (audit feed reachable). Second pass: fails `NU1900` again (feed unreachable through the proxy); with `-p:NuGetAudit=false` pass, 0 warnings. |
| `BLUEBOARD_TEST_DATABASE_URL=<local Postgres 16> dotnet test --solution api/Blueboard.slnx -c Release --no-build` | Pass, 1093 / 1093 (baseline 1079; +14 new) |
| `dotnet run --project api/Blueboard.Tools -c Release --no-build -- policy-check policy.example.json` | Pass |
| `dotnet build agents/Blueboard.AgentTemplate -c Release -p:NuGetAudit=false`, `dotnet build dev/mock-msapi -c Release` | Pass |
| `dotnet test --project agents/Blueboard.Agent.Sdk.Tests -c Release -p:NuGetAudit=false` | Pass, 33 / 33 |
| `dotnet build agents/Blueboard.EnrichmentAgent -c Release` | Not run to completion: `NU1301`, a package missing from the local cache and nuget.org unreachable through the proxy. Nothing under `agents/` or `api/Blueboard.Contracts` changed on this branch. |
| `dotnet build web/host -c Release -p:NuGetAudit=false` | Pass |
| `pnpm typecheck`, `pnpm test`, `pnpm build` (web) | Pass: 28 files, 229 / 229 tests (baseline 181) |
| `pnpm audit --prod --audit-level high` | No known vulnerabilities |

Note: `BLUEBOARD_TEST_DATABASE_URL` must be a `postgres://` URL; a key=value connection string fails every integration
fixture with `UriFormatException`. On macOS, start the cluster with `LC_ALL` set or PostgreSQL 16 refuses to start
("postmaster became multithreaded during startup").

Environment notes: the outbound proxy intermittently returned HTTP 429 for nuget.org and registry.npmjs.org, so some
builds needed `-p:NuGetAudit=false` locally (never committed). Integration tests ran against a throwaway local
PostgreSQL 16 (`initdb -E UTF8` in `/tmp`, port 55432), not any shared or live database. A cluster created with the
default `SQL_ASCII` encoding fails 13 unrelated tests ("unsupported Unicode escape sequence"); use UTF-8. The demo smoke test (Docker
compose) and the Bicep/shellcheck CI jobs were not run.

## Left for later

The first pass deferred six items; all six were then fixed (changes 8 to 13 above). Still open:

- **On-demand incident sync has no rate limit or audit** (second audit 5). `Ingest.SyncOneAsync`, behind REST and MCP
  `sync_incident`, calls Graph with the board's identity on every request from any Poster agent and never takes the
  `lookup` bucket, so a looping agent can use up the board's Graph throttling budget and starve the ingest timer. The fix
  threads the principal and the limiter through `Ingest`, which the integration fixtures build in several places; left
  so this pass stayed small. Recommended next.
- **Watchlist item offset has no upper bound** (second audit 6, low). `WatchlistService` clamps only the lower end;
  `Search` clamps to 10,000. A one-line `Math.Clamp` plus a test.
- **Ticket open lock holds a pooled connection across the external create.** Bounded by the connector HTTP timeout and
  only per incident and system; acceptable, but worth knowing when sizing the pool.

- **Watchlist ARM error detail.** Discovery now shows only the exception type for non-board errors from the ARM
  path; Graph and ARM HTTP errors are already `BoardException`s and keep their text.
- **No DOM test environment in the SPA.** Component tests render to static markup, so effects, focus and clicks are
  covered through pure functions pulled out of the components rather than by driving the DOM. Adding `happy-dom`
  (not available offline here) would let the composer and panels be tested end to end.
- **Catch-up after an interrupted run is one attempt within 6 hours.** An occurrence missed for longer, or a run that
  posted before the host stopped, is recorded as interrupted and not repeated, by design.
- **Time zones depend on the host's tz data.** Azure Functions on Linux ships it; a zone unknown to a host runs that
  schedule in UTC rather than failing the timer.

## Strix penetration test (report `strix_runs/blueboard_2a75`, 2026-12-02)

The run reviewed the uncommitted `feat/ios-app` changes (iOS app, APNs push, device registration) plus commit
`a8d03a3`, which is on `main` and therefore on this branch. It was read here, not re-run. No high or medium findings.

| Strix item | Status on this branch |
|---|---|
| vuln-0001: web idle sign-out skipped when the board is reopened (Low, CWE-613) | Fixed by `4499dbd`. The idle limit is stored beside the last activity time; `initAuth` clears the cached tokens instead of restoring them when the limit has passed, and the idle timer expires at once instead of counting the reopen as activity. Sign-out forgets the stored time and an interactive sign-in restarts it. vitest `idle.test.ts` (6 new cases, all red before). TM-29 updated. |
| vuln-0002: signed-out or expired iOS device keeps receiving pushes (Low, CWE-613) | Fixed on `fix/ios-push-session` (stacked on this branch with the iOS work): token kept in the Keychain so sign-out always deletes the device; sign-out and expiry unregister from APNs; a signed-in flag makes the notification extension show a generic line; devices not seen for 30 days are skipped and deleted. Integration `ApnsDeviceAgeTests` (red before), iOS `SignedOutPushTests`. Was previously: The iOS app, `Apns.cs`, `DevicesApi.cs` and migration `021_apns_push.sql` (renumbered `025_apns_push.sql` there, since `main` now has its own 021 to 024) exist only as uncommitted work on `feat/ios-app`. The fix belongs there: unregister for remote notifications in `reset()`, persist the last token so sign-out can send the delete, a signed-in flag for the notification extension, and a `last_seen_at` age-out of `push_devices`. |
| Rec 4: device token in the `DELETE /api/devices/{token}` URL | Still open, same reason (code is on `feat/ios-app` only). |
| Rec 5: hidden-preview placeholder for incident and action categories | Fixed on `fix/ios-push-session`. |
| Rec 6: `Settings` records could print secrets | Fixed by `9440c54`. `Settings`, `TiSettings` and the Okta, ServiceNow and Jira settings print any URL, key, token, secret or password property only as set or unset. Unit `SettingsRedactionTests` (red before). The `ApnsAuthKey` the report named is on `feat/ios-app`; its name contains `Key`, so it is covered once that branch rebases. |
| Rec 6: notify the previous owner when a device token moves; persist the iOS idle timer | Still open, iOS branch. |
| Rec 7: `strix_runs/` not ignored by git | Fixed by `b42ec72`. |
| Informational: secret scans found nothing | No action. |

