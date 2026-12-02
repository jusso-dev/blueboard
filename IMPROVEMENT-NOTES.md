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

## Final results

| Command | Result |
|---|---|
| `dotnet build api/Blueboard.slnx -c Release` | Pass, 0 warnings (the NuGet audit feed was reachable for this run) |
| `BLUEBOARD_TEST_DATABASE_URL=<local Postgres 16> dotnet test --solution api/Blueboard.slnx -c Release --no-build` | Pass, 1086 / 1086 (baseline 1079; +7 new) |
| `dotnet run --project api/Blueboard.Tools -c Release --no-build -- policy-check policy.example.json` | Pass |
| `dotnet build agents/Blueboard.AgentTemplate -c Release -p:NuGetAudit=false`, `dotnet build dev/mock-msapi -c Release` | Pass |
| `dotnet test --project agents/Blueboard.Agent.Sdk.Tests -c Release -p:NuGetAudit=false` | Pass, 33 / 33 |
| `dotnet build agents/Blueboard.EnrichmentAgent -c Release` | Not run to completion: `NU1301`, a package missing from the local cache and nuget.org unreachable through the proxy. Nothing under `agents/` or `api/Blueboard.Contracts` changed on this branch. |
| `dotnet build web/host -c Release -p:NuGetAudit=false` | Pass |
| `pnpm typecheck`, `pnpm test`, `pnpm build` (web) | Pass: 26 files, 206 / 206 tests (baseline 181) |
| `pnpm audit --prod --audit-level high` | No known vulnerabilities |

Environment notes: the outbound proxy intermittently returned HTTP 429 for nuget.org and registry.npmjs.org, so some
builds needed `-p:NuGetAudit=false` locally (never committed). Integration tests ran against a throwaway local
PostgreSQL 16 (`initdb` in `/tmp`, port 55432), not any shared or live database. The demo smoke test (Docker
compose) and the Bicep/shellcheck CI jobs were not run.

## Left for later

- **Schedule timezone is a display label only.** `timezone` is free text ("UTC (AEST +10)") and cron is always UTC.
  Real zone support (DST-aware next-run) is a feature, not a fix; the form label already says "UTC Cron expression".
- **`RunDueAsync` advances `next_run_at` before the run.** A crash after the claim commits skips that occurrence
  rather than double-running it. That is the safer choice for posting schedules; documenting it is enough for now.
- **`kql_hunt` schedules run with an elevated principal.** A timer run executes as the system principal with
  `Board.Hunt` added, and the query was validated when saved. Now that only people can create schedules this is
  bounded; re-validating the stored query at run time would be a cheap follow-up.
- **No error boundary in the SPA router.** A render-time exception still shows react-router's default screen. With
  the `api()` fix the known trigger is gone; adding `errorElement` deserves its own small change with a design pass.
- **Request-action dedupe is per requester.** Two different agents asking for the same isolation still file two
  requests, by design (each is a separate opinion an approver may want to see). Revisit if approvers find it noisy.
- **Further SPA coverage:** Composer, ThreadPanel, request-action submit flow, `initAuth` (config and redirect
  errors) and the idle sign-out component still have no tests.
- **Watchlist ARM error detail.** Discovery now shows only the exception type for non-board errors from the ARM
  path; Graph and ARM HTTP errors are already `BoardException`s and keep their text.
