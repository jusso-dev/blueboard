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

(filled in as commits land)

## Left for later

(filled in at the end)
