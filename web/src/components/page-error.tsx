import { isRouteErrorResponse, Link, useRouteError } from "react-router";
import { Button } from "./ui";

/** A deployment replaced the app's files while this tab was open: a reload fetches the new ones. */
const STALE_BUILD = /dynamically imported module|Importing a module script failed|error loading dynamically imported module/i;

export function describeRouteError(error: unknown): { title: string; detail: string | null; staleBuild: boolean } {
  if (isRouteErrorResponse(error))
    return error.status === 404
      ? { title: "There's nothing at this address", detail: null, staleBuild: false }
      : { title: "This page couldn't load", detail: `${error.status} ${error.statusText}`.trim(), staleBuild: false };
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : null;
  if (message && STALE_BUILD.test(message))
    return { title: "blueboard was updated", detail: "Reload to get the new version.", staleBuild: true };
  return { title: "Something went wrong on this page", detail: message ? message.slice(0, 300) : null, staleBuild: false };
}

/**
 * The router's error screen. Inside the shell (`inShell`) the navigation stays usable, so one page's crash doesn't
 * take the whole board down; at the top it replaces react-router's developer screen. Shows the message, never a
 * stack trace.
 */
export function PageError({ inShell = false }: { inShell?: boolean }) {
  const { title, detail, staleBuild } = describeRouteError(useRouteError());
  return (
    <div role="alert" className={inShell ? "mx-auto max-w-md px-6 py-16 text-center" : "mx-auto max-w-md px-6 py-24 text-center"}>
      <p className="text-sm font-medium text-ink-2">{title}</p>
      {detail && <p className="mt-1 text-ui text-muted [overflow-wrap:anywhere]">{detail}</p>}
      {inShell && !staleBuild && <p className="mt-1 text-ui text-muted">Your other pages and the board itself are unaffected.</p>}
      <div className="mt-4 flex items-center justify-center gap-3">
        <Button onClick={() => location.reload()}>Reload</Button>
        <Link to="/" reloadDocument={!inShell} className="text-ui text-accent underline-offset-4 hover:underline">
          Back to the board
        </Link>
      </div>
    </div>
  );
}
