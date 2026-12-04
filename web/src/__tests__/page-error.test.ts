import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createMemoryRouter, RouterProvider, type RouteObject } from "react-router";

vi.mock("../lib/auth", () => ({
  isDevMode: () => false,
  signIn: vi.fn(),
  signOut: vi.fn(),
  current: () => ({ mode: "entra", apiBase: "/api" }),
  authHeaders: vi.fn(),
}));

import { describeRouteError, PageError } from "../components/page-error";
import { routes } from "../routes";

async function renderFailing(error: unknown, inShell = true) {
  const router = createMemoryRouter(
    [
      {
        path: "/",
        errorElement: createElement(PageError, { inShell }),
        loader: () => {
          throw error;
        },
        element: createElement("p", null, "PAGE-BODY"),
      },
    ],
    { initialEntries: ["/"] },
  );
  await vi.waitFor(() => expect(router.state.initialized).toBe(true));
  return renderToStaticMarkup(createElement(RouterProvider, { router }));
}

describe("router error screen", () => {
  it("shows a plain message and a way back, never a stack trace", async () => {
    const e = new TypeError("Cannot read properties of undefined (reading 'roles')");
    const html = await renderFailing(e);
    expect(html).toContain("Something went wrong on this page");
    expect(html).toContain("reading &#x27;roles&#x27;");
    expect(html).toContain("Back to the board");
    expect(html).toContain('role="alert"');
    expect(html).not.toContain("at ");
    expect(html).not.toContain("PAGE-BODY");
  });

  it("says the rest of the board is fine only when the shell survived", async () => {
    expect(await renderFailing(new Error("page broke"))).toContain("the board itself are unaffected");
    const top = await renderFailing(new Error("shell broke"), false);
    expect(top).not.toContain("unaffected");
    expect(top).toContain("Reload");
  });

  it("tells the user to reload after a deployment replaced the app's files", () => {
    const d = describeRouteError(new TypeError("Failed to fetch dynamically imported module: /assets/Incident-3f2a.js"));
    expect(d.staleBuild).toBe(true);
    expect(d.title).toBe("blueboard was updated");
  });

  it("treats a 404 response as not found", async () => {
    const html = await renderFailing(new Response(null, { status: 404, statusText: "Not Found" }));
    expect(html).toContain("There&#x27;s nothing at this address");
  });
});

describe("every route has an error screen", () => {
  const walk = (list: RouteObject[], guarded: boolean, out: string[]) => {
    for (const r of list) {
      const g = guarded || Boolean(r.errorElement);
      if (!g) out.push(r.path ?? (r.index ? "(index)" : "(layout)"));
      if (r.children) walk(r.children, g, out);
    }
    return out;
  };
  it("in production and the dev host", () => {
    expect(walk(routes(false), false, [])).toEqual([]);
    expect(walk(routes(true), false, [])).toEqual([]);
  });
  it("keeps the shell around a page that fails", () => {
    const shell = routes(false)[0]!;
    expect(shell.errorElement).toBeTruthy();
    expect(shell.children?.[0]?.errorElement).toBeTruthy();
    expect(shell.children?.[0]?.children?.some((r) => r.index)).toBe(true);
  });
});
