import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

const mode = vi.hoisted(() => ({ dev: false }));
vi.mock("../lib/auth", () => ({
  isDevMode: () => mode.dev,
  signIn: vi.fn(),
  signOut: vi.fn(),
  current: () => ({ mode: mode.dev ? "dev" : "entra", apiBase: "/api" }),
  authHeaders: vi.fn(),
}));

import { SignedOut } from "../components/shell";

const render = (reason?: string) => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(SignedOut, { reason })));

describe("signed-out screen", () => {
  it("says why the board refused the token", () => {
    mode.dev = false;
    const html = render("token lacks the Board.Use scope");
    expect(html).toContain("Sign in with Microsoft");
    expect(html).toContain("token lacks the Board.Use scope");
  });

  it("doesn't show routine reasons", () => {
    mode.dev = false;
    expect(render("sign in required")).not.toContain("The board said");
  });

  it("offers the demo identity picker in dev mode instead of a dead Microsoft button", () => {
    mode.dev = true;
    const html = render();
    expect(html).toContain("Choose a demo identity");
    expect(html).not.toContain("Sign in with Microsoft");
  });
});
