import type { AccountInfo, IPublicClientApplication } from "@azure/msal-browser";
import { resetActivity, sessionStale } from "./idle";

/**
 * Microsoft Entra sign-in for the browser (MSAL, authorisation code flow with PKCE).
 *
 * The web host serves /config.json with the tenant, client id, API URL and scope, so one build runs in every
 * environment. Tokens live in localStorage so sign-in persists across tabs, reloads and notification deep links
 * (cleared on sign-out and idle sign-out) and are sent as a bearer token to the Function App. Local development
 * skips all of this: the API runs with DEV_AUTH and /dev-login picks an identity.
 */
export type PublicConfig = { mode?: "entra"; tenant_id: string; client_id: string; authority: string; api_base_url: string; scope: string };
/** Served only by a local demo host (BLUEBOARD_DEV_AUTH, refused in Azure). */
export type DevConfig = { mode: "dev"; api_base_url: string };

type Auth = { mode: "dev"; apiBase: string } | { mode: "entra"; apiBase: string; pca: IPublicClientApplication; config: PublicConfig };

let auth: Auth | undefined;

/**
 * The host decides the sign-in mode. "dev" (the local demo) is honoured only when the API agrees: its /api/me
 * accepts a dev identity, which it does only with DEV_AUTH, which the API refuses in Azure. A host that claims
 * "dev" in front of a real API therefore gets an error instead of a sign-in bypass.
 */
export async function devApiConfirms(apiBase: string, fetcher: typeof fetch = fetch): Promise<boolean> {
  try {
    const res = await fetcher(`${apiBase}/me`, { headers: { "x-dev-principal": "analyst" }, credentials: "omit" });
    return res.ok;
  } catch {
    return false;
  }
}

const REQUIRED = ["tenant_id", "client_id", "authority", "api_base_url", "scope"] as const;

/**
 * The web host's /config.json, checked before MSAL sees it: a host that serves index.html for every path, or a
 * config missing a field, fails with a message naming the problem instead of a JSON parse error or an MSAL one.
 */
export function parseConfig(text: string): PublicConfig | DevConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("web host configuration (/config.json) isn't JSON: check the web host serves it and not the app page");
  }
  if (!raw || typeof raw !== "object") throw new Error("web host configuration (/config.json) must be a JSON object");
  const c = raw as Record<string, unknown>;
  const str = (k: string) => typeof c[k] === "string" && (c[k] as string).trim() !== "";
  if (c.mode === "dev") {
    if (!str("api_base_url")) throw new Error("web host configuration (/config.json) is missing api_base_url");
    return c as DevConfig;
  }
  const missing = REQUIRED.filter((k) => !str(k));
  if (missing.length) throw new Error(`web host configuration (/config.json) is missing ${missing.join(", ")}`);
  return c as PublicConfig;
}

export async function initAuth(): Promise<Auth> {
  if (auth) return auth;
  if (import.meta.env.DEV) return (auth = { mode: "dev", apiBase: "/api" });
  const res = await fetch("/config.json", { cache: "no-store" });
  if (!res.ok) throw new Error(`web host configuration missing (/config.json: HTTP ${res.status})`);
  const raw = parseConfig(await res.text());
  if (raw.mode === "dev") {
    if (!(await devApiConfirms(raw.api_base_url))) throw new Error("the web host is in dev mode but the API does not accept dev sign-in");
    return (auth = { mode: "dev", apiBase: raw.api_base_url });
  }
  const config = raw;
  // Loaded only in deployed builds, as its own chunk: local development never pulls MSAL in.
  const { createStandardPublicClientApplication } = await import("@azure/msal-browser");
  const pca = await createStandardPublicClientApplication({
    auth: {
      clientId: config.client_id,
      authority: config.authority,
      redirectUri: `${location.origin}/redirect`,
      postLogoutRedirectUri: `${location.origin}/`,
    },
    cache: { cacheLocation: "localStorage" },
  });
  let result = null;
  try {
    result = await pca.handleRedirectPromise();
  } catch (e) {
    // Stale or cancelled redirect state shouldn't prevent the app from booting into a cached session or sign-in screen.
    console.warn("auth redirect handling failed", e);
  }
  const store = storage();
  if (result?.account) {
    // A completed interactive sign-in starts the idle clock afresh.
    resetActivity(store, Date.now());
  } else if (sessionStale(store, Date.now())) {
    // Left idle past the limit with no tab open: don't restore the cached session, ask for sign-in instead.
    await pca.clearCache();
    resetActivity(store, null);
    return (auth = { mode: "entra", apiBase: config.api_base_url, pca, config });
  }
  const acc = result?.account ?? resolveAccount(pca);
  if (acc) pca.setActiveAccount(acc);
  return (auth = { mode: "entra", apiBase: config.api_base_url, pca, config });
}

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

type AccountPca = Pick<IPublicClientApplication, "getActiveAccount" | "getAllAccounts" | "setActiveAccount">;
type TokenPca = AccountPca & Pick<IPublicClientApplication, "acquireTokenSilent">;

/** Resolve the active Entra account, falling back to any cached account (e.g. after sign-in in another tab). */
export function resolveAccount(pca: AccountPca): AccountInfo | null {
  const existing = pca.getActiveAccount();
  if (existing) return existing;
  const first = pca.getAllAccounts()[0] ?? null;
  if (first) pca.setActiveAccount(first);
  return first;
}

export function current(): Auth {
  if (!auth) throw new Error("initAuth() first");
  return auth;
}

export function account(): AccountInfo | null {
  const a = current();
  return a.mode === "entra" ? resolveAccount(a.pca) : null;
}

/** True in local development and the local demo (dev identities, no Entra). */
export function isDevMode(): boolean {
  return auth?.mode === "dev";
}

export async function signIn() {
  const a = current();
  if (a.mode === "entra") await a.pca.loginRedirect({ scopes: [a.config.scope], redirectStartPage: location.href });
  // The demo host has no Microsoft sign-in: choosing an identity is the sign-in.
  else location.assign("/dev-login");
}

export async function signOut() {
  const a = current();
  // The next sign-in starts a fresh idle clock rather than inheriting the one that just expired.
  resetActivity(storage(), null);
  if (a.mode === "entra") await a.pca.logoutRedirect({ account: resolveAccount(a.pca) });
  else {
    sessionStorage.removeItem("bb_dev_principal");
    location.assign("/dev-login");
  }
}

/** Acquire a bearer header from MSAL, returning null when interactive sign-in is required. */
export async function acquireEntraHeaders(pca: TokenPca, scope: string, forceRefresh = false): Promise<Record<string, string> | null> {
  const acc = resolveAccount(pca);
  if (!acc) return null;
  try {
    const t = await pca.acquireTokenSilent({ scopes: [scope], account: acc, ...(forceRefresh ? { forceRefresh: true } : {}) });
    return { authorization: `Bearer ${t.accessToken}` };
  } catch (e) {
    const err = e as { name?: string; errorCode?: string };
    // InteractionRequiredAuthError (consent, MFA, expired session) or no_account_error (signed out in another tab):
    // send the user through sign-in again rather than reporting the API unreachable.
    if (err.name === "InteractionRequiredAuthError" || err.errorCode === "no_account_error") return null;
    throw e;
  }
}

/** Authorization header for an API call, or null when the user must sign in. */
export async function authHeaders(forceRefresh = false): Promise<Record<string, string> | null> {
  const a = current();
  if (a.mode === "dev") {
    const dev = sessionStorage.getItem("bb_dev_principal");
    return dev ? { "x-dev-principal": dev } : {};
  }
  return acquireEntraHeaders(a.pca, a.config.scope, forceRefresh);
}
