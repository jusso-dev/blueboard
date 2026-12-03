import { lazy, StrictMode, Suspense, type ComponentType } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import "./styles.css";
import { Shell } from "./components/shell";
import { initAuth } from "./lib/auth";

const page = (loader: () => Promise<{ default: ComponentType }>) => {
  const C = lazy(loader);
  return (
    <Suspense fallback={<div className="p-6 text-sm text-[var(--fg-muted)]">Loading…</div>}>
      <C />
    </Suspense>
  );
};

const routes = (dev: boolean) => [
  {
    element: <Shell />,
    children: [
      { index: true, element: page(() => import("./pages/Queue")) },
      { path: "channels/:name", element: page(() => import("./pages/Channel")) },
      { path: "incidents/:id", element: page(() => import("./pages/Incident")) },
      { path: "search", element: page(() => import("./pages/Search")) },
      { path: "approvals", element: page(() => import("./pages/Approvals")) },
      { path: "reports", element: page(() => import("./pages/Reports")) },
      { path: "agents", element: page(() => import("./pages/Agents")) },
      { path: "policy", element: page(() => import("./pages/Policy")) },
      { path: "setup", element: page(() => import("./pages/Setup")) },
      { path: "settings/notifications", element: page(() => import("./pages/Notifications")) },
      { path: "admin", element: page(() => import("./pages/AdminCenter")) },
      { path: "admin/participants", element: page(() => import("./pages/Participants")) },
      { path: "admin/audit", element: page(() => import("./pages/AuditLog")) },
      { path: "admin/posture", element: page(() => import("./pages/Posture")) },
      { path: "admin/connectors", element: page(() => import("./pages/Connectors")) },
      { path: "intel", element: page(() => import("./pages/Intel")) },
      { path: "intel/:key", element: page(() => import("./pages/IntelKey")) },
      { path: "playbooks", element: page(() => import("./pages/Playbooks")) },
      { path: "schedules", element: page(() => import("./pages/Schedules")) },
      { path: "watchlists", element: page(() => import("./pages/Watchlists")) },
      { path: "memory", element: page(() => import("./pages/Memory")) },
      { path: "exposure", element: page(() => import("./pages/Exposure")) },
      { path: "*", element: page(() => import("./pages/NotFound")) },
    ],
  },
  // Local development and the local demo only: choose a seeded identity (the API refuses dev auth in Azure).
  ...(dev ? [{ path: "dev-login", element: page(() => import("./pages/DevLogin")) }] : []),
];

const root = createRoot(document.getElementById("root")!);
initAuth()
  .then((auth) =>
    root.render(
      <StrictMode>
        <RouterProvider router={createBrowserRouter(routes(auth.mode === "dev"))} />
      </StrictMode>,
    ),
  )
  .catch((e: unknown) => {
    root.render(<p style={{ padding: 24, fontFamily: "system-ui" }}>blueboard couldn't start: {String(e)}</p>);
  });
