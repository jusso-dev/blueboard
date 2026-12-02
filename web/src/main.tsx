import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import "./styles.css";
import { initAuth } from "./lib/auth";
import { routes } from "./routes";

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
