import "./freeze"; // before all others
import { type ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./app.css";

const show = (what: ReactNode) => createRoot(document.getElementById("root")!).render(<StrictMode>{what}</StrictMode>);

// The app is built in the mode "production". In a browser, a page plays it.
if (import.meta.env.MODE === "production") import("./tauri").then(async (m) => show(await m.start()));
else import("./desk").then((m) => show(<m.Desk />));
