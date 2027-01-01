import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The result is built into the program, and is a part of the repository: so
// "go build" needs no Node.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../internal/cli/dashboard",
    emptyOutDir: true,
    assetsInlineLimit: 0, // the policy of the page allows files, not inline code
    modulePreload: { polyfill: false },
    license: { fileName: "licenses.md" }, // of the packages in app.js
    chunkSizeWarningLimit: 900,
    rolldownOptions: { output: { entryFileNames: "assets/app.js", chunkFileNames: "assets/[name].js", assetFileNames: "assets/[name][extname]" } },
  },
});
