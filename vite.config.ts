import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import pkg from "./package.json";

// Single source for the displayed app version (kept in sync with
// src-tauri/tauri.conf.json + Cargo workspace at release time);
// the Support page must never show a hardcoded stale version.
const appVersion = pkg.version;

// Tauri expects a fixed dev port and ignores src-tauri during watch.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**", "**/crates/**"] },
  },
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  define: { __APP_VERSION__: JSON.stringify(appVersion) },
  build: {
    target: "es2022",
    outDir: "dist",
  },
});
