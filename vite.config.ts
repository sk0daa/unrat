import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  clearScreen: false,
  server: { port: 5317, strictPort: true, watch: { ignored: ["**/src-tauri/**", "**/analysis-engine/**"] } },
  worker: { format: "es" },
  // WebView2 is evergreen Chromium, so no older browsers need support.
  build: { target: "chrome120", chunkSizeWarningLimit: 6000 },
  test: { environment: "jsdom", include: ["tests/**/*.test.{ts,tsx}"] },
});
