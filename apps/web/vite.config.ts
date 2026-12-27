import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const crossOriginIsolationHeaders = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
};

const devApiOrigin =
  (
    globalThis as {
      process?: { env?: Record<string, string | undefined> };
    }
  ).process?.env?.VITE_DEV_API_ORIGIN || "http://localhost:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    headers: crossOriginIsolationHeaders,
    proxy: {
      "/api": {
        target: devApiOrigin,
        changeOrigin: true,
      },
    },
  },
  preview: {
    headers: crossOriginIsolationHeaders,
  },
  test: {
    environment: "jsdom",
  },
});
