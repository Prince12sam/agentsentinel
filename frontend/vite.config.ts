import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In dev, /api is proxied to the backend; in Docker, nginx does the same.
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    rollupOptions: {
      output: { manualChunks: { react: ["react", "react-dom", "react-router-dom"], charts: ["recharts"] } },
    },
  },
  server: {
    port: 5173,
    proxy: {
      // Dev-only equivalent of the nginx rule: the key stays server-side and is only added to the
      // console's write paths when the request carries the X-AgentSentinel-UI header.
      "^/api/v1/(alerts|rules|investigations|agents|response|settings|demo/replay)(/|$)": {
        target: process.env.VITE_API_PROXY ?? "http://localhost:8000",
        configure: (proxy) => {
          proxy.on("proxyReq", (proxyReq, req) => {
            if (req.headers["x-agentsentinel-ui"] === "1") {
              proxyReq.setHeader("X-API-Key", process.env.AGENTSENTINEL_API_KEY ?? "change-me");
            }
          });
        },
      },
      "/api": process.env.VITE_API_PROXY ?? "http://localhost:8000",
      // Read-only view of what the built-in mock SOC webhook received.
      "/mock/webhook/received": process.env.VITE_API_PROXY ?? "http://localhost:8000",
    },
  },
});
