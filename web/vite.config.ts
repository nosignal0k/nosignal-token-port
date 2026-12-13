import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

const outDir = path.resolve(__dirname, "../internal/admin/webui/dist");

function cleanDistPreservingGitkeep(): Plugin {
  return {
    name: "clean-dist-preserving-gitkeep",
    buildStart() {
      if (!fs.existsSync(outDir)) return;
      for (const entry of fs.readdirSync(outDir)) {
        if (entry === ".gitkeep") continue;
        fs.rmSync(path.join(outDir, entry), { recursive: true, force: true });
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), cleanDistPreservingGitkeep()],
  server: {
    port: 5173,
    proxy: {
      "/admin": "http://127.0.0.1:8081",
      "/healthz": "http://127.0.0.1:8081",
    },
  },
  build: {
    outDir,
    emptyOutDir: false,
    sourcemap: false,
  },
});
