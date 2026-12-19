import path from "node:path";
import { defineConfig } from "@rsbuild/core";
import { pluginReact } from "@rsbuild/plugin-react";

export default defineConfig({
  plugins: [pluginReact()],
  html: {
    title: "SSHable",
  },
  server: {
    port: 4000,
  },
  resolve: {
    alias: {
      "@web": path.join(import.meta.dirname, "src"),
    },
  },
});
