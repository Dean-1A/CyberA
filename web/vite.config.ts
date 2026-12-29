import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Widgets that build on the rest of antd/rc (and the barrel that re-exports
// them). Nothing in the base chunk may import these, or the chunks would cycle.
const antdData =
  /\/antd\/es\/(index\.js|table|tree|tree-select|select|form|input|input-number|date-picker|time-picker|calendar|pagination|splitter|cascader|mentions|auto-complete|transfer|typography|list|radio|color-picker)(\/|\.js|$)/;
// Leaf modules inside those folders that base widgets import directly.
const antdShared =
  /\/antd\/es\/(form\/(context|hooks|util|validateMessagesContext)|color-picker\/(color|util|components\/ColorPresets)|(date-picker|time-picker|calendar)\/locale)/;
const rcData =
  /^rc-(table|tree|tree-select|select|field-form|input|input-number|picker|pagination|textarea|collapse|cascader|mentions)$/;

export default defineConfig(({ command }) => {
  // CYBER_AGENT_DEV_API points the dev proxy at another Server (e.g. an
  // SSH-tunneled remote) without spinning up a local stack.
  const apiTarget = process.env.CYBER_AGENT_DEV_API || "http://127.0.0.1:8000";
  return {
    plugins: [react()],
    base: command === "build" ? "/static/" : "/",
    publicDir: "public",
    build: {
      outDir: "dist",
      emptyOutDir: true,
      rollupOptions: {
        output: {
          // Long-lived vendor chunks: app deploys stop invalidating the
          // browser cache for React/antd/cytoscape, and no app chunk carries
          // a whole library.
          manualChunks(id: string) {
            const pkg = id.match(/node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1];
            if (!pkg) return undefined;
            // Data-entry/data-display widgets sit on top of the rest of antd
            // (never the other way round), so they form their own chunk.
            if (pkg === "antd")
              return antdData.test(id) && !antdShared.test(id)
                ? "vendor-antd-data"
                : "vendor-antd";
            if (rcData.test(pkg)) return "vendor-rc-data";
            // Icons only depend on rc/@ant-design, never the reverse, so they
            // split cleanly; rc-* and @ant-design core import each other and
            // must share one chunk.
            if (pkg === "@ant-design/icons" || pkg === "@ant-design/icons-svg")
              return "vendor-antd-icons";
            if (pkg.startsWith("rc-") || pkg.startsWith("@rc-component/") || pkg.startsWith("@ant-design/"))
              return "vendor-rc";
            if (["react", "react-dom", "scheduler", "react-router", "react-router-dom", "@tanstack/query-core", "@tanstack/react-query"].includes(pkg))
              return "vendor-react";
            if (pkg === "cytoscape") return "vendor-cytoscape";
            return undefined;
          },
        },
      },
    },
    server: {
      port: 5173,
      proxy: {
        "/api": apiTarget,
      },
    },
  };
});
