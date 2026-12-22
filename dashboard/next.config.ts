import type { NextConfig } from "next";

const backend = process.env.SENTINEL_BACKEND ?? "http://127.0.0.1:8765";
const dev = process.env.NODE_ENV === "development";

// Production is a static export served by the backend itself: one process, one origin.
const config: NextConfig = dev
  ? {
      async rewrites() {
        return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
      },
    }
  : { output: "export" };

export default config;
