import type { NextConfig } from "next";

// Docker : service backend. Dev local : copier .env.local.example → .env.local (localhost:8005).
const BACKEND_URL =
  process.env.BACKEND_URL ||
  (process.env.NODE_ENV === "development" ? "http://localhost:8000" : "http://backend:8000");

const nextConfig: NextConfig = {
  output: "standalone",
  // Un seul worker évite les crashs jest-worker sur Windows (Turbopack / compilation parallèle).
  experimental: {
    cpus: 1,
  },
  async rewrites() {
    return [
      { source: "/api/:path*", destination: `${BACKEND_URL}/api/:path*` },
    ];
  },
};

export default nextConfig;
