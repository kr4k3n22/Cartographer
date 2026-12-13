import type { NextConfig } from "next";

// The browser never talks to the API directly by hostname: requests to /api/* go through
// this server, which forwards them over the internal Compose network.
const apiOrigin = process.env.CARTOGRAPHER_API_INTERNAL_URL ?? "http://cartographer-api:8000";

const securityHeaders = [
  {
    key: "Content-Security-Policy",
    // No external origins: fonts, scripts and styles are all served locally.
    value: [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; "),
  },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
];

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
  async rewrites() {
    // This proxy holds each request body in memory and cuts it off after 10 MB, so large
    // evidence is uploaded in chunks (see lib/api.ts uploadFile), never as one request.
    return [{ source: "/api/:path*", destination: `${apiOrigin}/api/:path*` }];
  },
};

export default config;
