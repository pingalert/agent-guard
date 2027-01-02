import type { NextConfig } from 'next';
import path from 'node:path';

const config: NextConfig = {
  output: 'standalone',
  // No image service: /_next/image skips proxy.ts and calls the local path it is given itself, with the caller's
  // method and none of the caller's headers, so another site's request got past the cross-site check.
  images: { unoptimized: true },
  poweredByHeader: false,
  // `next dev` would otherwise write an AGENTS.md here when it detects a coding agent.
  agentRules: false,
  // The repository root has its own package.json and lockfile: build from this directory, not from there.
  turbopack: { root: path.resolve(__dirname) },
  // Static security headers on every response: pages, the API forward, static build assets and error pages.
  // The nonce Content-Security-Policy and Cache-Control: no-store are set per request in proxy.ts.
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'X-Frame-Options', value: 'DENY' },
        ],
      },
    ];
  },
};
export default config;
