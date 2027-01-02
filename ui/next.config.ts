import type { NextConfig } from 'next';
import path from 'node:path';
import { STATIC_SECURITY_HEADERS } from './lib/security/headers';

const config: NextConfig = {
  output: 'standalone',
  // No image service: /_next/image skips proxy.ts and calls the local path it is given itself, with the caller's
  // method and none of the caller's headers, so another site's request got past the cross-site check.
  images: { unoptimized: true },
  turbopack: { root: path.resolve(__dirname) },
  // anti-clickjacking, nosniff and referrer policy on every response, static assets included.
  // The nonce-based Content-Security-Policy is set per request in proxy.ts.
  async headers() {
    return [{ source: '/:path*', headers: [...STATIC_SECURITY_HEADERS] }];
  },
};
export default config;
