import type { Metadata } from 'next';
import { headers } from 'next/headers';
import type { ReactNode } from 'react';
// Bundled by Next into same-origin stylesheets under /_next/static/, which style-src 'self' allows.
import '../design/tokens.css';
import '../design/components.css';

export const metadata: Metadata = { title: 'Agent Guard console' };

// Every page renders per request, so Next applies the proxy's nonce to its own scripts and styles; a page
// prerendered at build carries no nonce and the policy would block its scripts.
export const dynamic = 'force-dynamic';

// The theme script is a same-origin file loaded with the request's nonce, before the body, so the stored theme
// applies before the first paint. It sets data-theme on <html> before React hydrates, hence suppressHydrationWarning.
export default async function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script src="/theme-init.js" nonce={nonce} />
      </head>
      <body>{children}</body>
    </html>
  );
}
