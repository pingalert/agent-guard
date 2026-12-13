import { connection } from 'next/server';
import { AppShell } from '../components/AppShell';
import './globals.css';

export const metadata = { title: 'Platform | Workspace', description: 'Local platform workspace preview' };

// the CSP nonce (proxy.ts) is applied only during dynamic rendering, so every route,
// including the built-in not-found page, renders per request.: every page renders
// inside the shared app shell (components/AppShell.tsx); /login renders bare.
export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await connection();
  return <html lang="en"><body><AppShell>{children}</AppShell></body></html>;
}
