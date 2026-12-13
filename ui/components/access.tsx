/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own jsx
// transform renders components that import this module).
'use client';
// the signed-in role's capabilities for client components. The app shell
// (ui/components/AppShell.tsx) provides them; without a provider (tests, or no readable
// session) access is null and nothing is gated in the browser: the server still decides.
import { createContext, useContext, type ReactNode } from 'react';
import { actionGate, allows, forbiddenCopy, needsActionCopy, type Access } from '../lib/access';

const AccessContext = createContext<Access | null>(null);

export function AccessProvider({ access, children }: { access: Access | null; children: ReactNode }) {
  return <AccessContext.Provider value={access}>{children}</AccessContext.Provider>;
}

export function useAccess(): Access | null {
  return useContext(AccessContext);
}

export type Gate = { allowed: boolean; role: string; reason: string };

/** Whether the signed-in role holds any of anyOf, its role, and the no-access reason. */
export function useGate(anyOf: readonly string[]): Gate {
  const access = useAccess();
  const role = access?.role ?? '';
  return { allowed: allows(access, anyOf), role, reason: forbiddenCopy(role) };
}

/** Whether the signed-in role is offered a control for one action of rbac.matrix.v2; the reason names the action. */
export function useActionGate(action: string): Gate {
  const access = useAccess();
  const role = access?.role ?? '';
  return { allowed: allows(access, actionGate(action)), role, reason: needsActionCopy(role, action) };
}

/** The visible "no access" label beside a control the role lacks (never colour alone). */
export function NoAccess() {
  return <span className="no-access">no access</span>;
}
