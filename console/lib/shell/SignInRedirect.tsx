'use client';

import { useEffect } from 'react';
import { EmptyState } from '../../design';
import { goToSignIn, signInUrl } from '../session/return-path';

export function SignInRedirect({ inline = false }: { inline?: boolean }) {
  useEffect(() => { goToSignIn(); }, []);
  const state = <EmptyState title="Signing you in" action={{ label: 'Sign in', href: signInUrl('/') }} />;
  if (inline) return state;
  return <main className="ag-main" id="ag-main">{state}</main>;
}
