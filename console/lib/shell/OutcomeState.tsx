import type { ReactElement } from 'react';
import { ErrorState, PermissionDenied } from '../../design';
import { type ApiOutcome, LICENCE_REQUIRED } from '../api/errors';
import { LicenceRequired } from './LicenceRequired';
import { SignInRedirect } from './SignInRedirect';

export function OutcomeState({ outcome, capability, retryHref, canManageLicence = false }: {
  outcome: Exclude<ApiOutcome<unknown>, { kind: 'ok' }>; capability: string; retryHref: string; canManageLicence?: boolean;
}): ReactElement {
  switch (outcome.kind) {
    case 'unauthenticated': return <SignInRedirect inline />;
    case 'forbidden':
      if (outcome.reason === LICENCE_REQUIRED && outcome.feature !== undefined) return <LicenceRequired feature={outcome.feature} canManage={canManageLicence} />;
      return <PermissionDenied capability={outcome.capability ?? capability} />;
    case 'not_found': return <ErrorState variant="not_found" />;
    case 'conflict': return <ErrorState variant="conflict" action={{ label: 'Reload', href: retryHref }} />;
    case 'retry': return <ErrorState variant="retry" requestId={outcome.requestId} action={{ label: 'Try again', href: retryHref }} />;
    case 'field': return <ErrorState variant="retry" action={{ label: 'Try again', href: retryHref }} />;
  }
}
