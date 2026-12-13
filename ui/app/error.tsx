'use client';
// the app-root error boundary. A render failure in any page shows inline, inside the
// shell, with a retry (reset re-renders the segment) and a way home. The error's message is
// never shown (it may carry server detail); the digest is the reference for the server log.
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState } from '../components/ui/States';

export default function AppError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return <main className="content">
    <PageHeader eyebrow="Error" title="This page could not be shown." subtitle="Nothing was changed by this failure." />
    <ErrorState title="Something went wrong while rendering this page." onRetry={reset} retryLabel="Try again">
      <p>Try again, or go back to the <a href="/">overview</a>.{error.digest ? <> Reference <code>{error.digest}</code>.</> : null}</p>
    </ErrorState>
  </main>;
}
