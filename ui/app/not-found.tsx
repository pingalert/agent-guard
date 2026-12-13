import { EmptyState } from '../components/ui/States';

// replaces Next.js's built-in not-found UI, whose inline style attributes and injected
// <style> element the strict CSP refuses. Same text, styled from app/globals.css.: it
// renders inside the shell as an empty state with a way back.
export default function NotFound() {
  return (
    <main className="content">
      <EmptyState title="404" actions={<a className="btn btn-secondary" href="/">Back to the overview</a>}>
        This page could not be found.
      </EmptyState>
    </main>
  );
}
