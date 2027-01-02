'use client';

import { Button, ErrorState } from '../../design';

export default function ConsoleError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return <div><ErrorState variant="retry" /><Button onClick={() => reset()}>Try again</Button></div>;
}
