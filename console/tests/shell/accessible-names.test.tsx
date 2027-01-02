import { renderToStaticMarkup as render } from 'react-dom/server';
import { expect, test } from 'vitest';
import { ConfirmDialog, CopyableId, ErrorState } from '../../design';

test('ConfirmDialog aria-labelledby equals the title h2 id', () => {
  const dialog = render(<ConfirmDialog open title="Confirm action" confirmLabel="Continue" target={{ label: 'Agent', name: 'Alpha' }}
    onConfirm={() => {}} onCancel={() => {}} />);
  const label = /aria-labelledby="([^"]+)"/.exec(dialog)?.[1];
  expect(label).toBeTruthy();
  expect(/<h2[^>]* id="([^"]+)">Confirm action<\/h2>/.exec(dialog)?.[1]).toBe(label);
});

test('CopyableId is labelled Copy ID', () => {
  expect(render(<CopyableId value="x" />)).toContain('aria-label="Copy ID"');
});

test('ErrorState is labelled Copy request ID', () => {
  expect(render(<ErrorState variant="retry" requestId="01890000-0000-7000-8000-000000000001" />)).toContain('aria-label="Copy request ID"');
});
