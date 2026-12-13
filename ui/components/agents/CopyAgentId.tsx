/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// An agent's id, shortened (the full id in the title), with a Copy button: the clipboard API, else the
// full id is selected so the viewer can copy it. For pasting into the Kill console and break-glass forms.
import { useRef, useState } from 'react';

export const shortAgentId = (id: string): string => (id.length > 13 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id);

export function CopyAgentId({ id }: { id: string }) {
  const ref = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState(false);
  function select() {
    const node = ref.current;
    if (!node) return;
    const range = document.createRange();
    range.selectNodeContents(node);
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(range);
  }
  async function copy() {
    try {
      if (!navigator.clipboard) throw new Error('no clipboard');
      await navigator.clipboard.writeText(id);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      select();
    }
  }
  return <span className="cell-sub" data-testid="agent-id">
    <code ref={ref} className="mono small" title={id} data-full-id={id}>{shortAgentId(id)}</code>{' '}
    <button type="button" className="btn btn-secondary btn-sm" aria-label={`Copy agent id ${id}`} onClick={() => void copy()}>{copied ? 'Copied' : 'Copy'}</button>
  </span>;
}
