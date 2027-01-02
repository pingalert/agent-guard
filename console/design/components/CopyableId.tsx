'use client';

import { useState } from 'react';
import { Icon } from '../icons';

/** An identifier in full, as text, with a button that copies it. */
export function CopyableId({ value, label = 'ID' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard?.writeText(value).then(() => setCopied(true), () => setCopied(false));
  }
  return (
    <span className="ag-copyable">
      <code className="ag-code">{value}</code>
      <button type="button" className="ag-icon-button" aria-label={copied ? `${label} copied` : `Copy ${label}`} onClick={copy}>
        <Icon name={copied ? 'check' : 'copy'} />
      </button>
    </span>
  );
}
