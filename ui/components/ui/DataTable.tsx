/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// the list table. A header row, one row per item, an empty state in place of the table
// when there are no rows, and at phone width each row becomes a card whose cells carry their
// column label (data-label, CSS only).
import type { ReactNode } from 'react';

export type Column<T> = {
  key: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** The phone-width label; defaults to the header when it is text. */
  label?: string;
  align?: 'start' | 'end';
  testId?: string;
};

type RowAttrs = Record<`data-${string}`, string | undefined>;

export function DataTable<T>({ columns, rows, rowKey, empty, label, rowAttrs, rowClassName, testId }: {
  columns: readonly Column<T>[];
  rows: readonly T[];
  rowKey: (row: T, index: number) => string;
  /** Rendered instead of the table when there are no rows. */
  empty?: ReactNode;
  /** The table's accessible name. */
  label: string;
  rowAttrs?: (row: T) => RowAttrs;
  rowClassName?: (row: T) => string;
  testId?: string;
}) {
  if (rows.length === 0 && empty !== undefined) return <>{empty}</>;
  return <div className="table-wrap">
    <table className="data-table" aria-label={label} data-testid={testId}>
      <thead><tr>{columns.map((c) => <th key={c.key} scope="col" className={c.align === 'end' ? 'cell-end' : undefined}>{c.header}</th>)}</tr></thead>
      <tbody>
        {rows.map((row, index) => <tr key={rowKey(row, index)} className={rowClassName?.(row)} {...(rowAttrs?.(row) ?? {})}>
          {columns.map((c) => <td key={c.key} data-label={c.label ?? (typeof c.header === 'string' ? c.header : '')}
            className={c.align === 'end' ? 'cell-end' : undefined} data-testid={c.testId}>{c.cell(row)}</td>)}
        </tr>)}
      </tbody>
    </table>
  </div>;
}
