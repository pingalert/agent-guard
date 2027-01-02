import type { ReactNode } from 'react';
import { EmptyState } from './EmptyState';
import { ErrorState } from './ErrorState';

/** A list's position and filters as the API layer's pageQuery returns them (the same shape, declared here). */
export type PageState = { cursor?: string; filters: Record<string, string>; invalid: boolean };
export type Column<Row> = { key: string; header: string; cell: (row: Row) => ReactNode; numeric?: boolean; wrap?: boolean };
export type FilterOption = { value: string; label: string };
export type FilterDef = { key: string; label: string; options: readonly FilterOption[] };

/** The list's own path with its filters and, last, the cursor: every value URL-encoded. */
export function pageHref(basePath: string, filters: Record<string, string>, cursor?: string): string {
  const query = new URLSearchParams(filters);
  if (cursor) query.set('cursor', cursor);
  const text = query.toString();
  return text ? `${basePath}?${text}` : basePath;
}

export type DataTableProps<Row> = {
  caption: string;
  basePath: string;
  columns: readonly Column<Row>[];
  rows: readonly Row[];
  rowKey: (row: Row) => string;
  page: PageState;
  nextCursor?: string | null;
  filters?: readonly FilterDef[];
  empty?: ReactNode;
};

/**
 * A server-rendered list with filters and cursor paging kept in the URL. A tampered address (pageQuery says
 * invalid) shows the error state and a link to the first page, never the rows. Changing a filter starts again from
 * the first page: the filter form sends no cursor.
 */
export function DataTable<Row>({ caption, basePath, columns, rows, rowKey, page, nextCursor, filters = [], empty }: DataTableProps<Row>) {
  if (page.invalid) {
    return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: basePath }} />;
  }
  return (
    <div className="ag-table-wrap">
      {filters.length > 0 ? (
        <form className="ag-table-filters" method="get" action={basePath}>
          {filters.map(filter => (
            <label className="ag-table-filter" key={filter.key}>
              {filter.label}
              <select className="ag-select" name={filter.key} defaultValue={page.filters[filter.key] ?? ''}>
                <option value="">All</option>
                {filter.options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
              </select>
            </label>
          ))}
          <button type="submit" className="ag-button">Apply</button>
        </form>
      ) : null}
      {rows.length === 0 ? (empty ?? <EmptyState title="Nothing to show" />) : (
        <table className="ag-table">
          <caption className="ag-table-caption">{caption}</caption>
          <thead>
            <tr>{columns.map(column => <th key={column.key} scope="col" className={column.numeric ? 'ag-table-numeric' : undefined}>{column.header}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map(row => (
              <tr key={rowKey(row)}>
                {columns.map(column => <td key={column.key} className={column.numeric ? 'ag-table-numeric' : column.wrap ? 'ag-cell-wrap' : undefined}>{column.cell(row)}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {page.cursor || nextCursor ? (
        <nav className="ag-table-pager" aria-label={`${caption} pages`}>
          {page.cursor ? <a className="ag-table-page" href={pageHref(basePath, page.filters)}>First page</a> : null}
          {nextCursor ? <a className="ag-table-page" rel="next" href={pageHref(basePath, page.filters, nextCursor)}>Next page</a> : null}
        </nav>
      ) : null}
    </div>
  );
}
