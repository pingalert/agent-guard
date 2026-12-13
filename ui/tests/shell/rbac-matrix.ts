import { readFileSync } from 'node:fs';
import path from 'node:path';

// the reviewed RBAC matrix (rbac.matrix.v2) read from its fixture, so the UI's tests compare the UI with the
// server's own table instead of a hand copy. The file is a small YAML: `actions` is a list, `roles` and `scoped` map a role to
// a flow list. No YAML library is needed (and none may be installed).
export type Matrix = { actions: string[]; roles: Record<string, string[]>; scoped: Record<string, string[]> };

let cached: Matrix | null = null;

export function readMatrix(): Matrix {
  if (cached) return cached;
  const file = path.resolve(__dirname, '../../../internal/shared/rbac/testdata/matrix.yaml');
  const matrix: Matrix = { actions: [], roles: {}, scoped: {} };
  let section = '';
  for (const raw of readFileSync(file, 'utf8').split('\n')) {
    const line = raw.replace(/#.*$/, '');
    if (line.trim() === '') continue;
    const head = /^(actions|roles|scoped):\s*$/.exec(line);
    if (head) { section = head[1]; continue; }
    const item = /^\s+-\s+(\S+)\s*$/.exec(line);
    if (section === 'actions' && item) { matrix.actions.push(item[1]); continue; }
    const row = /^\s+([a-z-]+):\s*\[(.*)\]\s*$/.exec(line);
    if (row && (section === 'roles' || section === 'scoped')) matrix[section][row[1]] = row[2].split(',').map((s) => s.trim()).filter(Boolean);
  }
  cached = matrix;
  return matrix;
}

/** What GET /auth/session lists for a role: its tenant-wide grants, in matrix order. */
export function sessionOf(role: string): { role: string; capabilities: string[] } {
  return { role, capabilities: readMatrix().roles[role] ?? [] };
}
