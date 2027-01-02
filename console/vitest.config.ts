import { defineConfig } from 'vitest/config';

// Unit tests only: they render on the server side of React in Node, so no DOM library is needed.
export default defineConfig({
  test: { environment: 'node', include: ['tests/**/*.test.ts', 'tests/**/*.test.tsx'] },
});
