import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test, vi } from 'vitest';
import { chooseTheme, nextThemeChoice, ThemeToggle } from '../../lib/shell/ThemeToggle';

test('theme toggle cycles system light dark and persists', () => {
  expect(nextThemeChoice('system')).toBe('light');
  expect(nextThemeChoice('light')).toBe('dark');
  expect(nextThemeChoice('dark')).toBe('system');
  const storage = { setItem: vi.fn() };
  const root = { setAttribute: vi.fn(), removeAttribute: vi.fn() };
  chooseTheme('dark', storage, root);
  expect(storage.setItem).toHaveBeenCalledWith('ag-console-theme', 'dark');
  expect(root.setAttribute).toHaveBeenCalledWith('data-theme', 'dark');
  chooseTheme('system', storage, root);
  expect(storage.setItem).toHaveBeenLastCalledWith('ag-console-theme', 'system');
  expect(root.removeAttribute).toHaveBeenCalledWith('data-theme');
  expect(renderToStaticMarkup(<ThemeToggle />)).toContain('Theme: System');
});
