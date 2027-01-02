// The theme choice (light, dark or system) is kept in the browser under THEME_STORAGE_KEY. light and dark set
// data-theme on <html>; system removes it, and tokens.css follows the OS preference. public/theme-init.js applies
// the stored choice before the first paint with the same rules (a test keeps the two in step).

export const THEME_STORAGE_KEY = 'ag-console-theme';
export const THEME_CHOICES = ['light', 'dark', 'system'] as const;
export type ThemeChoice = (typeof THEME_CHOICES)[number];

export function parseThemeChoice(value: unknown): ThemeChoice {
  return value === 'light' || value === 'dark' || value === 'system' ? value : 'system';
}

export function themeAttribute(choice: ThemeChoice): 'light' | 'dark' | null {
  return choice === 'system' ? null : choice;
}

/** The stored choice; system when nothing usable is stored or storage cannot be read. */
export function readThemeChoice(storage: Pick<Storage, 'getItem'> | null): ThemeChoice {
  try {
    return parseThemeChoice(storage?.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'system';
  }
}

/** Stores the choice; a browser that refuses storage keeps the choice for this page only. */
export function saveThemeChoice(choice: ThemeChoice, storage: Pick<Storage, 'setItem'>): void {
  try {
    storage.setItem(THEME_STORAGE_KEY, choice);
  } catch {
    // Storage disabled or full: nothing to keep.
  }
}

export function applyTheme(choice: ThemeChoice, root: Pick<Element, 'setAttribute' | 'removeAttribute'>): void {
  const attribute = themeAttribute(choice);
  if (attribute === null) root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', attribute);
}
