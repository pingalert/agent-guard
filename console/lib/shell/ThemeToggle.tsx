'use client';

import { useEffect, useState } from 'react';
import { applyTheme, readThemeChoice, saveThemeChoice, type ThemeChoice } from '../../design/theme';

const NEXT: Record<ThemeChoice, ThemeChoice> = { system: 'light', light: 'dark', dark: 'system' };
const LABEL = { system: 'System', light: 'Light', dark: 'Dark' };

export function nextThemeChoice(choice: ThemeChoice): ThemeChoice {
  return NEXT[choice];
}

export function chooseTheme(choice: ThemeChoice, storage: Pick<Storage, 'setItem'>,
  root: Pick<Element, 'setAttribute' | 'removeAttribute'>): void {
  saveThemeChoice(choice, storage);
  applyTheme(choice, root);
}

export function ThemeToggle() {
  const [choice, setChoice] = useState<ThemeChoice>('system');
  useEffect(() => { setChoice(readThemeChoice(window.localStorage)); }, []);
  function cycle() {
    const next = nextThemeChoice(choice);
    chooseTheme(next, window.localStorage, document.documentElement);
    setChoice(next);
  }
  return <button type="button" className="ag-button" onClick={cycle}>Theme: {LABEL[choice]}</button>;
}
