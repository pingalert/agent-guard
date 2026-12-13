'use client';

import { useLayoutEffect, type RefObject } from 'react';

// the UI's Content-Security-Policy has no 'unsafe-inline' in style-src, so a style=""
// attribute in server-rendered HTML is ignored by the browser. Dynamic geometry is applied after
// mount through the CSSOM (element.style.setProperty), which CSP allows. Keys are CSS property
// names (kebab-case); static styling belongs in app/globals.css.
export function useCssomStyle(ref: RefObject<HTMLElement | null>, style: Readonly<Record<string, string>>): void {
  const key = JSON.stringify(style);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    for (const [name, value] of Object.entries(JSON.parse(key) as Record<string, string>)) {
      element.style.setProperty(name, value);
    }
  }, [ref, key]);
}
