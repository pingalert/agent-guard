import { createElement, type ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';

// components that call useRouter() (for example AddVersion in the inventory list) refuse to render without an
// app router. The e2e specs render static markup outside Next, so they give it this inert one.
const noop = () => undefined;
const router = { back: noop, forward: noop, refresh: noop, push: noop, replace: noop, prefetch: noop, bfcacheId: 0 } as unknown as AppRouterInstance;

export function renderWithRouter(element: ReactElement): string {
  return renderToStaticMarkup(createElement(AppRouterContext.Provider, { value: router }, element));
}
