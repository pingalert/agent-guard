/** The longest of `hrefs` that is the path itself or a parent of it on a segment boundary; `/` matches only itself. */
export function longestMatch(hrefs: readonly string[], pathname: string): string | null {
  let best: string | null = null;
  for (const href of hrefs) {
    const matches = pathname === href || (href !== '/' && pathname.startsWith(href + '/'));
    if (matches && (best === null || href.length > best.length)) best = href;
  }
  return best;
}
