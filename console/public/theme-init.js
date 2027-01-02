// Applies the stored theme choice before the first paint: light or dark sets data-theme on <html>; anything else
// (system, nothing stored, storage refused) removes it so the stylesheet follows the OS preference. Loaded as a
// same-origin file with the page's nonce; the same rules live in design/theme.ts.
(function () {
  var choice = null;
  try {
    choice = window.localStorage.getItem('ag-console-theme');
  } catch (e) {
    choice = null;
  }
  var root = document.documentElement;
  if (choice === 'light' || choice === 'dark') root.setAttribute('data-theme', choice);
  else root.removeAttribute('data-theme');
})();
