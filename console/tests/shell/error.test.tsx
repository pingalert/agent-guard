import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import ConsoleError from '../../app/(console)/error';

test('the console error boundary shows retry without server text', () => {
  const error = Object.assign(new Error('SECRET-TEXT'), { digest: 'DIGEST-1' });
  const html = renderToStaticMarkup(<ConsoleError error={error} reset={() => {}} />);
  expect(html).not.toContain(error.message);
  expect(html).not.toContain(error.digest);
  expect(html).toContain('Something went wrong');
  expect(html).toContain('>Try again</button>');
});
