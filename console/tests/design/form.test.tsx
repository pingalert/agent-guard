import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import type { FormEvent } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test, vi } from 'vitest';
import { Form } from '../../design';

const CONSOLE = path.resolve(__dirname, '../..');
const form = (busy?: boolean, onSubmit?: () => void) => Form({ label: 'Rename', submitLabel: 'Save', busy, onSubmit, children: null });
const submit = (element: ReturnType<typeof form>) => {
  const event = { preventDefault: vi.fn() };
  element.props.onSubmit?.(event as unknown as FormEvent<HTMLFormElement>);
  return event.preventDefault;
};

test('the submit button of a busy form keeps the focus and reads as unavailable', () => {
  // A disabled button loses the focus to the page; aria-disabled says the same and keeps it.
  expect(renderToStaticMarkup(form(true))).toContain('<button type="submit" class="ag-button ag-button-primary" aria-disabled="true">Save</button>');
  expect(renderToStaticMarkup(form(false))).toContain('<button type="submit" class="ag-button ag-button-primary">Save</button>');
});

test('a busy form refuses every submit', () => {
  const send = vi.fn();
  expect(submit(form(true, send)), 'the browser posts nothing either').toHaveBeenCalledTimes(1);
  expect(send).not.toHaveBeenCalled();
  submit(form(false, send));
  expect(send).toHaveBeenCalledTimes(1);
});

test('an idle form adds no handler of its own', () => {
  // A page rendered on the server cannot pass one to the browser.
  expect(form().props.onSubmit).toBeUndefined();
});

test('a busy button looks like a disabled one', () => {
  expect(readFileSync(path.join(CONSOLE, 'design/components.css'), 'utf8'))
    .toContain('.ag-button:disabled, .ag-button[aria-disabled="true"] { opacity: 0.5; cursor: not-allowed; }');
});

test('every form that saves says when it is busy and its handler refuses a second submit itself', () => {
  const saving = (text: string) => (text.match(/<Form\b(?:=>|[^>])*>/g) ?? []).filter(tag => /\sonSubmit=/.test(tag));
  const files = (readdirSync(path.join(CONSOLE, 'areas'), { recursive: true }) as string[]).filter(file => file.endsWith('.tsx'))
    .map(file => ({ file, text: readFileSync(path.join(CONSOLE, 'areas', file), 'utf8') })).filter(({ text }) => saving(text).length > 0);
  expect(files.map(({ file }) => file)).toContain(path.join('setup', 'ConnectorActions.tsx'));
  for (const { file, text } of files) {
    for (const tag of saving(text)) expect(tag, file).toMatch(/\sbusy=\{/);
    const handlers = [...text.matchAll(/\(event: FormEvent<HTMLFormElement>\) \{\n(.*)\n(.*)\n/g)];
    expect(handlers.length, file).toBe(saving(text).length);
    for (const [, first, second] of handlers) {
      expect(first.trim(), file).toBe('event.preventDefault();');
      expect(second, file).toMatch(/^ +if \((?:state\.)?busy\b.*\) return;$/);
    }
  }
});
