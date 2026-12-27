import { readFileSync } from 'node:fs';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { expect, test, vi } from 'vitest';
import Markdown from './Markdown';

vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);

// The server fills in the template tags; a placeholder is enough here.
const source = readFileSync('../pkg/server/api_docs.md', 'utf8')
  .replace(/^\{\{.*\}\}\n/gm, '')
  .replace(/\{\{.*?\}\}/g, 'x');

// Renders the real reference, so syntax the small renderer does not know
// shows up here instead of as stray markup in the panel.
test('renders the whole API reference', () => {
  const host = document.createElement('div');
  act(() => createRoot(host).render(<Markdown source={source} />));

  const prose = host.cloneNode(true) as HTMLElement;
  prose.querySelectorAll('pre, code').forEach(e => e.remove());
  expect(prose.textContent).not.toMatch(/`|\*\*|^#|\|---|\]\(/m);

  const fences = source.match(/^```\w+$/gm) ?? [];
  expect(host.querySelectorAll('pre')).toHaveLength(fences.length);
  expect(host.querySelectorAll('ol li').length).toBe(7);
  expect(host.querySelector('h2')?.textContent).toBe('urlx API');
});

test('keeps blank lines in code and treats HTML as text', () => {
  const host = document.createElement('div');
  act(() =>
    createRoot(host).render(
      <Markdown source={'<img src=x>\n\n```js\na\n\n# b\n```\nafter'} />,
    ),
  );
  expect(host.querySelector('img')).toBeNull();
  expect(host.querySelector('pre')?.textContent).toBe('a\n\n# b');
  expect(host.querySelectorAll('p')).toHaveLength(2);
});
