import type { ReactNode } from 'react';
import { useCopy } from '@shared/hooks/useCopy';

// Renders the Markdown subset used by the server's API reference
// (pkg/server/api_docs.md): headings, paragraphs, lists, tables, fenced code,
// inline code and bold. It builds React elements, never HTML strings.
// ponytail: not a general parser; switch to a library if the reference ever
// needs links, nesting or images.

function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (part.startsWith('`') && part.length > 1) {
      return (
        <code
          key={i}
          className="rounded-md bg-base-200 px-1.5 py-0.5 font-mono text-[0.9em] break-words"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**')) {
      return <strong key={i}>{part.slice(2, -2)}</strong>;
    }
    return part;
  });
}

function CodeBlock({ code }: { code: string }) {
  const { copy, isCopied } = useCopy();
  return (
    <div className="relative">
      <pre
        tabIndex={0}
        className="m-0 overflow-x-auto rounded-xl bg-base-200 p-4 pt-12 font-mono text-[13px] leading-relaxed"
      >
        <code>{code}</code>
      </pre>
      <button
        className="absolute top-2 right-2 h-8 cursor-pointer rounded-lg border border-base-content/20 bg-base-100 px-2.5 text-xs font-semibold transition-colors duration-150 hover:bg-base-300 pointer-coarse:h-9"
        onClick={() => copy(code)}
      >
        {isCopied() ? 'Copied' : 'Copy'}
      </button>
    </div>
  );
}

function cells(row: string): string[] {
  return row
    .replace(/^\||\|$/g, '')
    .split('|')
    .map(c => c.trim());
}

function Table({ rows }: { rows: string[] }) {
  // rows[1] is the |---| separator.
  return (
    <div
      tabIndex={0}
      className="overflow-x-auto rounded-xl border border-base-300"
    >
      <table className="w-full border-collapse text-left text-[13px] [&_td]:px-4 [&_td]:py-2.5 [&_th]:px-4 [&_th]:py-2.5 [&_th]:font-semibold [&_th]:text-base-content/65 [&_tr+tr]:border-t [&_tr+tr]:border-base-300">
        <thead className="border-b border-base-300">
          <tr>
            {cells(rows[0]).map((c, i) => (
              <th key={i}>{inline(c)}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.slice(2).map((row, i) => (
            <tr key={i}>
              {cells(row).map((c, j) => (
                <td key={j} className={j === 0 ? 'whitespace-nowrap' : ''}>
                  {inline(c)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const headingClasses = [
  'text-[26px] leading-[1.12] tracking-[-0.028em] sm:text-[30px]',
  'pt-6 text-xl tracking-[-0.02em]',
  'pt-2 text-base',
];

export default function Markdown({ source }: { source: string }) {
  const lines = source.split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;

  // Consumes consecutive lines matching pattern.
  function take(pattern: RegExp): string[] {
    const start = i;
    while (i < lines.length && pattern.test(lines[i])) i++;
    return lines.slice(start, i);
  }

  while (i < lines.length) {
    const line = lines[i];
    const key = i;
    const heading = /^(#{1,3}) (.*)/.exec(line);
    if (!line.trim()) {
      i++;
    } else if (line.startsWith('```')) {
      i++;
      const code = take(/^(?!```)/);
      i++;
      blocks.push(<CodeBlock key={key} code={code.join('\n')} />);
    } else if (heading) {
      i++;
      const level = heading[1].length;
      const Tag = (['h2', 'h3', 'h4'] as const)[level - 1];
      blocks.push(
        <Tag
          key={key}
          className={`m-0 font-semibold ${headingClasses[level - 1]}`}
        >
          {inline(heading[2])}
        </Tag>,
      );
    } else if (line.startsWith('|')) {
      blocks.push(<Table key={key} rows={take(/^\|/)} />);
    } else if (/^(- |\d+\. )/.test(line)) {
      const ordered = !line.startsWith('- ');
      const items = take(ordered ? /^\d+\. / : /^- /).map((item, n) => (
        <li key={n}>{inline(item.replace(/^(- |\d+\. )/, ''))}</li>
      ));
      const List = ordered ? 'ol' : 'ul';
      blocks.push(
        <List
          key={key}
          className={`m-0 flex flex-col gap-1.5 pl-5 ${ordered ? 'list-decimal' : 'list-disc'}`}
        >
          {items}
        </List>,
      );
    } else {
      // The first line is always consumed, so the loop cannot stall.
      i++;
      const text = [line, ...take(/^(?!```|#{1,3} |\||- |\d+\. )\S/)];
      blocks.push(
        <p key={key} className="m-0">
          {inline(text.join(' '))}
        </p>,
      );
    }
  }
  return (
    <div className="flex min-w-0 flex-col gap-4 text-sm leading-relaxed">
      {blocks}
    </div>
  );
}
