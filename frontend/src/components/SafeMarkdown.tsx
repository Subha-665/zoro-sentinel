import type { ReactNode } from 'react';

/**
 * Strict XSS-safe Markdown renderer built entirely with React JSX elements.
 * Zero dangerouslySetInnerHTML, zero raw HTML parsing.
 */
function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const key = `${keyPrefix}-${idx++}`;
    if (token.startsWith('**') && token.endsWith('**')) {
      nodes.push(
        <strong key={key} className="font-semibold text-[#F5F7FA]">
          {token.slice(2, -2)}
        </strong>,
      );
    } else if (token.startsWith('`') && token.endsWith('`')) {
      nodes.push(
        <code
          key={key}
          className="rounded border border-[#39414D] bg-[#121519] px-1.5 py-0.5 font-mono text-[11px] text-[#D6DFE8]"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('*') && token.endsWith('*')) {
      nodes.push(
        <em key={key} className="italic text-[#D6DFE8]">
          {token.slice(1, -1)}
        </em>,
      );
    }
    lastIndex = match.index + token.length;
  }
  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

export function SafeMarkdown({ content }: { content: string }) {
  const lines = content.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  let listItems: string[] = [];
  let ordered = false;
  let inCode = false;
  let codeLines: string[] = [];

  const flushList = (key: string) => {
    if (listItems.length === 0) return;
    if (ordered) {
      blocks.push(
        <ol key={key} className="my-2 list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#CBD5E1]">
          {listItems.map((item, i) => (
            <li key={`${key}-li-${i}`}>{renderInline(item, `${key}-li-${i}`)}</li>
          ))}
        </ol>,
      );
    } else {
      blocks.push(
        <ul key={key} className="my-2 list-disc space-y-1 pl-5 text-xs leading-relaxed text-[#CBD5E1]">
          {listItems.map((item, i) => (
            <li key={`${key}-li-${i}`}>{renderInline(item, `${key}-li-${i}`)}</li>
          ))}
        </ul>,
      );
    }
    listItems = [];
  };

  lines.forEach((rawLine, index) => {
    const line = rawLine.trimEnd();
    if (line.startsWith('```')) {
      flushList(`fl-${index}`);
      if (inCode) {
        blocks.push(
          <pre
            key={`code-${index}`}
            className="my-2 overflow-x-auto rounded-lg border border-[#39414D] bg-[#121519] p-3 font-mono text-[11px] text-[#D6DFE8]"
          >
            {codeLines.join('\n')}
          </pre>,
        );
        codeLines = [];
        inCode = false;
      } else {
        inCode = true;
      }
      return;
    }
    if (inCode) {
      codeLines.push(rawLine);
      return;
    }

    if (line.startsWith('### ')) {
      flushList(`h3fl-${index}`);
      blocks.push(
        <h4 key={`h3-${index}`} className="mt-2.5 mb-1 font-display text-sm font-semibold text-[#F5F7FA]">
          {renderInline(line.slice(4), `h3-${index}`)}
        </h4>,
      );
    } else if (line.startsWith('## ')) {
      flushList(`h2fl-${index}`);
      blocks.push(
        <h3 key={`h2-${index}`} className="mt-3 mb-1.5 font-display text-base font-semibold text-[#F5F7FA]">
          {renderInline(line.slice(3), `h2-${index}`)}
        </h3>,
      );
    } else if (/^[-*]\s+/.test(line)) {
      if (ordered && listItems.length > 0) flushList(`ul-sw-${index}`);
      ordered = false;
      listItems.push(line.replace(/^[-*]\s+/, ''));
    } else if (/^\d+\.\s+/.test(line)) {
      if (!ordered && listItems.length > 0) flushList(`ol-sw-${index}`);
      ordered = true;
      listItems.push(line.replace(/^\d+\.\s+/, ''));
    } else if (line.trim() === '') {
      flushList(`sp-${index}`);
    } else {
      flushList(`p-fl-${index}`);
      blocks.push(
        <p key={`p-${index}`} className="my-1.5 text-xs leading-relaxed text-[#CBD5E1]">
          {renderInline(line, `p-${index}`)}
        </p>,
      );
    }
  });

  flushList('end');
  if (inCode && codeLines.length > 0) {
    blocks.push(
      <pre
        key="code-end"
        className="my-2 overflow-x-auto rounded-lg border border-[#39414D] bg-[#121519] p-3 font-mono text-[11px] text-[#D6DFE8]"
      >
        {codeLines.join('\n')}
      </pre>,
    );
  }

  return <div className="space-y-0.5">{blocks}</div>;
}
