import { Fragment, memo, useMemo, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, OctagonAlert } from 'lucide-react';
import { parseAiMarkdown, parseInline, toneOf, type Block, type Inline, type Tone } from '../utils/aiMarkdown.ts';

const TONE: Record<Tone, { box: string; text: string; dot: string; label: string; icon: typeof Info }> = {
  critical: { box: 'bg-red-50 border-red-200', text: 'text-red-700', dot: 'bg-red-600', label: 'Crítico', icon: OctagonAlert },
  warning: { box: 'bg-amber-50 border-amber-200', text: 'text-amber-800', dot: 'bg-amber-500', label: 'Atenção', icon: AlertTriangle },
  ok: { box: 'bg-emerald-50 border-emerald-200', text: 'text-emerald-800', dot: 'bg-emerald-600', label: 'Normal', icon: CheckCircle2 },
  info: { box: 'bg-[var(--fw-surface-soft)] border-[var(--fw-border)]', text: 'text-[var(--fw-text-muted)]', dot: 'bg-[var(--fw-text-faint)]', label: 'Informação', icon: Info },
};
const ALIGN = { left: 'text-left', right: 'text-right tabular-nums', center: 'text-center' } as const;

function inline(nodes: Inline[]): ReactNode {
  return nodes.map((n, i) => {
    switch (n.type) {
      case 'bold':
        return <strong key={i} className="font-semibold text-[var(--fw-heading)]">{inline(n.children)}</strong>;
      case 'italic':
        return <em key={i}>{inline(n.children)}</em>;
      case 'code':
      case 'address':
        return <code key={i} className="px-1 py-0.5 rounded bg-[var(--fw-surface-alt)] font-mono text-[0.9em] text-[var(--fw-heading)] break-words">{n.text}</code>;
      case 'break':
        return <br key={i} />;
      default:
        return <Fragment key={i}>{n.text}</Fragment>;
    }
  });
}

const rich = (text: string) => inline(parseInline(text));

function Cell({ text }: { text: string }) {
  const tone = toneOf(text);
  if (!tone) return <>{rich(text)}</>;
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap font-medium ${TONE[tone].text}`}>
      <span className={`w-2 h-2 rounded-full ${TONE[tone].dot}`} aria-hidden="true" />
      {text.replace(/\*\*|`/g, '')}
    </span>
  );
}

function BlockView({ block, nested = false }: { block: Block; nested?: boolean }) {
  switch (block.type) {
    case 'heading':
      return block.level <= 2 ? (
        <h4 className="pt-2 first:pt-0 text-base font-semibold text-[var(--fw-heading)]">{rich(block.text)}</h4>
      ) : (
        <h5 className="pt-1 first:pt-0 text-sm font-semibold text-[var(--fw-heading)]">{rich(block.text)}</h5>
      );
    case 'paragraph':
      return <p className="max-w-[75ch]">{rich(block.text)}</p>;
    case 'rule':
      return <hr className="border-[var(--fw-border)]" />;
    case 'code':
      return (
        <pre className="overflow-x-auto rounded-md px-3 py-2.5 text-xs leading-relaxed font-mono bg-[var(--fw-terminal-bg)] text-[var(--fw-terminal-text)]">{block.text}</pre>
      );
    case 'list': {
      const List = block.ordered ? 'ol' : 'ul';
      return (
        <List start={block.ordered ? block.start : undefined} className={`${block.ordered ? 'list-decimal' : 'list-disc'} pl-5 marker:text-[var(--fw-text-subtle)] max-w-[75ch] ${nested ? 'space-y-1' : 'space-y-1.5'}`}>
          {block.items.map((item, i) => (
            <li key={i}>
              {rich(item.text)}
              {item.children.length > 0 && <div className="mt-1 space-y-1.5"><Blocks blocks={item.children} nested /></div>}
            </li>
          ))}
        </List>
      );
    }
    case 'table':
      return (
        <div className="overflow-x-auto rounded-md border border-[var(--fw-border)]" tabIndex={0} role="region" aria-label={`Tabela: ${block.head.join(', ')}`}>
          <table className="w-full text-[13px]">
            <thead className="bg-[var(--fw-surface-soft)]">
              <tr>
                {block.head.map((h, c) => (
                  <th key={c} scope="col" className={`px-3 py-2 text-xs font-medium text-[var(--fw-text-muted)] ${ALIGN[block.align[c]]}`}>{rich(h)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((r, i) => (
                <tr key={i} className="border-t border-[var(--fw-border)] align-top">
                  {r.map((c, k) => (
                    <td key={k} className={`px-3 py-2 ${ALIGN[block.align[k]]}`}><Cell text={c} /></td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case 'metrics':
      return (
        <dl className="grid gap-2.5 grid-cols-[repeat(auto-fit,minmax(140px,1fr))]">
          {block.items.map((m, i) => (
            <div key={i} className={`rounded-md border px-3 py-2.5 ${TONE[m.tone ?? 'info'].box}`}>
              <dt className="text-xs text-[var(--fw-text-muted)]">{rich(m.label)}</dt>
              <dd className="mt-0.5 text-lg leading-tight font-semibold tabular-nums text-[var(--fw-heading)]">{rich(m.value)}</dd>
              {m.note && <dd className="mt-0.5 text-xs text-[var(--fw-text-muted)]">{rich(m.note)}</dd>}
              {m.tone && m.tone !== 'info' && <dd className={`mt-1 text-xs font-medium ${TONE[m.tone].text}`}>{TONE[m.tone].label}</dd>}
            </div>
          ))}
        </dl>
      );
    case 'callout': {
      const t = TONE[block.tone];
      return (
        <div className={`flex gap-2.5 rounded-md border px-3 py-2.5 ${t.box}`}>
          <t.icon className={`w-4 h-4 mt-0.5 shrink-0 ${t.text}`} role="img" aria-label={t.label} />
          <div className="min-w-0 space-y-2"><Blocks blocks={block.blocks} nested /></div>
        </div>
      );
    }
  }
}

function Blocks({ blocks, nested }: { blocks: Block[]; nested?: boolean }) {
  return <>{blocks.map((b, i) => <BlockView key={i} block={b} nested={nested} />)}</>;
}

/** Resposta da IA montada como página: títulos, cartões de números, tabelas, avisos e listas. */
export const AiAnswer = memo(function AiAnswer({ text }: { text: string }) {
  const blocks = useMemo(() => parseAiMarkdown(text), [text]);
  return <div className="space-y-3 text-sm leading-relaxed text-[var(--fw-text-body)] break-words"><Blocks blocks={blocks} /></div>;
});
